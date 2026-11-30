/**
 * Evidence production pack for an information order (PRD item 4): only the transfers, parties and
 * fields the order names, encrypted to the authority, with a signed plain manifest.
 *
 * Per record the pack carries the four field commitments of the party (hiding; they let the
 * authority check the on-chain root) and, for the fields the order asks for only, the opening
 * {value, blinding}. The authority checks field_commit_blinded(value, blinding) == commitment and
 * root_of(commitments) == the root on chain, with the public Midnight library
 * (@midnight-ntwrk/compact-runtime persistentCommit / persistentHash), not DPO2U code.
 * The party salt is never included: with it the reader could derive the blindings of fields
 * outside the order and test guesses against them.
 *
 * Encryption: X25519 ephemeral key, HKDF-SHA256 (salt = ephemeral public key, info =
 * "dpo2u/legal-order-pack/v1"), AES-256-GCM with the canonical header as additional data.
 * Manifest: sha256 of every file, pack root, the order's public fields and the order log head,
 * signed (Ed25519) by the operator who produced it.
 */
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, sign, verify } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { canonical } from '../disclosure/governance.js';
import { FIELD_LABELS, fieldBlinding, fieldCommitBlinded, rootOf, rootOfWitness } from '../travel-rule/payload.js';
import { loadActorKey, type Order } from './orders.js';

export const ORDER_PACK_FORMAT = 'dpo2u.legal-order-pack/1';
const FIELDS = ['name', 'account', 'document', 'vasp'] as const;
type F = (typeof FIELDS)[number];
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

export type VaultRecord = {
  transfer_id: string; party: 'originator' | 'beneficiary';
  witness: { name_hash: string; account_hash: string; doc_hash: string; vasp_id: string; salt: string };
  /** clear values from the VASP's KYC system, attested by the operator's signature (not by the commitment) */
  clear?: Partial<Record<F, string>>;
};
export type ProducedRecord = {
  transfer_id: string; party: string; root: string; field_commits: Record<F, string>;
  openings: Partial<Record<F, { value: string; blinding: string; clear?: string }>>;
};

const valueOf = (w: VaultRecord['witness'], f: F) => ({ name: w.name_hash, account: w.account_hash, document: w.doc_hash, vasp: w.vasp_id }[f].toLowerCase());

/** Builds the records an order asks for; refuses records outside its scope or that do not open the on-chain root. */
export function produceRecords(order: Order, vault: VaultRecord[], roots: Record<string, { originator_root: string; beneficiary_root: string }>): ProducedRecord[] {
  if (order.kind !== 'information') throw new Error('a production pack answers an information order only');
  const out: ProducedRecord[] = [];
  for (const t of order.scope.transfer_ids) for (const p of order.scope.parties) {
    const rec = vault.find((r) => r.transfer_id === t && r.party === p);
    if (!rec) throw new Error(`no vault record for ${t.slice(0, 12)}… ${p}`);
    const root = roots[t]?.[`${p}_root` as const]?.toLowerCase();
    if (!root) throw new Error(`no on-chain root for ${t.slice(0, 12)}… ${p}`);
    if (rootOfWitness(rec.witness) !== root) throw new Error(`vault record for ${t.slice(0, 12)}… ${p} does not open the on-chain root`);
    const blinding = (f: F) => fieldBlinding(rec.witness.salt, FIELD_LABELS[f]);
    const field_commits = Object.fromEntries(FIELDS.map((f) => [f, fieldCommitBlinded(valueOf(rec.witness, f), blinding(f))])) as Record<F, string>;
    const openings: ProducedRecord['openings'] = {};
    for (const f of order.scope.fields) openings[f] = { value: valueOf(rec.witness, f), blinding: blinding(f), ...(rec.clear?.[f] !== undefined ? { clear: rec.clear[f] } : {}) };
    out.push({ transfer_id: t, party: p, root, field_commits, openings });
  }
  return out;
}

/** What the authority runs (here with the same public primitives) to check a decrypted record. */
export function checkRecord(r: ProducedRecord): boolean {
  if (rootOf(FIELDS.map((f) => r.field_commits[f])) !== r.root) return false;
  return Object.entries(r.openings).every(([f, o]) => fieldCommitBlinded(o!.value, o!.blinding) === r.field_commits[f as F]);
}

// ── X25519 ECIES ──
const rawX = (k: ReturnType<typeof createPublicKey>) => Buffer.from((k.export({ format: 'jwk' }) as any).x, 'base64url');
const x25519Pub = (hex: string) => createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(hex, 'hex').toString('base64url') }, format: 'jwk' });
const x25519Priv = (hex: string) => createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), Buffer.from(hex, 'hex')]), format: 'der', type: 'pkcs8' });
const aeadKey = (shared: Buffer, eph: Buffer) => Buffer.from(hkdfSync('sha256', shared, eph, Buffer.from('dpo2u/legal-order-pack/v1'), 32));

export function authorityKeygen(file: string): string {
  const { privateKey, publicKey } = generateKeyPairSync('x25519');
  fs.writeFileSync(file, Buffer.from((privateKey.export({ format: 'jwk' }) as any).d, 'base64url').toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  return rawX(publicKey).toString('hex');
}

export type PackHeader = { format: typeof ORDER_PACK_FORMAT; order_id: string; authority_code: string; recipient_pub: string };

function encrypt(header: PackHeader, plain: Buffer) {
  const eph = generateKeyPairSync('x25519');
  const ephPub = rawX(eph.publicKey);
  const key = aeadKey(diffieHellman({ privateKey: eph.privateKey, publicKey: x25519Pub(header.recipient_pub) }), ephPub);
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(Buffer.from(canonical(header)));
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return { header, eph_pub: ephPub.toString('hex'), nonce: nonce.toString('hex'), tag: c.getAuthTag().toString('hex'), ciphertext: ct.toString('base64') };
}

export function decryptPack(dir: string, authorityKeyFile: string): ProducedRecord[] {
  if ((fs.statSync(authorityKeyFile).mode & 0o077) !== 0) throw new Error('authority key file must be mode 600');
  const e = JSON.parse(fs.readFileSync(path.join(dir, 'production.enc.json'), 'utf8'));
  const priv = x25519Priv(fs.readFileSync(authorityKeyFile, 'utf8').trim());
  const key = aeadKey(diffieHellman({ privateKey: priv, publicKey: x25519Pub(e.eph_pub) }), Buffer.from(e.eph_pub, 'hex'));
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(e.nonce, 'hex'));
  d.setAAD(Buffer.from(canonical(e.header)));
  d.setAuthTag(Buffer.from(e.tag, 'hex'));
  return JSON.parse(Buffer.concat([d.update(Buffer.from(e.ciphertext, 'base64')), d.final()]).toString('utf8'));
}

const fileRoot = (files: { path: string; sha256: string }[]) => sha([...files].sort((a, b) => a.path.localeCompare(b.path)).map((f) => `${f.path}:${f.sha256}`).join('\n'));

export function buildOrderPack(o: {
  outDir: string; order: Order; records: ProducedRecord[]; authorityPub: string; operator: string; operatorKeyFile: string;
  orderLogHead: string; anchors?: { transfer_id: string; tx_hash: string; contract: string }[]; generatedAt: string;
}) {
  fs.mkdirSync(o.outDir, { recursive: true });
  const header: PackHeader = { format: ORDER_PACK_FORMAT, order_id: o.order.order_id, authority_code: o.order.authority_code, recipient_pub: o.authorityPub };
  fs.writeFileSync(path.join(o.outDir, 'production.enc.json'), JSON.stringify(encrypt(header, Buffer.from(JSON.stringify(o.records)))) + '\n');
  const pub = { roots: o.records.map((r) => ({ transfer_id: r.transfer_id, party: r.party, root: r.root })), anchors: o.anchors ?? [] };
  fs.writeFileSync(path.join(o.outDir, 'public.json'), JSON.stringify(pub, null, 2) + '\n');
  fs.writeFileSync(path.join(o.outDir, 'README.md'), readme(o.order));
  const names = ['production.enc.json', 'public.json', 'README.md'];
  const files = names.map((n) => ({ path: n, sha256: sha(fs.readFileSync(path.join(o.outDir, n))) }));
  const { order_id, authority_code, order_hash, kind, scope, valid_from, valid_until } = o.order;
  const manifest = {
    format: ORDER_PACK_FORMAT, generated_at: o.generatedAt, order: { order_id, authority_code, order_hash, kind, scope, valid_from, valid_until },
    record_count: o.records.length, order_log_head: o.orderLogHead, operator: o.operator, files, pack_root: fileRoot(files),
  };
  const sig = sign(null, Buffer.from(canonical(manifest)), loadActorKey(o.operatorKeyFile)).toString('hex');
  fs.writeFileSync(path.join(o.outDir, 'manifest.json'), JSON.stringify({ ...manifest, operator_sig: sig }, null, 2) + '\n');
  return { ...manifest, operator_sig: sig };
}

/** Third-party check of the plain part: file hashes, pack root, operator signature. */
export function verifyOrderPack(dir: string, operatorPub: string): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  const { operator_sig, ...m } = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  if (m.format !== ORDER_PACK_FORMAT) errors.push('unknown format');
  for (const f of m.files ?? []) {
    const p = path.join(dir, f.path);
    if (!fs.existsSync(p)) errors.push('missing ' + f.path);
    else if (sha(fs.readFileSync(p)) !== f.sha256) errors.push('hash mismatch ' + f.path);
  }
  if (fileRoot(m.files ?? []) !== m.pack_root) errors.push('pack_root mismatch');
  const pub = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(operatorPub, 'hex').toString('base64url') }, format: 'jwk' });
  if (!operator_sig || !verify(null, Buffer.from(canonical(m)), pub, Buffer.from(operator_sig, 'hex'))) errors.push('operator signature invalid');
  return { ok: errors.length === 0, errors };
}

function readme(o: Order): string {
  return `# Evidence production: order ${o.order_id}

Authority: ${o.authority_code}. Kind: ${o.kind}. Transfers: ${o.scope.transfer_ids.length}. Parties: ${o.scope.parties.join(', ')}. Fields: ${o.scope.fields.join(', ')}.

## Files
| File | What it is |
|---|---|
| \`manifest.json\` | order public fields (order_hash is keyed: the document stays with the legal team), sha256 of every file, pack root, order log head, operator Ed25519 signature over the canonical manifest |
| \`public.json\` | on-chain party roots per transfer and the anchoring transactions |
| \`production.enc.json\` | the records, encrypted to the authority's X25519 key |

## How to verify, without DPO2U software
1. \`sha256sum\` each file and compare with \`manifest.json\`; the pack root is sha256 of the sorted lines \`path:sha256\` joined by newlines.
2. Verify \`operator_sig\` (Ed25519) over the manifest without \`operator_sig\`, as JSON with keys sorted recursively and no spaces.
3. Decrypt: X25519(authority key, eph_pub) -> HKDF-SHA256(salt = eph_pub bytes, info = "dpo2u/legal-order-pack/v1", 32 bytes) -> AES-256-GCM(nonce, tag), additional data = the header as canonical JSON.
4. For each record: \`persistentCommit<Bytes<32>>(value, blinding)\` equals \`field_commits[field]\`, and \`persistentHash<Vector<4, Bytes<32>>>\` of the four commitments (name, account, document, vasp) equals \`root\`, which must equal the root the TravelRuleGate holds for the transfer (read it from the chain). Both primitives are in the public \`@midnight-ntwrk/compact-runtime\`.

\`value\` is the identifier hash the gate committed to (name: sha256(salt || normalized name); account and document: sha256 of the normalized value). \`clear\`, when present, comes from the VASP's records and is attested by the operator's signature, not by the commitment.

## Data protection
The pack carries only what the order names. The party salt is never included. Legal basis: the order (LGPD art. 7, VI; art. 11, II, d; GDPR art. 6(1)(c)). Production is recorded in the order log (EXECUTE, then RESPOND with the delivery receipt hash).
`;
}
