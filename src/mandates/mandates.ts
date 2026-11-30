/**
 * Supervisor and auditor mandates, off-chain side (PRD item 3). On chain: compact/MandateRegistry.compact.
 *
 * A mandate gives one holder (auditor, supervisor) access to a SCOPE for a window: an account, an
 * asset, a period of the operator's transfers, or a case (named transfers). The operator:
 *   1. keeps a private index of its transfers (TransferIndex: transfer id, account hashes per party,
 *      asset, time), so a mandate's package holds only transfers in scope, never a third party's;
 *   2. derives a viewing key per mandate VERSION (HKDF of its master key, mandate id, scope
 *      commitment, window and version). The key is never stored: it is derived to seal a package and
 *      handed to the holder wrapped to the holder's X25519 key once the mandate is approved; renewal
 *      bumps the version and rotates it;
 *   3. answers each query (which the holder first records on chain, spending budget) with a package
 *      sealed under that key: for every transfer and party in scope, the four field commitments and
 *      the openings of the fields the mandate names. The holder checks each opening against the
 *      commitments and the commitments against the root on chain (verifyMandatePack), with the public
 *      compact-runtime only;
 *   4. logs every step (REGISTER, APPROVE, KEY_WRAPPED, QUERY, ANSWER, DENY, REVOKE) in a
 *      hash-chained JSONL. The log holds requests and decisions, never an opening.
 *
 * Data protection: each mandate states its legal basis; the default scope is minimal (fields,
 * parties, window); the log keeps no personal data; retention follows Lei 9.613/1998 art. 10 (5 years),
 * then erasure. A foreign holder is an international transfer (controller kit transfer map).
 */
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { canonical, type Field, type Party } from '../disclosure/governance.js';
import { FIELD_LABELS, fieldBlinding, fieldCommitBlinded, rootOf } from '../travel-rule/payload.js';

export const MANDATE_FORMAT = 'dpo2u.mandate/1';
export const PACK_FORMAT = 'dpo2u.mandate-pack/1';
export const KEY_WRAP_FORMAT = 'dpo2u.mandate-key/1';

export const SCOPE_KINDS = { account: 1, asset: 2, period: 3, case: 4 } as const;
export const LEGAL_BASES = { legal_obligation: 1, regular_exercise_of_rights: 2, authority_order: 3 } as const;
export type ScopeKind = keyof typeof SCOPE_KINDS;
export type LegalBasis = keyof typeof LEGAL_BASES;
const FIELDS: Field[] = ['name', 'account', 'document', 'vasp'];

export type Scope =
  | { kind: 'account'; account_hashes: string[] }
  | { kind: 'asset'; asset: string }
  | { kind: 'period' }
  | { kind: 'case'; transfer_ids: string[] };

export type Mandate = {
  format: typeof MANDATE_FORMAT;
  mandate_id: string;          // hex64, as on chain
  holder: string;              // e.g. "BCB-DESUP" or "auditor:example"; label only
  holder_pub: string;          // X25519 public key (raw, hex) the viewing key is wrapped to
  scope: Scope;
  scope_salt: string;          // hex64; keeps the scope commitment from being guessed
  fields: Field[];
  parties: Party[];
  valid_from: number;          // unix s
  valid_until: number;
  version: number;             // 1, + 1 on each renewal
  budget: number;
  legal_basis: LegalBasis;
  legal_basis_text: string;    // the instrument cited (law, regulation, contract clause, order)
  order_id?: string;           // hex64, required for authority_order
  purpose: string;
};

const HEX64 = /^[0-9a-f]{64}$/;
const sha = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');

export function checkMandate(m: Mandate): string[] {
  const e: string[] = [];
  if (m.format !== MANDATE_FORMAT) e.push(`format must be ${MANDATE_FORMAT}`);
  for (const k of ['mandate_id', 'scope_salt'] as const) if (!HEX64.test(String(m[k]))) e.push(`${k} must be 32 bytes of lowercase hex`);
  if (!/^[0-9a-f]{64}$/.test(String(m.holder_pub))) e.push('holder_pub must be a raw X25519 public key (hex)');
  if (!m.holder) e.push('holder is required');
  if (!SCOPE_KINDS[m.scope?.kind as ScopeKind]) e.push('scope.kind must be account, asset, period or case');
  if (m.scope?.kind === 'account' && (!m.scope.account_hashes?.length || !m.scope.account_hashes.every((h) => HEX64.test(h)))) e.push('account scope lists account hashes (hex64)');
  if (m.scope?.kind === 'asset' && !m.scope.asset) e.push('asset scope names the asset');
  if (m.scope?.kind === 'case' && (!m.scope.transfer_ids?.length || !m.scope.transfer_ids.every((h) => HEX64.test(h)))) e.push('case scope lists transfer ids (hex64)');
  if (!m.fields?.length || !m.fields.every((f) => FIELDS.includes(f))) e.push('fields must be a non-empty subset of name, account, document, vasp');
  if (!m.parties?.length || !m.parties.every((p) => p === 'originator' || p === 'beneficiary')) e.push('parties must be originator and/or beneficiary');
  if (!Number.isInteger(m.valid_from) || !Number.isInteger(m.valid_until) || m.valid_until <= m.valid_from) e.push('valid_until must be after valid_from (unix seconds)');
  if (!Number.isInteger(m.version) || m.version < 1) e.push('version starts at 1');
  if (!Number.isInteger(m.budget) || m.budget < 1 || m.budget > 65535) e.push('budget must be 1..65535 queries');
  if (!LEGAL_BASES[m.legal_basis]) e.push('legal_basis must be legal_obligation, regular_exercise_of_rights or authority_order');
  if (!m.legal_basis_text) e.push('legal_basis_text must cite the instrument');
  if ((m.legal_basis === 'authority_order') !== !!m.order_id) e.push('order_id is required for authority_order and only for it');
  if (m.order_id && !HEX64.test(m.order_id)) e.push('order_id must be hex64');
  if (!m.purpose) e.push('purpose is required');
  return e;
}

/** The scope_commit registered on chain: salted, so a guessed account hash cannot be tested against it. */
export const scopeCommit = (m: Pick<Mandate, 'scope' | 'scope_salt'>) => sha(`dpo2u/mandate-scope/v1|${canonical(m.scope)}|${m.scope_salt}`);
/**
 * The purpose_hash registered on chain: the canonical terms, including the holder's X25519 key, so the
 * approver approves that key and the operator can only wrap the viewing key to it (wrapViewingKey).
 * The approver confirms off chain that the key is the holder's (e.g. from the authority's published
 * key or a signed request) before approving.
 */
export function purposeHash(m: Mandate): string {
  const { mandate_id, holder, holder_pub, fields, parties, legal_basis, legal_basis_text, order_id, purpose } = m;
  return sha(canonical({ mandate_id, holder, holder_pub, scope_commit: scopeCommit(m), fields: [...fields].sort(), parties: [...parties].sort(), legal_basis, legal_basis_text, order_id: order_id ?? null, purpose }));
}
/** Arguments of MandateRegistry.registerMandate (hex for Bytes<32>). */
export function registryArgs(m: Mandate, holderCommit: string) {
  const errs = checkMandate(m);
  if (errs.length) throw new Error('mandate: ' + errs.join('; '));
  return { mandate_id: m.mandate_id, holder_commit: holderCommit, scope_kind: SCOPE_KINDS[m.scope.kind], scope_commit: scopeCommit(m), valid_from: m.valid_from, valid_until: m.valid_until,
    purpose_hash: purposeHash(m), legal_basis: LEGAL_BASES[m.legal_basis], order_id: m.order_id ?? '0'.repeat(64), budget: m.budget };
}

// ── viewing key ──

/** Per mandate version; never stored. Renewal (version + 1) or a new window gives a new key. */
export function viewingKey(master: Buffer, m: Mandate): Buffer {
  if (master.length !== 32) throw new Error('master key must be 32 bytes');
  return Buffer.from(hkdfSync('sha256', master, Buffer.from(m.mandate_id, 'hex'), Buffer.from(`dpo2u/mandate-view/v1|${scopeCommit(m)}|${m.valid_from}|${m.valid_until}|${m.version}`), 32));
}

const rawPub = (k: ReturnType<typeof createPublicKey>) => k.export({ format: 'der', type: 'spki' }).subarray(-32);
const X25519_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const pubOf = (hex: string) => createPublicKey({ key: Buffer.concat([X25519_SPKI, Buffer.from(hex, 'hex')]), format: 'der', type: 'spki' });
const privOf = (hex: string) => createPrivateKey({ key: Buffer.concat([X25519_PKCS8, Buffer.from(hex, 'hex')]), format: 'der', type: 'pkcs8' });

/** Holder side: an X25519 key pair (raw hex). The private key stays with the holder. */
export function holderKeygen(): { pub: string; priv: string } {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return { pub: rawPub(publicKey).toString('hex'), priv: privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32).toString('hex') };
}

function seal(key: Buffer, plaintext: Buffer, aad: string) {
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { nonce: nonce.toString('hex'), ciphertext: ct.toString('base64'), tag: c.getAuthTag().toString('hex') };
}
function unseal(key: Buffer, s: { nonce: string; ciphertext: string; tag: string }, aad: string): Buffer {
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(s.nonce, 'hex'));
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(Buffer.from(s.tag, 'hex'));
  return Buffer.concat([d.update(Buffer.from(s.ciphertext, 'base64')), d.final()]);
}

export type WrappedKey = { format: typeof KEY_WRAP_FORMAT; mandate_id: string; version: number; eph_pub: string; nonce: string; ciphertext: string; tag: string };

/**
 * Operator side, after approval: the viewing key sealed to the holder's X25519 key (ECDH + HKDF + AES-GCM).
 * onChainPurpose is MandateRegistry.mandate_purpose: the key must be the one the approved terms name.
 */
export function wrapViewingKey(master: Buffer, m: Mandate, onChainPurpose: string): WrappedKey {
  if (onChainPurpose.toLowerCase() !== purposeHash(m)) throw new Error('mandate terms (holder key included) do not match the approved purpose hash on chain');
  const eph = generateKeyPairSync('x25519');
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: pubOf(m.holder_pub) });
  const aad = `${KEY_WRAP_FORMAT}|${m.mandate_id}|${m.version}`;
  const kek = Buffer.from(hkdfSync('sha256', shared, Buffer.alloc(0), Buffer.from(aad), 32));
  return { format: KEY_WRAP_FORMAT, mandate_id: m.mandate_id, version: m.version, eph_pub: rawPub(eph.publicKey).toString('hex'), ...seal(kek, viewingKey(master, m), aad) };
}

/** Holder side. */
export function unwrapViewingKey(w: WrappedKey, holderPriv: string): Buffer {
  const shared = diffieHellman({ privateKey: privOf(holderPriv), publicKey: pubOf(w.eph_pub) });
  const aad = `${KEY_WRAP_FORMAT}|${w.mandate_id}|${w.version}`;
  return unseal(Buffer.from(hkdfSync('sha256', shared, Buffer.alloc(0), Buffer.from(aad), 32)), w, aad);
}

// ── private index ──

export type IndexEntry = { transfer_id: string; at: number; asset: string; originator_account_hash: string; beneficiary_account_hash: string };

/** The operator's private index of its transfers. Lives with the vault; never published. */
export class TransferIndex {
  constructor(readonly entries: IndexEntry[]) {
    for (const e of entries) if (!HEX64.test(e.transfer_id) || !Number.isInteger(e.at)) throw new Error('index entries need a hex64 transfer_id and a unix time');
  }
  /** Transfers in the mandate's scope and window, and the parties of each that the scope covers. */
  select(m: Mandate, from = m.valid_from, until = m.valid_until): { transfer_id: string; parties: Party[] }[] {
    const lo = Math.max(from, m.valid_from), hi = Math.min(until, m.valid_until);
    const out: { transfer_id: string; parties: Party[] }[] = [];
    for (const e of this.entries) {
      if (e.at < lo || e.at >= hi) continue;
      let parties: Party[] = m.parties;
      if (m.scope.kind === 'account') {
        const acc = new Set(m.scope.account_hashes);
        // only the party whose account is under the mandate: the counterparty is a third party
        parties = m.parties.filter((p) => acc.has(p === 'originator' ? e.originator_account_hash : e.beneficiary_account_hash));
      } else if (m.scope.kind === 'asset') {
        if (e.asset !== m.scope.asset) parties = [];
      } else if (m.scope.kind === 'case') {
        if (!m.scope.transfer_ids.includes(e.transfer_id)) parties = [];
      }
      if (parties.length) out.push({ transfer_id: e.transfer_id, parties });
    }
    return out.sort((a, b) => a.transfer_id.localeCompare(b.transfer_id));
  }
}

// ── query and package ──

export type Query = { query_id: string; mandate_id: string; from: number; until: number; fields: Field[] };
export const queryHash = (q: Query) => sha(canonical({ ...q, fields: [...q.fields].sort() }));

/** One party record in the operator's vault: identifier hashes and the party salt (the gate witness). */
export type VaultParty = { name_hash: string; account_hash: string; doc_hash: string; vasp_id: string; salt: string };
export type Vault = (transfer_id: string, party: Party) => VaultParty | undefined;

export type PackRecord = { transfer_id: string; party: Party; commits: string[]; openings: Partial<Record<Field, { value: string; blinding: string }>> };
export type MandatePack = { format: typeof PACK_FORMAT; mandate_id: string; version: number; query_id: string; query_hash: string; nonce: string; ciphertext: string; tag: string };

/** What the operator reads on chain before answering (MandateRegistry ledger). */
export type OnChainMandate = { status: number; version: number; used: number; budget: number; query_recorded: boolean; query_hash?: string };

const VALUE_OF: Record<Field, keyof VaultParty> = { name: 'name_hash', account: 'account_hash', document: 'doc_hash', vasp: 'vasp_id' };

/**
 * Answers one query: refuses unless the mandate is ACTIVE on chain at this version, the query was
 * recorded there with the same hash, it sits inside the mandate (window, fields), and now is inside
 * the window. The package holds only transfers in scope and only the fields asked; never the salt.
 */
export function answerQuery(o: { master: Buffer; mandate: Mandate; query: Query; onChain: OnChainMandate; index: TransferIndex; vault: Vault; now: number }): { pack: MandatePack; records: number; pack_hash: string } {
  const { mandate: m, query: q, onChain: c } = o;
  if (q.mandate_id !== m.mandate_id) throw new Error('query is for another mandate');
  if (c.status !== 2) throw new Error('mandate is not active on chain');
  if (c.version !== m.version) throw new Error(`mandate on chain is at version ${c.version}, not ${m.version}`);
  if (!c.query_recorded || c.query_hash !== queryHash(q)) throw new Error('query not recorded on chain with this hash: the holder records it first (recordQuery)');
  if (o.now < m.valid_from || o.now >= m.valid_until) throw new Error('outside the mandate window');
  if (q.from < m.valid_from || q.until > m.valid_until || q.until <= q.from) throw new Error('query window must sit inside the mandate window');
  if (!q.fields.length || !q.fields.every((f) => m.fields.includes(f))) throw new Error('query asks for fields outside the mandate');
  const records: PackRecord[] = [];
  for (const { transfer_id, parties } of o.index.select(m, q.from, q.until)) {
    for (const party of parties) {
      const v = o.vault(transfer_id, party);
      if (!v) throw new Error(`vault has no ${party} record for ${transfer_id}`);
      const blind = (f: Field) => fieldBlinding(v.salt, FIELD_LABELS[f]);
      const commits = FIELDS.map((f) => fieldCommitBlinded(String(v[VALUE_OF[f]]).toLowerCase(), blind(f)));
      const openings: PackRecord['openings'] = {};
      for (const f of q.fields) openings[f] = { value: String(v[VALUE_OF[f]]).toLowerCase(), blinding: blind(f) };
      records.push({ transfer_id, party, commits, openings });
    }
  }
  const aad = `${PACK_FORMAT}|${m.mandate_id}|${m.version}|${q.query_id}`;
  const body = Buffer.from(canonical({ query: q, records }));
  const pack: MandatePack = { format: PACK_FORMAT, mandate_id: m.mandate_id, version: m.version, query_id: q.query_id, query_hash: queryHash(q), ...seal(viewingKey(o.master, m), body, aad) };
  return { pack, records: records.length, pack_hash: sha(canonical(pack)) };
}

/**
 * Holder side: decrypts with the viewing key and checks every opening against its commitment and
 * every record's commitments against the party root on chain (roots: transfer id -> party -> root).
 */
export function verifyMandatePack(pack: MandatePack, key: Buffer, roots: Record<string, Partial<Record<Party, string>>>): { query: Query; records: PackRecord[] } {
  const aad = `${PACK_FORMAT}|${pack.mandate_id}|${pack.version}|${pack.query_id}`;
  const { query, records } = JSON.parse(unseal(key, pack, aad).toString('utf8')) as { query: Query; records: PackRecord[] };
  if (queryHash(query) !== pack.query_hash) throw new Error('package query does not match its hash');
  for (const r of records) {
    const root = roots[r.transfer_id]?.[r.party];
    if (!root) throw new Error(`no on-chain root for ${r.transfer_id} ${r.party}`);
    if (rootOf(r.commits) !== root.toLowerCase()) throw new Error(`commitments of ${r.transfer_id} ${r.party} do not reproduce the on-chain root`);
    for (const f of query.fields) if (!r.openings[f]) throw new Error(`${f} of ${r.transfer_id} ${r.party} is missing: incomplete package`);
    for (const [f, op] of Object.entries(r.openings) as [Field, { value: string; blinding: string }][]) {
      if (fieldCommitBlinded(op.value, op.blinding) !== r.commits[FIELDS.indexOf(f)]) throw new Error(`${f} of ${r.transfer_id} ${r.party} does not open its commitment`);
      if (!query.fields.includes(f)) throw new Error(`${f} was not asked`);
    }
  }
  return { query, records };
}

// ── log ──

export type MandateEvent = 'REGISTER' | 'APPROVE' | 'KEY_WRAPPED' | 'QUERY' | 'ANSWER' | 'DENY' | 'REVOKE' | 'RENEW';
export type MandateLogEntry = { seq: number; ts: number; event: MandateEvent; mandate_id: string; actor: string; detail: Record<string, unknown>; prev_hash: string; hash: string };
const GENESIS = '0'.repeat(64);

/** Append-only, hash-chained. Holds requests and decisions (ids, hashes, counts), never an opening. */
export class MandateLog {
  private entries: MandateLogEntry[] = [];
  constructor(private file: string, private now: () => number = () => Math.floor(Date.now() / 1000)) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    if (fs.existsSync(file)) {
      const v = MandateLog.verify(file);
      if (!v.ok) throw new Error(`mandate log failed verification: ${v.error}`);
      this.entries = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
    }
  }
  append(event: MandateEvent, mandate_id: string, actor: string, detail: Record<string, unknown>): MandateLogEntry {
    for (const k of ['value', 'blinding', 'salt', 'openings', 'records', 'key']) if (k in detail) throw new Error(`the mandate log never holds ${k}`);
    const prev = this.entries.length ? this.entries[this.entries.length - 1].hash : GENESIS;
    const base = { seq: this.entries.length, ts: this.now(), event, mandate_id, actor, detail, prev_hash: prev };
    const e: MandateLogEntry = { ...base, hash: sha(prev + canonical(base)) };
    fs.appendFileSync(this.file, JSON.stringify(e) + '\n', { mode: 0o600 });
    this.entries.push(e);
    return e;
  }
  get head() { return this.entries.length ? this.entries[this.entries.length - 1].hash : GENESIS; }
  all() { return [...this.entries]; }
  static verify(file: string): { ok: boolean; entries: number; error?: string } {
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
    let prev = GENESIS;
    for (let i = 0; i < lines.length; i++) {
      const { hash, ...base } = JSON.parse(lines[i]) as MandateLogEntry;
      if (base.seq !== i) return { ok: false, entries: lines.length, error: `seq mismatch at ${i}` };
      if (base.prev_hash !== prev) return { ok: false, entries: lines.length, error: `broken link at ${i}` };
      if (sha(prev + canonical(base)) !== hash) return { ok: false, entries: lines.length, error: `hash mismatch at ${i}` };
      prev = hash;
    }
    return { ok: true, entries: lines.length };
  }
}
