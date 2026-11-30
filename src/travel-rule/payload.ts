/**
 * Travel Rule payload between VASPs (FATF R.16): the originator and beneficiary data that the
 * originating VASP must send to the beneficiary VASP, encrypted end to end for the receiving
 * institution, signed by the sender, and checked by the receiver against the commitments the
 * TravelRuleGate holds on chain (originator_root / beneficiary_root).
 *
 *   payload  dpo2u.travel-rule-payload/1   IVMS101-shaped subset, strict allowlist (no extra fields)
 *   envelope dpo2u.travel-rule-envelope/1  ECIES: X25519 + HKDF-SHA256 + AES-256-GCM, header as AAD,
 *                                          Ed25519 signature of the sending VASP over the envelope
 *   receipt  dpo2u.travel-rule-receipt/1   signed by the receiving VASP: ACCEPTED / REJECTED + reason
 *
 * Who sees what (LGPD/GDPR): the ledger, the agent queue, the gateway and any log see only the
 * envelope hash and the public header (transfer id, gate, the two VASP ids, the key ids).
 * Only the receiving VASP's private key opens the payload. Each party carries its four plain values
 * and its salt (needed to rebuild the salted name hash and the commitments). No amount, no score, no
 * field outside the allowlist.
 *
 * Pure Node (node:crypto) + compact-runtime hashes; no network, no transaction.
 */
import { createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import * as fs from 'node:fs';
import { CompactTypeBytes, CompactTypeVector, persistentCommit, persistentHash } from '@midnight-ntwrk/compact-runtime';
import { canonicalJson } from '../../scripts/lib/verdict.js';

export const PAYLOAD_FORMAT = 'dpo2u.travel-rule-payload/1';
export const ENVELOPE_FORMAT = 'dpo2u.travel-rule-envelope/1';
export const RECEIPT_FORMAT = 'dpo2u.travel-rule-receipt/1';
const HKDF_INFO = Buffer.from('dpo2u/travel-rule-payload/1');

const HEX64 = /^[0-9a-f]{64}$/;
const ZERO32 = '0'.repeat(64);
const sha256hex = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

// ---------------------------------------------------------------------------------------------
// Payload
// ---------------------------------------------------------------------------------------------

export const DOCUMENT_TYPES = ['CPF', 'CNPJ', 'PASSPORT', 'NATIONAL_ID', 'LEI', 'TAX_ID'] as const;
export type DocumentType = (typeof DOCUMENT_TYPES)[number];

/**
 * One party as the receiving VASP needs it to rebuild the gate's party_root. The party salt is sent:
 * the gateway salts name_hash with it, and the counterparty receives all four fields anyway (the
 * "blindings only, never the salt" rule is for scoped disclosure grants, where a supervisor may see
 * some fields and not others). The salt is random per party and per transfer.
 */
export type PartyData = {
  salt: string;                 // hex64, the party salt from the gate witness
  name: string;                 // IVMS101 legal name as one string (natural person or legal entity), max 300
  account: string;              // the account or wallet address used in this transfer
  document: { type: DocumentType; number: string; country?: string } | null;  // null: not given (zero hash on chain)
  vasp: string;                 // hex64, the party's VASP id (PsavPassport id) as committed on chain
};
export type Payload = {
  format: typeof PAYLOAD_FORMAT;
  transfer_id: string;        // hex64, the TravelRuleGate transfer id
  gate: string;               // hex64, the TravelRuleGate address
  originating_vasp: string;   // hex64 vasp id
  beneficiary_vasp: string;   // hex64 vasp id
  originator: PartyData;
  beneficiary: PartyData;
};

const ALLOWED: Record<string, readonly string[]> = {
  payload: ['format', 'transfer_id', 'gate', 'originating_vasp', 'beneficiary_vasp', 'originator', 'beneficiary'],
  party: ['salt', 'name', 'account', 'document', 'vasp'],
  document: ['type', 'number', 'country'],
};
function only(where: string, o: any, keys: readonly string[], errs: string[]) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) { errs.push(`${where} must be an object`); return false; }
  for (const k of Object.keys(o)) if (!keys.includes(k)) errs.push(`${where}.${k} is not an allowed field (data minimisation)`);
  return true;
}
const nonEmpty = (s: unknown, max = 256) => typeof s === 'string' && s.trim().length > 0 && s.length <= max;

/** Problems with a payload; empty when valid. Unknown fields anywhere are refused. */
export function checkPayload(p: any): string[] {
  const e: string[] = [];
  if (!only('payload', p, ALLOWED.payload, e)) return e;
  if (p.format !== PAYLOAD_FORMAT) e.push(`format must be ${PAYLOAD_FORMAT}`);
  for (const k of ['transfer_id', 'gate', 'originating_vasp', 'beneficiary_vasp']) if (!HEX64.test(String(p[k]))) e.push(`${k} must be 32 bytes of lowercase hex`);
  for (const side of ['originator', 'beneficiary'] as const) {
    const q = p[side];
    if (!only(side, q, ALLOWED.party, e)) continue;
    if (!HEX64.test(String(q.salt)) || q.salt === ZERO32) e.push(`${side}.salt must be 32 non-zero bytes of hex`);
    if (!nonEmpty(q.name, 300)) e.push(`${side}.name is required (FATF R.16), at most 300 characters`);
    if (!nonEmpty(q.account)) e.push(`${side}.account is required`);
    if (!HEX64.test(String(q.vasp))) e.push(`${side}.vasp must be the 32-byte VASP id`);
    if (q.document === undefined) e.push(`${side}.document is required (null when not given)`);
    else if (q.document !== null && only(`${side}.document`, q.document, ALLOWED.document, e)) {
      if (!DOCUMENT_TYPES.includes(q.document.type)) e.push(`${side}.document.type must be one of ${DOCUMENT_TYPES.join(', ')}`);
      if (!nonEmpty(q.document.number)) e.push(`${side}.document.number is required`);
      else {
        // The on-chain doc_hash covers the number only (the gateway's and the sanctions provider's
        // format), so type and country are signed by the sender but not proven: check they are at
        // least consistent with the number.
        const digits = String(q.document.number).replace(/\D/g, '');
        if (q.document.type === 'CPF' && digits.length !== 11) e.push(`${side}.document: a CPF has 11 digits`);
        if (q.document.type === 'CNPJ' && digits.length !== 14) e.push(`${side}.document: a CNPJ has 14 digits`);
        if (q.document.type === 'LEI' && !/^[0-9A-Z]{20}$/.test(nfkc(q.document.number).toUpperCase())) e.push(`${side}.document: an LEI has 20 alphanumeric characters`);
        if ((q.document.type === 'CPF' || q.document.type === 'CNPJ') && q.document.country !== undefined && q.document.country !== 'BR') e.push(`${side}.document: ${q.document.type} is a Brazilian document (country BR)`);
      }
      if (q.document.country !== undefined && !/^[A-Z]{2}$/.test(q.document.country)) e.push(`${side}.document.country must be ISO 3166-1 alpha-2`);
    }
  }
  if (!e.length) {
    if (p.originator.vasp !== p.originating_vasp) e.push('originator.vasp must equal originating_vasp');
    if (p.beneficiary.vasp !== p.beneficiary_vasp) e.push('beneficiary.vasp must equal beneficiary_vasp');
    if (p.originator.salt === p.beneficiary.salt) e.push('originator and beneficiary salts must differ');
  }
  return e;
}

// ---------------------------------------------------------------------------------------------
// Identifier hashes and the on-chain commitments (TravelRuleGate party_root, recomputed here)
// ---------------------------------------------------------------------------------------------

const nfkc = (s: string) => s.normalize('NFKC').trim();
/**
 * Normalization exactly as the gateway (DPO2U pilot-gateway, journey/midnight-transfer.ts party()):
 * name: NFKC + trim + lowercase (inner whitespace kept); account: NFKC + trim, EVM 0x+40hex lowercased,
 * anything else as sent (Solana stays case-sensitive); document: NFKC + trim, reduced to its digits when
 * it is only digits and punctuation, otherwise as sent.
 */
export const normalize = {
  name: (n: string) => nfkc(n).toLowerCase(),
  account: (a: string) => { const t = nfkc(a); return /^0x[0-9a-fA-F]{40}$/.test(t) ? t.toLowerCase() : t; },
  document: (d: { number: string }) => { const t = nfkc(d.number); return /^[\d\p{P}\s]+$/u.test(t) ? t.replace(/\D/g, '') : t; },
};
/** name_hash = sha256(salt || utf8(norm(name))) (salted, gateway rule); account and document hashes are unsalted (screened against the list). */
export function identifierHashes(q: PartyData): { name_hash: string; account_hash: string; doc_hash: string; vasp_id: string } {
  return {
    name_hash: sha256hex(Buffer.concat([Buffer.from(q.salt, 'hex'), Buffer.from(normalize.name(q.name), 'utf8')])),
    account_hash: sha256hex(normalize.account(q.account)),
    doc_hash: q.document ? sha256hex(normalize.document(q.document)) : ZERO32,
    vasp_id: q.vasp,
  };
}

const B32 = new CompactTypeBytes(32);
const V4 = new CompactTypeVector(4, B32);
const u8 = (h: string) => new Uint8Array(Buffer.from(h, 'hex'));
/** Compact pad(32, s): UTF-8 bytes, zero padded to 32. */
const pad32 = (s: string) => { const b = new Uint8Array(32); b.set(Buffer.from(s, 'utf8')); return b; };
export const FIELD_LABELS = { name: pad32('name'), account: pad32('account'), document: pad32('document'), vasp: pad32('vasp') } as const;

/** TravelRuleGate.field_commit_blinded(v, blinding). */
export const fieldCommitBlinded = (v: string, blinding: string) => Buffer.from(persistentCommit(B32, u8(v), u8(blinding))).toString('hex');
/** TravelRuleGate.root_of(c0..c3). */
export const rootOf = (c: string[]) => Buffer.from(persistentHash(V4, c.map(u8))).toString('hex');
/** TravelRuleGate.field_blinding(salt, label). */
export const fieldBlinding = (salt: string, label: Uint8Array) => Buffer.from(persistentHash(new CompactTypeVector(2, B32), [u8(salt), label])).toString('hex');

/** TravelRuleGate.party_root(p) from the gate witness of one party (hashes + salt). */
export function rootOfWitness(w: { name_hash: string; account_hash: string; doc_hash: string; vasp_id: string; salt: string }): string {
  const c = (v: string, l: Uint8Array) => fieldCommitBlinded(v.toLowerCase(), fieldBlinding(w.salt, l));
  return rootOf([c(w.name_hash, FIELD_LABELS.name), c(w.account_hash, FIELD_LABELS.account), c(w.doc_hash, FIELD_LABELS.document), c(w.vasp_id, FIELD_LABELS.vasp)]);
}
/** The party root the gate stored, recomputed from the payload's plain values and salt. */
export const partyRoot = (q: PartyData) => rootOfWitness({ ...identifierHashes(q), salt: q.salt });

/** Whether each party reproduces the root the gate holds for this transfer. */
export function checkAgainstRoots(p: Payload, roots: { originator_root: string; beneficiary_root: string }) {
  return {
    originator: partyRoot(p.originator) === roots.originator_root.toLowerCase(),
    beneficiary: partyRoot(p.beneficiary) === roots.beneficiary_root.toLowerCase(),
  };
}

/**
 * The sender's side: one party from the gate witness it already holds and the plain values. Refuses
 * values whose hashes differ from the witness, so a payload never disagrees with what was proven.
 */
export function partyFromWitness(raw: { name: string; account: string; document: PartyData['document'] },
  w: { name_hash: string; account_hash: string; doc_hash: string; vasp_id: string; salt: string }): PartyData {
  const q: PartyData = { salt: w.salt.toLowerCase(), name: raw.name, account: raw.account, document: raw.document, vasp: w.vasp_id.toLowerCase() };
  const h = identifierHashes(q);
  for (const k of ['name_hash', 'account_hash', 'doc_hash'] as const) if (h[k] !== w[k].toLowerCase()) throw new Error(`${k} of the plain value differs from the gate witness (normalization?)`);
  return q;
}

// ---------------------------------------------------------------------------------------------
// VASP keys and directory
// ---------------------------------------------------------------------------------------------

/** A VASP's public entry: X25519 key to receive payloads, Ed25519 key to sign envelopes and receipts. */
export type DirectoryEntry = { vasp_id: string; enc_pub: string; sig_pub: string; key_id: string; valid_from: number; valid_until: number };
export type VaspKeys = { vasp_id: string; enc_priv: string; sig_priv: string; enc_pub: string; sig_pub: string };

const b64u = (b: Buffer) => b.toString('base64url');
const rawPub = (k: KeyObject) => Buffer.from(k.export({ format: 'jwk' }).x as string, 'base64url');
const rawPriv = (k: KeyObject) => Buffer.from(k.export({ format: 'jwk' }).d as string, 'base64url');
const pubKey = (crv: 'X25519' | 'Ed25519', raw: string) => createPublicKey({ key: { kty: 'OKP', crv, x: b64u(Buffer.from(raw, 'hex')) }, format: 'jwk' });
const privKey = (crv: 'X25519' | 'Ed25519', raw: string, pub: string) => createPrivateKey({ key: { kty: 'OKP', crv, d: b64u(Buffer.from(raw, 'hex')), x: b64u(Buffer.from(pub, 'hex')) }, format: 'jwk' });

export const keyIdOf = (enc_pub: string, sig_pub: string) => sha256hex(Buffer.concat([Buffer.from('dpo2u/vasp-key/1'), Buffer.from(enc_pub, 'hex'), Buffer.from(sig_pub, 'hex')])).slice(0, 32);

export function generateVaspKeys(vasp_id: string): VaspKeys {
  if (!HEX64.test(vasp_id)) throw new Error('vasp_id must be 32 bytes of lowercase hex');
  const e = generateKeyPairSync('x25519'), s = generateKeyPairSync('ed25519');
  return { vasp_id, enc_priv: rawPriv(e.privateKey).toString('hex'), sig_priv: rawPriv(s.privateKey).toString('hex'), enc_pub: rawPub(e.publicKey).toString('hex'), sig_pub: rawPub(s.publicKey).toString('hex') };
}
export const directoryEntry = (k: VaspKeys, valid_from: number, valid_until: number): DirectoryEntry =>
  ({ vasp_id: k.vasp_id, enc_pub: k.enc_pub, sig_pub: k.sig_pub, key_id: keyIdOf(k.enc_pub, k.sig_pub), valid_from, valid_until });

/** Private keys come from a mode-600 file only (same rule as the disclosure issuer key). */
export function loadVaspKeys(file: string): VaspKeys {
  if ((fs.statSync(file).mode & 0o077) !== 0) throw new Error(`key file ${file} must be mode 600`);
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

/** The entry valid for this VASP at time `now`; exactly one must be. */
export function lookup(dir: DirectoryEntry[], vasp_id: string, now: number): DirectoryEntry {
  const hits = dir.filter((d) => d.vasp_id === vasp_id && d.valid_from <= now && now < d.valid_until);
  if (hits.length !== 1) throw new Error(`${hits.length ? 'more than one' : 'no'} valid directory key for VASP ${vasp_id}`);
  if (hits[0].key_id !== keyIdOf(hits[0].enc_pub, hits[0].sig_pub)) throw new Error(`directory entry for ${vasp_id} has a wrong key_id`);
  return hits[0];
}

// ---------------------------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------------------------

/** Public part of the envelope; it is the AES-GCM additional data, so it cannot be swapped. */
export type Header = { format: typeof ENVELOPE_FORMAT; transfer_id: string; gate: string; originating_vasp: string; beneficiary_vasp: string; recipient_key_id: string; sender_key_id: string; created_at: number };
export type Envelope = { header: Header; eph_pub: string; nonce: string; ciphertext: string; tag: string; sender_sig: string };

const aeadKey = (shared: Buffer, eph_pub: string, recipient_pub: string) =>
  Buffer.from(hkdfSync('sha256', shared, Buffer.concat([Buffer.from(eph_pub, 'hex'), Buffer.from(recipient_pub, 'hex')]), HKDF_INFO, 32));
const signedPart = (e: Omit<Envelope, 'sender_sig'>) => Buffer.from(canonicalJson(e));

/** sha256 of the canonical envelope: the only thing a queue, ledger, gateway or log may hold. */
export const envelopeHash = (e: Envelope) => sha256hex(canonicalJson(e));

export function seal(p: Payload, sender: VaspKeys, dir: DirectoryEntry[], now: number): Envelope {
  const errs = checkPayload(p);
  if (errs.length) throw new Error('payload invalid: ' + errs.join('; '));
  if (sender.vasp_id !== p.originating_vasp) throw new Error('only the originating VASP seals the payload');
  const to = lookup(dir, p.beneficiary_vasp, now);
  const from = lookup(dir, p.originating_vasp, now);
  if (from.sig_pub !== sender.sig_pub) throw new Error("the sender's signing key is not the one in the directory");
  const header: Header = { format: ENVELOPE_FORMAT, transfer_id: p.transfer_id, gate: p.gate, originating_vasp: p.originating_vasp, beneficiary_vasp: p.beneficiary_vasp, recipient_key_id: to.key_id, sender_key_id: from.key_id, created_at: now };
  const eph = generateKeyPairSync('x25519');
  const eph_pub = rawPub(eph.publicKey).toString('hex');
  const key = aeadKey(diffieHellman({ privateKey: eph.privateKey, publicKey: pubKey('X25519', to.enc_pub) }), eph_pub, to.enc_pub);
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(Buffer.from(canonicalJson(header)));
  const ct = Buffer.concat([c.update(Buffer.from(canonicalJson(p))), c.final()]);
  const body = { header, eph_pub, nonce: nonce.toString('hex'), ciphertext: ct.toString('base64'), tag: c.getAuthTag().toString('hex') };
  const sender_sig = sign(null, signedPart(body), privKey('Ed25519', sender.sig_priv, sender.sig_pub)).toString('hex');
  return { ...body, sender_sig };
}

/**
 * The receiving VASP's side: checks the sender's signature against the directory, decrypts, checks
 * the payload against the header and the allowlist. Throws on any failure (a tampered or misaddressed
 * envelope never yields data).
 */
export function open(e: Envelope, recipient: VaspKeys, dir: DirectoryEntry[], now: number): Payload {
  const h = e.header;
  if (h?.format !== ENVELOPE_FORMAT) throw new Error(`header.format must be ${ENVELOPE_FORMAT}`);
  if (recipient.vasp_id !== h.beneficiary_vasp) throw new Error('this envelope is addressed to another VASP');
  const me = lookup(dir, recipient.vasp_id, h.created_at);
  if (me.key_id !== h.recipient_key_id || me.enc_pub !== recipient.enc_pub) throw new Error('this envelope was sealed for another key of this VASP');
  const from = lookup(dir, h.originating_vasp, h.created_at);
  if (from.key_id !== h.sender_key_id) throw new Error('sender key id does not match the directory');
  if (h.created_at > now + 300) throw new Error('envelope created in the future');
  const { sender_sig, ...body } = e;
  if (!/^[0-9a-f]{128}$/.test(String(sender_sig)) || !verify(null, signedPart(body), pubKey('Ed25519', from.sig_pub), Buffer.from(sender_sig, 'hex'))) throw new Error('sender signature does not verify');
  const key = aeadKey(diffieHellman({ privateKey: privKey('X25519', recipient.enc_priv, recipient.enc_pub), publicKey: pubKey('X25519', e.eph_pub) }), e.eph_pub, recipient.enc_pub);
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(e.nonce, 'hex'));
  d.setAAD(Buffer.from(canonicalJson(h)));
  d.setAuthTag(Buffer.from(e.tag, 'hex'));
  let p: Payload;
  try { p = JSON.parse(Buffer.concat([d.update(Buffer.from(e.ciphertext, 'base64')), d.final()]).toString('utf8')); }
  catch { throw new Error('payload does not decrypt (tampered or wrong key)'); }
  const errs = checkPayload(p);
  if (errs.length) throw new Error('payload invalid: ' + errs.join('; '));
  for (const k of ['transfer_id', 'gate', 'originating_vasp', 'beneficiary_vasp'] as const) if (p[k] !== h[k]) throw new Error(`payload ${k} differs from the header`);
  return p;
}

// ---------------------------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------------------------

export const REJECT_REASONS = ['ROOT_MISMATCH', 'INVALID_PAYLOAD', 'SANCTIONS_HIT', 'UNKNOWN_BENEFICIARY', 'OTHER'] as const;
/** On-chain acknowledgement carried by an ACCEPTED receipt (scripts/lib/transfer-ack.ts, TravelRuleGate v13). */
export type ReceiptAck = { transfer_id: string; envelope_hash: string; originator_root: string; key: { x: string; y: string }; signature: { announcement: { x: string; y: string }; response: string } };
export type Receipt = { format: typeof RECEIPT_FORMAT; transfer_id: string; gate: string; envelope_hash: string; beneficiary_vasp: string; key_id: string; result: 'ACCEPTED' | 'REJECTED'; reason?: (typeof REJECT_REASONS)[number]; ack?: ReceiptAck; received_at: number; sig: string };

/** Signed by the receiving VASP; holds no personal data (it may travel back through the gateway). */
export function makeReceipt(e: Envelope, me: VaspKeys, dir: DirectoryEntry[], result: Receipt['result'], now: number, reason?: Receipt['reason'], ack?: ReceiptAck): Receipt {
  if (result === 'REJECTED' && !reason) throw new Error('a rejection needs a reason');
  if (ack && (result !== 'ACCEPTED' || ack.transfer_id !== e.header.transfer_id || ack.envelope_hash !== envelopeHash(e))) throw new Error('an on-chain acknowledgement goes only on an ACCEPTED receipt for this envelope');
  if (result === 'ACCEPTED' && reason) throw new Error('an acceptance carries no reason');
  if (reason && !REJECT_REASONS.includes(reason)) throw new Error(`reason must be one of ${REJECT_REASONS.join(', ')}`);
  const entry = lookup(dir, me.vasp_id, now);
  const r = { format: RECEIPT_FORMAT, transfer_id: e.header.transfer_id, gate: e.header.gate, envelope_hash: envelopeHash(e), beneficiary_vasp: me.vasp_id, key_id: entry.key_id, result, reason, ack, received_at: now } as Omit<Receipt, 'sig'>;
  return { ...r, sig: sign(null, Buffer.from(canonicalJson(r)), privKey('Ed25519', me.sig_priv, me.sig_pub)).toString('hex') };
}

/** The originating VASP (or an auditor) checks a receipt against the envelope it sent. */
export function verifyReceipt(r: Receipt, e: Envelope, dir: DirectoryEntry[]): boolean {
  const { sig, ...body } = r;
  if (r.format !== RECEIPT_FORMAT || r.envelope_hash !== envelopeHash(e) || r.transfer_id !== e.header.transfer_id || r.beneficiary_vasp !== e.header.beneficiary_vasp) return false;
  const entry = lookup(dir, r.beneficiary_vasp, r.received_at);
  if (entry.key_id !== r.key_id || !/^[0-9a-f]{128}$/.test(String(sig))) return false;
  return verify(null, Buffer.from(canonicalJson(body)), pubKey('Ed25519', entry.sig_pub), Buffer.from(sig, 'hex'));
}
