/**
 * Travel Rule payload between VASPs (src/travel-rule/payload.ts): seal for the beneficiary VASP,
 * open, check against the gate's party roots, signed receipt. No network.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  checkPayload, seal, open, envelopeHash, makeReceipt, verifyReceipt, generateVaspKeys, directoryEntry, loadVaspKeys,
  partyFromWitness, rootOfWitness, checkAgainstRoots, identifierHashes, normalize,
  PAYLOAD_FORMAT, type Payload, type DirectoryEntry,
} from '../src/travel-rule/payload.js';

const h = (s: string) => createHash('sha256').update(s).digest('hex');
const rnd = () => randomBytes(32).toString('hex');
const NOW = 1_800_000_000;
const A = generateVaspKeys(h('vasp:A')), B = generateVaspKeys(h('vasp:B')), C = generateVaspKeys(h('vasp:C'));
const DIR: DirectoryEntry[] = [A, B, C].map((k) => directoryEntry(k, NOW - 86400, NOW + 86400 * 365));

// the gate witness as the gateway builds it (pilot-gateway journey/midnight-transfer.ts party())
function witness(raw: any, vasp: string) {
  const salt = rnd();
  const name_hash = createHash('sha256').update(Buffer.concat([Buffer.from(salt, 'hex'), Buffer.from(raw.name.normalize('NFKC').trim().toLowerCase(), 'utf8')])).digest('hex');
  return { name_hash, account_hash: h(normalize.account(raw.account)), doc_hash: raw.document ? h(normalize.document(raw.document)) : '0'.repeat(64), vasp_id: vasp, salt };
}
const RAW_O = { name: 'Maria  Clara Silva', account: '0xAbCdEf0000000000000000000000000000000001', document: { type: 'CPF' as const, number: '123.456.789-09', country: 'BR' } };
const RAW_B = { name: 'ACME Pagamentos Ltda', account: 'GBENEFICIARYSTELLARADDRESS', document: null };
const WO = witness(RAW_O, A.vasp_id), WB = witness(RAW_B, B.vasp_id);
const P: Payload = {
  format: PAYLOAD_FORMAT, transfer_id: h('transfer:1'), gate: h('gate'), originating_vasp: A.vasp_id, beneficiary_vasp: B.vasp_id,
  originator: partyFromWitness(RAW_O, WO), beneficiary: partyFromWitness(RAW_B, WB),
};
const ROOTS = { originator_root: rootOfWitness(WO), beneficiary_root: rootOfWitness(WB) };

describe('travel rule payload between VASPs', () => {
  it('seal -> open round trip; the opened payload reproduces the gate roots', () => {
    const e = seal(P, A, DIR, NOW);
    const got = open(e, B, DIR, NOW + 5);
    assert.deepEqual(got, P);
    assert.deepEqual(checkAgainstRoots(got, ROOTS), { originator: true, beneficiary: true });
    assert.equal(identifierHashes(got.beneficiary).doc_hash, '0'.repeat(64));
  });

  it('the envelope shows only the public header: no name, account, document or blinding in clear', () => {
    const e = seal(P, A, DIR, NOW);
    const s = JSON.stringify(e);
    for (const leak of ['Silva', 'Maria', '0xabcdef', '0xAbCdEf', '12345678909', 'ACME', 'GBENEFICIARY', WO.salt, WB.salt]) assert.ok(!s.includes(leak), leak);
    assert.deepEqual(Object.keys(e.header).sort(), ['created_at', 'beneficiary_vasp', 'format', 'gate', 'originating_vasp', 'recipient_key_id', 'sender_key_id', 'transfer_id'].sort());
  });

  it('a changed field no longer opens against the roots', () => {
    const forged = structuredClone(P);
    forged.originator.account = '0xabcdef0000000000000000000000000000000002';
    assert.deepEqual(checkAgainstRoots(forged, ROOTS), { originator: false, beneficiary: true });
    forged.originator = { ...P.originator, name: 'Maria Clara Silva' };   // inner whitespace is not collapsed
    assert.deepEqual(checkAgainstRoots(forged, ROOTS), { originator: false, beneficiary: true });
    const swapped = { ...P, originator: P.beneficiary, beneficiary: P.originator };
    assert.deepEqual(checkAgainstRoots(swapped as Payload, ROOTS), { originator: false, beneficiary: false });
  });

  it('refuses tampered ciphertext, a swapped header, a forged signature, the wrong recipient', () => {
    const e = seal(P, A, DIR, NOW);
    const ct = Buffer.from(e.ciphertext, 'base64'); ct[3] ^= 1;
    assert.throws(() => open({ ...e, ciphertext: ct.toString('base64') }, B, DIR, NOW), /signature/);
    // re-signed by the sender but header swapped: AAD no longer matches
    assert.throws(() => open({ ...e, header: { ...e.header, transfer_id: h('transfer:2') } }, B, DIR, NOW), /signature|decrypt/);
    assert.throws(() => open({ ...e, sender_sig: 'aa'.repeat(64) }, B, DIR, NOW), /signature/);
    assert.throws(() => open(e, C, DIR, NOW), /another VASP/);
    // C impersonates A: signs with its own key, A's key id in the header
    assert.throws(() => seal(P, { ...C, vasp_id: A.vasp_id }, DIR, NOW), /directory/);
  });

  it('allowlist: extra fields, missing name, bad VASP binding are refused (data minimisation)', () => {
    assert.match(checkPayload({ ...P, amount_cents: 100 }).join(), /amount_cents is not an allowed field/);
    assert.match(checkPayload({ ...P, originator: { ...P.originator, birth_date: '1990-01-01' } }).join(), /birth_date/);
    assert.match(checkPayload({ ...P, originator: { ...P.originator, name: ' ' } }).join(), /name is required/);
    assert.match(checkPayload({ ...P, originator: { ...P.originator, document: undefined } }).join(), /document is required/);
    assert.match(checkPayload({ ...P, beneficiary: { ...P.beneficiary, salt: P.originator.salt } }).join(), /salts must differ/);
    assert.match(checkPayload({ ...P, originating_vasp: C.vasp_id }).join(), /originating_vasp/);
    assert.throws(() => seal({ ...P, amount_cents: 1 } as any, A, DIR, NOW), /payload invalid/);
    assert.throws(() => seal(P, B, DIR, NOW), /only the originating VASP/);
  });

  it('the sender cannot put values that differ from the gate witness', () => {
    assert.throws(() => partyFromWitness({ ...RAW_O, account: '0xabcdef0000000000000000000000000000000009' }, WO), /account_hash/);
    // gateway normalization: EVM address case, document punctuation and name case do not matter;
    // a non-numeric document and a non-EVM account stay as sent
    assert.doesNotThrow(() => partyFromWitness({ ...RAW_O, name: ' MARIA  CLARA SILVA ', account: RAW_O.account.toLowerCase(), document: { ...RAW_O.document, number: '12345678909' } }, WO));
    assert.equal(normalize.document({ number: 'AB-123' }), 'AB-123');
    // letters keep distinct passports apart; type is checked against the number
    assert.notEqual(identifierHashes({ ...P.originator, document: { type: 'PASSPORT', number: 'AB1234' } }).doc_hash, identifierHashes({ ...P.originator, document: { type: 'PASSPORT', number: 'XY1234' } }).doc_hash);
    assert.match(checkPayload({ ...P, originator: { ...P.originator, document: { type: 'CNPJ', number: '123.456.789-09' } } }).join(), /CNPJ has 14 digits/);
    assert.match(checkPayload({ ...P, originator: { ...P.originator, document: { type: 'CPF', number: '123.456.789-09', country: 'PT' } } }).join(), /country BR/);
    assert.equal(normalize.account('GBenef'), 'GBenef');
    // name_hash is salted with the party salt
    assert.notEqual(identifierHashes({ ...P.originator, salt: rnd() }).name_hash, WO.name_hash);
  });

  it('directory: expired or rotated keys refuse; a sealed envelope keeps opening under its own key', () => {
    const e = seal(P, A, DIR, NOW);
    assert.throws(() => seal(P, A, DIR, NOW + 86400 * 400), /no valid directory key/);
    const B2 = { ...generateVaspKeys(B.vasp_id) };
    const rotated = DIR.map((d) => (d.vasp_id === B.vasp_id ? { ...d, valid_until: NOW + 10 } : d)).concat(directoryEntry(B2, NOW + 10, NOW + 86400 * 365));
    assert.deepEqual(open(e, B, rotated, NOW + 20), P);
    assert.throws(() => open(e, B2, rotated, NOW + 20), /another key/);
  });

  it('receipt: signed by the beneficiary VASP, bound to the envelope, no personal data', () => {
    const e = seal(P, A, DIR, NOW);
    const ok = makeReceipt(e, B, DIR, 'ACCEPTED', NOW + 1);
    assert.equal(ok.envelope_hash, envelopeHash(e));
    assert.equal(verifyReceipt(ok, e, DIR), true);
    assert.equal(verifyReceipt({ ...ok, result: 'REJECTED' }, e, DIR), false);
    assert.equal(verifyReceipt(ok, seal(P, A, DIR, NOW), DIR), false);
    const no = makeReceipt(e, B, DIR, 'REJECTED', NOW + 1, 'ROOT_MISMATCH');
    assert.equal(verifyReceipt(no, e, DIR), true);
    assert.throws(() => makeReceipt(e, B, DIR, 'REJECTED', NOW), /needs a reason/);
    assert.ok(!JSON.stringify(ok).includes('Silva'));
  });

  it('private keys load only from a mode-600 file', () => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'trp-'));
    const f = path.join(d, 'keys.json');
    fs.writeFileSync(f, JSON.stringify(A), { mode: 0o644 });
    assert.throws(() => loadVaspKeys(f), /mode 600/);
    fs.chmodSync(f, 0o600);
    assert.equal(loadVaspKeys(f).vasp_id, A.vasp_id);
    fs.rmSync(d, { recursive: true });
  });
});
