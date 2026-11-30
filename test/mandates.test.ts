/**
 * Mandates, off-chain side (src/mandates): scope selection from the private index, viewing key per
 * version, wrapped key, query packages checked against on-chain roots, hash-chained log.
 * Pure Node: no build/ needed. The contract is tested in test/mandate-registry.test.ts.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import {
  MANDATE_FORMAT, checkMandate, scopeCommit, purposeHash, registryArgs, viewingKey, holderKeygen, wrapViewingKey, unwrapViewingKey,
  TransferIndex, queryHash, answerQuery, verifyMandatePack, MandateLog, type Mandate, type Query, type VaultParty, type OnChainMandate,
} from '../src/mandates/mandates.js';
import { rootOfWitness } from '../src/travel-rule/payload.js';

const h = (s: string) => createHash('sha256').update(s).digest('hex');
const T0 = 1_800_000_000;
const MASTER = Buffer.from(h('operator-master-test-only'), 'hex');
const HOLDER = holderKeygen();
const ACC_A = h('account:a'), ACC_B = h('account:b'), ACC_C = h('account:c');
const tid = (n: number) => h('transfer:' + n);

// four transfers: A->B, C->A, B->C (other asset), A->C (outside the window)
const INDEX = new TransferIndex([
  { transfer_id: tid(1), at: T0 + 10, asset: 'BRLx', originator_account_hash: ACC_A, beneficiary_account_hash: ACC_B },
  { transfer_id: tid(2), at: T0 + 20, asset: 'BRLx', originator_account_hash: ACC_C, beneficiary_account_hash: ACC_A },
  { transfer_id: tid(3), at: T0 + 30, asset: 'USDx', originator_account_hash: ACC_B, beneficiary_account_hash: ACC_C },
  { transfer_id: tid(4), at: T0 + 999_999, asset: 'BRLx', originator_account_hash: ACC_A, beneficiary_account_hash: ACC_C },
]);
const accountOf: Record<string, Record<string, string>> = {
  [tid(1)]: { originator: ACC_A, beneficiary: ACC_B }, [tid(2)]: { originator: ACC_C, beneficiary: ACC_A },
  [tid(3)]: { originator: ACC_B, beneficiary: ACC_C }, [tid(4)]: { originator: ACC_A, beneficiary: ACC_C },
};
const VAULT = new Map<string, VaultParty>();
for (const t of [1, 2, 3, 4]) for (const p of ['originator', 'beneficiary'] as const)
  VAULT.set(`${tid(t)}:${p}`, { name_hash: h(`name:${t}:${p}`), account_hash: accountOf[tid(t)][p], doc_hash: h(`doc:${t}:${p}`), vasp_id: h('vasp'), salt: randomBytes(32).toString('hex') });
const vault = (t: string, p: 'originator' | 'beneficiary') => VAULT.get(`${t}:${p}`);
const ROOTS = Object.fromEntries([1, 2, 3, 4].map((t) => [tid(t), { originator: rootOfWitness(vault(tid(t), 'originator')!), beneficiary: rootOfWitness(vault(tid(t), 'beneficiary')!) }]));

const mandate = (x: Partial<Mandate> = {}): Mandate => ({
  format: MANDATE_FORMAT, mandate_id: h('mandate-1'), holder: 'auditor:example (fictitious)', holder_pub: HOLDER.pub,
  scope: { kind: 'account', account_hashes: [ACC_A] }, scope_salt: h('scope-salt'), fields: ['name', 'document'], parties: ['originator', 'beneficiary'],
  valid_from: T0, valid_until: T0 + 86_400, version: 1, budget: 3, legal_basis: 'legal_obligation',
  legal_basis_text: 'Lei 9.613/1998 art. 10 (fictitious audit engagement)', purpose: 'annual AML audit of account A', ...x,
});
const query = (x: Partial<Query> = {}): Query => ({ query_id: h('q1'), mandate_id: h('mandate-1'), from: T0, until: T0 + 86_400, fields: ['name'], ...x });
const onChain = (q: Query, x: Partial<OnChainMandate> = {}): OnChainMandate => ({ status: 2, version: 1, used: 1, budget: 3, query_recorded: true, query_hash: queryHash(q), ...x });

describe('mandates: terms and commitments', () => {
  it('validates the terms; order id only for authority orders', () => {
    assert.deepEqual(checkMandate(mandate()), []);
    assert.ok(checkMandate(mandate({ legal_basis: 'authority_order' })).some((e) => /order_id is required/.test(e)));
    assert.ok(checkMandate(mandate({ fields: [] })).some((e) => /fields/.test(e)));
    assert.ok(checkMandate(mandate({ budget: 0 })).some((e) => /budget/.test(e)));
    assert.ok(checkMandate(mandate({ legal_basis_text: '' })).some((e) => /cite/.test(e)));
  });

  it('scope commitment is salted; purpose hash binds the terms; registry args match', () => {
    assert.notEqual(scopeCommit(mandate()), scopeCommit(mandate({ scope_salt: h('other') })));
    assert.notEqual(purposeHash(mandate()), purposeHash(mandate({ fields: ['name', 'document', 'account'] })));
    const a = registryArgs(mandate(), h('holder-commit'));
    assert.deepEqual([a.scope_kind, a.legal_basis, a.budget, a.order_id], [1, 1, 3, '0'.repeat(64)]);
    assert.equal(a.scope_commit, scopeCommit(mandate()));
  });
});

describe('mandates: private index', () => {
  it('account scope returns only that account\'s side of its transfers, inside the window', () => {
    assert.deepEqual(INDEX.select(mandate()), [
      { transfer_id: tid(1), parties: ['originator'] },
      { transfer_id: tid(2), parties: ['beneficiary'] },
    ].sort((a, b) => a.transfer_id.localeCompare(b.transfer_id)));
  });
  it('asset, period and case scopes', () => {
    assert.deepEqual(INDEX.select(mandate({ scope: { kind: 'asset', asset: 'USDx' } })).map((x) => x.transfer_id), [tid(3)]);
    assert.equal(INDEX.select(mandate({ scope: { kind: 'period' } })).length, 3);
    assert.deepEqual(INDEX.select(mandate({ scope: { kind: 'case', transfer_ids: [tid(2), tid(4)] } })).map((x) => x.transfer_id), [tid(2)]); // tid(4) is outside the window
  });
});

describe('mandates: viewing key', () => {
  it('derived per version and window; wrapped to the holder, who unwraps it', () => {
    const k1 = viewingKey(MASTER, mandate());
    assert.notDeepEqual(k1, viewingKey(MASTER, mandate({ version: 2 })));
    assert.notDeepEqual(k1, viewingKey(MASTER, mandate({ valid_until: T0 + 1 })));
    const w = wrapViewingKey(MASTER, mandate(), purposeHash(mandate()));
    assert.deepEqual(unwrapViewingKey(w, HOLDER.priv), k1);
    assert.throws(() => unwrapViewingKey(w, holderKeygen().priv));
    assert.ok(!JSON.stringify(w).includes(k1.toString('hex')));
    // the key is wrapped only to the holder key the approved terms name
    const other = holderKeygen();
    assert.notEqual(purposeHash(mandate()), purposeHash(mandate({ holder_pub: other.pub })));
    assert.throws(() => wrapViewingKey(MASTER, mandate({ holder_pub: other.pub }), purposeHash(mandate())), /do not match the approved purpose hash/);
  });
});

describe('mandates: query and package', () => {
  const answer = (m = mandate(), q = query(), c?: OnChainMandate, now = T0 + 100) => answerQuery({ master: MASTER, mandate: m, query: q, onChain: c ?? onChain(q), index: INDEX, vault, now });

  it('the holder verifies each opening against the on-chain root; only asked fields, only in-scope parties, no salt', () => {
    const { pack, records } = answer();
    assert.equal(records, 2);
    const out = verifyMandatePack(pack, unwrapViewingKey(wrapViewingKey(MASTER, mandate(), purposeHash(mandate())), HOLDER.priv), ROOTS);
    assert.deepEqual(out.records.map((r) => `${r.transfer_id === tid(1) ? 1 : 2}:${r.party}:${Object.keys(r.openings).join(',')}`).sort(), ['1:originator:name', '2:beneficiary:name']);
    const plain = JSON.stringify(out);
    for (const v of VAULT.values()) assert.ok(!plain.includes(v.salt), 'party salt leaked');
    assert.ok(!plain.includes(vault(tid(1), 'beneficiary')!.name_hash), 'counterparty (third party) leaked');
  });

  it('refuses: not active, other version, query not recorded or altered, fields or window outside the mandate', () => {
    const q = query();
    assert.throws(() => answer(mandate(), q, onChain(q, { status: 3 })), /not active/);
    assert.throws(() => answer(mandate(), q, onChain(q, { version: 2 })), /version 2/);
    assert.throws(() => answer(mandate(), q, onChain(q, { query_recorded: false })), /not recorded/);
    assert.throws(() => answer(mandate(), { ...q, fields: ['name', 'document'] }, onChain(q)), /not recorded on chain with this hash/);
    const qa = query({ fields: ['account'] });
    assert.throws(() => answer(mandate(), qa, onChain(qa)), /outside the mandate/);
    const qw = query({ until: T0 + 90_000 });
    assert.throws(() => answer(mandate(), qw, onChain(qw)), /inside the mandate window/);
    assert.throws(() => answer(mandate(), q, onChain(q), T0 + 86_400), /outside the mandate window/);
  });

  it('a tampered package, a wrong root or another key is caught', () => {
    const { pack } = answer();
    const key = viewingKey(MASTER, mandate());
    assert.throws(() => verifyMandatePack(pack, viewingKey(MASTER, mandate({ version: 2 })), ROOTS));
    assert.throws(() => verifyMandatePack({ ...pack, query_id: h('other') }, key, ROOTS));
    const roots = { ...ROOTS, [tid(1)]: { ...ROOTS[tid(1)], originator: h('not-the-root') } };
    assert.throws(() => verifyMandatePack(pack, key, roots), /do not reproduce the on-chain root/);
  });

  it('a package missing an asked field is refused as incomplete', () => {
    const q = query({ fields: ['name', 'document'] });
    const { pack } = answer(mandate(), q, onChain(q));
    const key = viewingKey(MASTER, mandate());
    const aad = `dpo2u.mandate-pack/1|${pack.mandate_id}|${pack.version}|${pack.query_id}`;
    const d = createDecipheriv('aes-256-gcm', key, Buffer.from(pack.nonce, 'hex'));
    d.setAAD(Buffer.from(aad)); d.setAuthTag(Buffer.from(pack.tag, 'hex'));
    const body = JSON.parse(Buffer.concat([d.update(Buffer.from(pack.ciphertext, 'base64')), d.final()]).toString('utf8'));
    delete body.records[0].openings.document;
    const nonce = randomBytes(12), c = createCipheriv('aes-256-gcm', key, nonce);
    c.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(body))), c.final()]);
    const forged = { ...pack, nonce: nonce.toString('hex'), ciphertext: ct.toString('base64'), tag: c.getAuthTag().toString('hex') };
    assert.throws(() => verifyMandatePack(forged, key, ROOTS), /missing: incomplete package/);
  });
});

describe('mandates: log', () => {
  it('hash-chained; an edit is detected; openings are refused', () => {
    const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'mandates-')), 'mandates.jsonl');
    let t = T0;
    const log = new MandateLog(f, () => t++);
    log.append('REGISTER', h('mandate-1'), 'operator', { purpose_hash: purposeHash(mandate()) });
    log.append('QUERY', h('mandate-1'), 'auditor', { query_id: h('q1'), query_hash: queryHash(query()) });
    log.append('ANSWER', h('mandate-1'), 'operator', { query_id: h('q1'), pack_hash: h('pack'), record_count: 2 });
    assert.deepEqual(MandateLog.verify(f), { ok: true, entries: 3 });
    assert.throws(() => log.append('ANSWER', h('mandate-1'), 'operator', { salt: 'x' }), /never holds salt/);
    const lines = fs.readFileSync(f, 'utf8').trim().split('\n');
    const e = JSON.parse(lines[1]); e.detail.query_hash = h('other');
    fs.writeFileSync(f, [lines[0], JSON.stringify(e), lines[2]].join('\n') + '\n');
    assert.match(MandateLog.verify(f).error!, /hash mismatch at 1/);
    assert.throws(() => new MandateLog(f), /failed verification/);
  });
});
