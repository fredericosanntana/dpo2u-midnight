/**
 * Legal orders (src/legal-orders): signed hash-chained flow with four eyes, legal hold, secrecy,
 * evidence production pack checked by a third party; C6 audit scope pack. No build needed.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LegalOrderLog, actorKeygen, orderHash, type Actor, type Order } from '../src/legal-orders/orders.js';
import { authorityKeygen, buildOrderPack, checkRecord, decryptPack, produceRecords, verifyOrderPack, type VaultRecord } from '../src/legal-orders/production.js';
import { buildAuditScopePack, sampleOf } from '../src/evidence/audit-scope.js';
import { rootOfWitness } from '../src/travel-rule/payload.js';
import type { Attestation } from '../src/evidence/pack.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const h = (s: string) => createHash('sha256').update(s).digest('hex');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'orders-'));
const T1 = h('transfer:1'), T2 = h('transfer:2');

function setup() {
  const d = tmp();
  const actors = ['intake', 'legal', 'approver', 'operator'] as const;
  const keys: Record<string, string> = {};
  const roster: Actor[] = actors.map((role) => { keys[role] = path.join(d, `${role}.key`); return { id: `ana-${role}`, role, pub: actorKeygen(keys[role]) }; });
  keys.legal2 = path.join(d, 'legal2.key');
  roster.push({ id: 'bia-legal', role: 'legal', pub: actorKeygen(keys.legal2) });
  let now = 1_800_000_000;
  const log = new LegalOrderLog(path.join(d, 'orders.jsonl'), roster, () => now);
  return { d, roster, keys, log, tick: (s: number) => { now += s; }, now: () => now };
}
const order = (kind: Order['kind'], extra: Partial<Order> = {}) => ({
  authority_code: 'BR-TJSP-1VC', order_hash: orderHash(randomBytes(32), Buffer.from('ofício nº 123')), kind,
  scope: { transfer_ids: [T1], parties: ['originator' as const], fields: ['name' as const, 'document' as const] },
  valid_from: 1_799_000_000, valid_until: 1_900_000_000, secrecy_until: 1_850_000_000, ...extra,
});
const CHECKS = { authenticity: true, competence: true, proportionality: true, scope_minimal: true };

describe('legal orders', () => {
  it('full flow: receive, validate, approve, execute, respond, close; log verifies', () => {
    const { log, keys, roster, d } = setup();
    const o = log.receive(order('information'), 'ana-intake', keys.intake);
    log.validate(o.order_id, CHECKS, h('analysis'), 'ana-legal', keys.legal);
    log.approve(o.order_id, 'ana-approver', keys.approver);
    log.execute(o.order_id, { type: 'pack_produced', ref: h('pack') }, 'ana-operator', keys.operator);
    log.respond(o.order_id, h('protocolo'), 'ana-legal', keys.legal);
    log.close(o.order_id, 'ana-legal', keys.legal);
    assert.equal(log.state(o.order_id), 'CLOSED');
    const v = LegalOrderLog.verifyLog(path.join(d, 'orders.jsonl'), roster);
    assert.ok(v.ok, v.error);
    assert.ok(!fs.readFileSync(path.join(d, 'orders.jsonl'), 'utf8').includes('ofício')); // document never in the log
  });

  it('refuses wrong roles, skipped steps, a failed check, and a key that is not the actor\'s', () => {
    const { log, keys } = setup();
    const o = log.receive(order('information'), 'ana-intake', keys.intake);
    assert.throws(() => log.approve(o.order_id, 'ana-approver', keys.approver), /not allowed in state RECEIVED/);
    assert.throws(() => log.validate(o.order_id, CHECKS, h('a'), 'ana-intake', keys.intake), /cannot VALIDATE/);
    assert.throws(() => log.validate(o.order_id, { ...CHECKS, competence: false }, h('a'), 'ana-legal', keys.legal), /competence not passed/);
    assert.throws(() => log.validate(o.order_id, CHECKS, h('a'), 'ana-legal', keys.legal2), /does not belong to ana-legal/);
    assert.throws(() => log.receive({ ...order('information'), scope: { transfer_ids: [T1], parties: [], fields: [] } }, 'ana-intake', keys.intake), /must name the parties and fields/);
    assert.throws(() => log.receive({ ...order('freeze'), authority_code: 'tribunal' }, 'ana-intake', keys.intake), /authority_code/);
  });

  it('four eyes: roles are exclusive and one key cannot act under two ids', () => {
    const { d, roster, keys, log } = setup();
    const o = log.receive(order('information'), 'ana-intake', keys.intake);
    log.validate(o.order_id, CHECKS, h('a'), 'ana-legal', keys.legal);
    assert.throws(() => log.approve(o.order_id, 'ana-legal', keys.legal), /cannot APPROVE/);
    const legalPub = roster.find((a) => a.id === 'ana-legal')!.pub;
    assert.throws(() => new LegalOrderLog(path.join(d, 'x.jsonl'), [...roster, { id: 'ana-as-approver', role: 'approver', pub: legalPub }]), /also another actor's/);
    assert.equal(LegalOrderLog.verifyLog(path.join(d, 'orders.jsonl'), [...roster, { id: 'ana-as-approver', role: 'approver', pub: legalPub }]).ok, false);
  });

  it('tampering, reordering or removing an entry breaks verification', () => {
    const { log, keys, roster, d } = setup();
    const o = log.receive(order('preservation'), 'ana-intake', keys.intake);
    log.validate(o.order_id, CHECKS, h('a'), 'ana-legal', keys.legal);
    log.approve(o.order_id, 'ana-approver', keys.approver);
    const f = path.join(d, 'orders.jsonl');
    const lines = fs.readFileSync(f, 'utf8').trim().split('\n');
    fs.writeFileSync(f, lines.slice(0, 1).concat(lines.slice(2)).join('\n') + '\n');
    assert.equal(LegalOrderLog.verifyLog(f, roster).ok, false);
    const e = JSON.parse(lines[1]); e.detail.note_hash = h('other');
    fs.writeFileSync(f, [lines[0], JSON.stringify(e), lines[2]].join('\n') + '\n');
    assert.match(LegalOrderLog.verifyLog(f, roster).error!, /hash mismatch at 1/);
    assert.throws(() => new LegalOrderLog(f, roster), /failed verification/);
  });

  it('legal hold from receipt until rejected or closed; secrecy delays the notice', () => {
    const { log, keys, tick } = setup();
    const p = log.receive(order('preservation', { scope: { transfer_ids: [T1, T2], parties: [], fields: [] } }), 'ana-intake', keys.intake);
    assert.deepEqual(log.holds(), [T1, T2].sort());
    const i = log.receive(order('information'), 'ana-intake', keys.intake);
    assert.deepEqual(log.holds(), [T1, T2].sort()); // an information order sets no hold
    assert.equal(log.noticeAllowed(i.order_id), false);
    // a hold starts at receipt even when the order's window starts later
    const T3 = h('t3');
    const later = log.receive(order('freeze', { valid_from: 1_890_000_000, scope: { transfer_ids: [T3], parties: [], fields: [] } }), 'ana-intake', keys.intake);
    assert.ok(log.holds().includes(T3));
    log.reject(later.order_id, 'NOT_COMPETENT', h('why'), 'ana-legal', keys.legal);
    log.reject(p.order_id, 'NOT_COMPETENT', h('why'), 'ana-legal', keys.legal);
    assert.deepEqual(log.holds(), []);
    tick(60_000_000);
    assert.equal(log.noticeAllowed(i.order_id), true);
  });

  it('production pack: only what the order names, encrypted to the authority, checked by a third party', () => {
    const { log, keys, roster, d } = setup();
    const o = log.receive(order('information'), 'ana-intake', keys.intake);
    log.validate(o.order_id, CHECKS, h('a'), 'ana-legal', keys.legal);
    log.approve(o.order_id, 'ana-approver', keys.approver);
    const w = (s: string) => ({ name_hash: h(s + 'n'), account_hash: h(s + 'a'), doc_hash: h(s + 'd'), vasp_id: h(s + 'v'), salt: randomBytes(32).toString('hex') });
    const vault: VaultRecord[] = [
      { transfer_id: T1, party: 'originator', witness: w('o1'), clear: { name: 'Maria Clara Silva', document: '12345678909', account: '0xabc' } },
      { transfer_id: T1, party: 'beneficiary', witness: w('b1') },
    ];
    const roots = { [T1]: { originator_root: rootOfWitness(vault[0].witness), beneficiary_root: rootOfWitness(vault[1].witness) } };
    const recs = produceRecords(log.order(o.order_id)!, vault, roots);
    assert.equal(recs.length, 1); // beneficiary not asked
    assert.deepEqual(Object.keys(recs[0].openings).sort(), ['document', 'name']); // account not asked
    assert.ok(!JSON.stringify(recs).includes(vault[0].witness.salt)); // never the party salt
    assert.ok(recs.every(checkRecord));
    assert.throws(() => produceRecords(log.order(o.order_id)!, vault, { [T1]: { ...roots[T1], originator_root: h('x') } }), /does not open the on-chain root/);

    const authKey = path.join(d, 'authority.key');
    const authPub = authorityKeygen(authKey);
    const out = path.join(d, 'pack');
    const m = buildOrderPack({ outDir: out, order: log.order(o.order_id)!, records: recs, authorityPub: authPub, operator: 'ana-operator', operatorKeyFile: keys.operator, orderLogHead: log.head(), generatedAt: '2026-11-30T00:00:00Z' });
    assert.ok(!fs.readFileSync(path.join(out, 'production.enc.json'), 'utf8').includes('Maria')); // encrypted
    const op = roster.find((a) => a.id === 'ana-operator')!.pub;
    assert.deepEqual(verifyOrderPack(out, op), { ok: true, errors: [] });
    const dec = decryptPack(out, authKey);
    assert.equal(dec[0].openings.name!.clear, 'Maria Clara Silva');
    assert.ok(dec.every(checkRecord));
    // tamper with the public part
    const pub = JSON.parse(fs.readFileSync(path.join(out, 'public.json'), 'utf8')); pub.anchors.push({ transfer_id: T1, tx_hash: 'ff', contract: 'x' });
    fs.writeFileSync(path.join(out, 'public.json'), JSON.stringify(pub));
    assert.match(verifyOrderPack(out, op).errors.join(), /hash mismatch public.json/);
    // another authority cannot decrypt
    const other = path.join(d, 'other.key'); authorityKeygen(other);
    assert.throws(() => decryptPack(out, other));
    log.execute(o.order_id, { type: 'pack_produced', ref: m.pack_root }, 'ana-operator', keys.operator);
    assert.throws(() => produceRecords({ ...log.order(o.order_id)!, kind: 'freeze' }, vault, roots), /information order only/);
  });

  it('C6 audit scope pack: scope from the code, deterministic sample, manifest', () => {
    const att = (i: number): Attestation => ({ id: `a${i}`, type: 'travel_rule_verdict', transfer_id: h(`t${i}`), verdict: 'PASS', reason_code: 0,
      originator_root: h(`o${i}`), beneficiary_root: h(`b${i}`), source: 'chain', contract_address: null, tx_hash: null });
    const all = Array.from({ length: 30 }, (_, i) => att(i));
    const s1 = sampleOf(all, { commit: 'abc1234', period: { from: '2026-01-01', to: '2026-12-31' }, size: 5 });
    const s2 = sampleOf([...all].reverse(), { commit: 'abc1234', period: { from: '2026-01-01', to: '2026-12-31' }, size: 5 });
    assert.deepEqual(s1.items.map((x) => x.id), s2.items.map((x) => x.id)); // input order does not matter
    assert.notDeepEqual(s1.items.map((x) => x.id), sampleOf(all, { commit: 'def5678', period: { from: '2026-01-01', to: '2026-12-31' }, size: 5 }).items.map((x) => x.id));
    const out = tmp();
    const m = buildAuditScopePack({ outDir: out, repoRoot: ROOT, contracts: ['TravelRuleGate', 'PsavPassport'], commit: 'abc1234', period: { from: '2026-01-01', to: '2026-12-31' }, attestations: all, sampleSize: 5, generatedAt: '2026-11-30T00:00:00Z', skipCheckoutCheck: true });
    assert.deepEqual(m.files.map((f) => f.path).sort(), ['README.md', 'circuit-gating.json', 'invariants.json', 'sample.json', 'scope.json']);
    const gating = JSON.parse(fs.readFileSync(path.join(out, 'circuit-gating.json'), 'utf8'));
    assert.ok(gating.some((g: any) => g.contract === 'TravelRuleGate' && g.circuit === 'approveDisclosure' && g.gate === 'approver'));
    const scope = JSON.parse(fs.readFileSync(path.join(out, 'scope.json'), 'utf8'));
    assert.equal(scope.contracts.length, 2);
    assert.ok(scope.out_of_scope.length >= 3);
    // without the test flag, the commit must be the checkout's HEAD
    assert.throws(() => buildAuditScopePack({ outDir: out, repoRoot: ROOT, contracts: ['TravelRuleGate'], commit: '0000000', period: { from: 'a', to: 'b' }, attestations: [], sampleSize: 1, generatedAt: 'x' }), /does not match the checkout|not a git checkout/);
    // the sample names its whole population, so an omitted verdict is visible to the auditor
    const sample = JSON.parse(fs.readFileSync(path.join(out, 'sample.json'), 'utf8'));
    assert.equal(sample.population_ids.length, 30);
    assert.match(sample.population_root, /^[0-9a-f]{64}$/);
    assert.throws(() => buildAuditScopePack({ outDir: out, repoRoot: ROOT, contracts: ['TravelRuleGate'], commit: 'main', period: { from: 'a', to: 'b' }, attestations: [], sampleSize: 1, generatedAt: 'x' }), /commit must be/);
  });
});
