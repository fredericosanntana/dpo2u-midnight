/**
 * LGPD/GDPR controller kit (src/controller-kit): classification coverage, generated RIPD/DPIA/ROPA,
 * transfer map, DPO signature, mainnet deploy gate and erasure by crypto-shredding. No build needed.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildKit, writeKit, kitContract, dpoKeygen, signKit, verifyKit, checkKitForDeploy, kitHash, readKit, type ControllerConfig } from '../src/controller-kit/kit.js';
import { shredPartyRecord } from '../src/controller-kit/erasure.js';
import { PURPOSES } from '../src/controller-kit/catalog.js';
import { controllerKitGate } from '../scripts/lib/controller-kit-gate.js';
import { rootOfWitness } from '../src/travel-rule/payload.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'kit-'));
const CFG: ControllerConfig = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs/examples/controller.example.json'), 'utf8'));
const ALL = fs.readdirSync(path.join(ROOT, 'compact')).filter((f) => f.endsWith('.compact')).map((f) => f.replace(/\.compact$/, ''));
const AT = '2026-11-30T00:00:00.000Z';

function copyRepo(): string {
  const d = tmp();
  fs.mkdirSync(path.join(d, 'compact'));
  for (const f of fs.readdirSync(path.join(ROOT, 'compact')).filter((x) => x.endsWith('.compact'))) fs.copyFileSync(path.join(ROOT, 'compact', f), path.join(d, 'compact', f));
  return d;
}

describe('controller kit', () => {
  it('classifies every ledger field and witness of every contract', () => {
    for (const n of ALL) assert.doesNotThrow(() => kitContract(ROOT, n), n);
    const gate = kitContract(ROOT, 'TravelRuleGate');
    const cls = (f: string) => gate.fields.find((x) => x.name === f)?.cls;
    assert.equal(cls('originator_data'), 'personal');
    assert.equal(cls('transfer_amount'), 'personal');
    assert.equal(cls('originator_root'), 'pseudonymized');
    assert.equal(cls('sanctions_path'), 'pseudonymized'); // parameterized witness is seen too
    assert.equal(cls('threshold_cents'), 'not_personal');
    // nothing personal in clear is on chain, in any contract
    for (const n of ALL) for (const f of kitContract(ROOT, n).fields) assert.ok(!(f.location === 'chain' && f.cls === 'personal'), `${n}.${f.name}`);
  });

  it('a new unclassified field stops the kit', () => {
    const repo = copyRepo();
    fs.appendFileSync(path.join(repo, 'compact', 'ConsentRegistry.compact'), '\nexport ledger subject_email: Map<Bytes<32>, Bytes<32>>;\n');
    assert.throws(() => kitContract(repo, 'ConsentRegistry'), /unclassified field\(s\) subject_email/);
  });

  it('builds RIPD (PT), DPIA (EN), ROPA, notice and transfer map from the contracts', () => {
    const k = buildKit(ROOT, CFG, { contracts: ['TravelRuleGate', 'PsavPassport', 'DataSubjectRights'], network: 'preview', generatedAt: AT });
    assert.deepEqual(k.purposes, ['counterparty_dd', 'data_subject_rights', 'disclosure', 'travel_rule']);
    const flows = k.transfers.map((t) => `${t.flow}:${t.destination}:${t.mechanism}`);
    assert.ok(flows.includes('travel_rule_payload:BR:same_country'));
    assert.ok(flows.includes('travel_rule_payload:US:anpd_scc'));
    assert.ok(flows.includes('operator_hosting:DE:anpd_scc'));
    assert.ok(flows.some((f) => f.startsWith('midnight_network:')));
    assert.ok(k.risks.some((r) => r.id === 'immutability') && k.risks.some((r) => r.id === 'bruteforce'));
    const d = tmp();
    writeKit(d, k);
    const ripd = fs.readFileSync(path.join(d, 'ripd.pt.md'), 'utf8'), dpia = fs.readFileSync(path.join(d, 'dpia.en.md'), 'utf8');
    assert.match(ripd, /Relatório de Impacto/);
    assert.match(ripd, /`originator_root` \| cadeia \(pública\) \| pseudonimizado/);
    assert.match(dpia, /Data Protection Impact Assessment/);
    assert.match(dpia, /crypto-shredding/);
    assert.match(fs.readFileSync(path.join(d, 'ropa.en.md'), 'utf8'), /Record of processing activities/);
    const notice = fs.readFileSync(path.join(d, 'privacy-notice.pt.md'), 'utf8');
    assert.match(notice, /DataSubjectRights/);
    assert.match(notice, /pseudonimizados: eles continuam sendo dado pessoal/); // no "no personal data" claim when commitments are on chain
    // ROPA lists, per purpose, only the transfers of that purpose
    const ropa = fs.readFileSync(path.join(d, 'ropa.en.md'), 'utf8');
    const section = (name: string) => ropa.split('\n## ').find((x) => x.startsWith(name)) ?? '';
    const tr = k.transfers.find((t) => t.flow === 'travel_rule_payload' && t.destination === 'US')!;
    assert.deepEqual(tr.purposes, ['travel_rule']);
    assert.ok(section(k.purpose_terms.travel_rule.name.en).includes('US ('));
    assert.ok(!section(k.purpose_terms.data_subject_rights.name.en).includes('US ('));
  });

  it('refuses a transfer without a mechanism and cooperation for non-authorities', () => {
    assert.throws(() => buildKit(ROOT, { ...CFG, counterparty_countries: ['SG'] }, { contracts: ['TravelRuleGate'], network: 'preview', generatedAt: AT }), /no transfer mechanism for SG/);
    assert.throws(() => buildKit(ROOT, { ...CFG, mechanisms: { ...CFG.mechanisms, US: 'international_cooperation' } }, { contracts: ['TravelRuleGate'], network: 'preview', generatedAt: AT }), /only for transfers to public authorities/);
    assert.throws(() => buildKit(ROOT, { ...CFG, dpo: { name: '', contact: 'x' } }, { contracts: ['TravelRuleGate'], network: 'preview', generatedAt: AT }), /dpo.name is required/);
  });

  it('DPO signature: verifies, and fails on an edited kit or another key', () => {
    const d = tmp(), keys = tmp();
    writeKit(d, buildKit(ROOT, CFG, { contracts: ['TravelRuleGate'], network: 'mainnet', generatedAt: AT }));
    const pub = dpoKeygen(path.join(keys, 'dpo.key'));
    assert.equal(fs.statSync(path.join(keys, 'dpo.key')).mode & 0o777, 0o600);
    const s = signKit(d, path.join(keys, 'dpo.key'), AT);
    assert.equal(s.kit_hash, kitHash(readKit(d)));
    assert.doesNotThrow(() => verifyKit(d, pub));
    const other = dpoKeygen(path.join(keys, 'other.key'));
    assert.throws(() => verifyKit(d, other), /another key/);
    const k = readKit(d); k.transfers = [];
    fs.writeFileSync(path.join(d, 'kit.json'), JSON.stringify(k));
    assert.throws(() => verifyKit(d, pub), /changed after the DPO signed/);
    fs.chmodSync(path.join(keys, 'dpo.key'), 0o644);
    assert.throws(() => signKit(d, path.join(keys, 'dpo.key'), AT), /mode 600/);
  });

  it('deploy gate: mainnet needs the signed kit covering the current contracts', () => {
    const repo = copyRepo(), d = tmp(), keys = tmp();
    const pub = dpoKeygen(path.join(keys, 'dpo.key'));
    assert.throws(() => controllerKitGate(repo, 'mainnet', ['TravelRuleGate'], {}), /needs the DPO-signed controller kit/);
    assert.match(controllerKitGate(repo, 'preview', ['TravelRuleGate'], {}), /not checked on preview/);
    writeKit(d, buildKit(repo, CFG, { contracts: ['TravelRuleGate', 'PsavPassport'], network: 'mainnet', generatedAt: AT }));
    const env = { DPO2U_CONTROLLER_KIT: d, DPO2U_DPO_PUBKEY: pub };
    assert.throws(() => controllerKitGate(repo, 'mainnet', ['TravelRuleGate'], env), /not signed/);
    signKit(d, path.join(keys, 'dpo.key'), AT);
    assert.match(controllerKitGate(repo, 'mainnet', ['TravelRuleGate', 'PsavPassport'], env), /covers TravelRuleGate, PsavPassport/);
    assert.throws(() => controllerKitGate(repo, 'mainnet', ['ConsentRegistry'], env), /does not cover ConsentRegistry/);
    assert.throws(() => controllerKitGate(repo, 'preprod', ['TravelRuleGate'], env), /is for mainnet, not preprod/);
    fs.appendFileSync(path.join(repo, 'compact', 'TravelRuleGate.compact'), '\n// changed\n');
    assert.throws(() => checkKitForDeploy(repo, d, pub, 'mainnet', ['TravelRuleGate']), /source changed/);
  });

  it('deploy gate: a change to a purpose\'s legal basis or retention needs a new DPO signature', () => {
    const repo = tmp(), keys = tmp(), d = tmp();
    fs.cpSync(path.join(ROOT, 'compact'), path.join(repo, 'compact'), { recursive: true });
    const pub = dpoKeygen(path.join(keys, 'dpo.key'));
    writeKit(d, buildKit(repo, CFG, { contracts: ['TravelRuleGate'], network: 'mainnet', generatedAt: AT }));
    signKit(d, path.join(keys, 'dpo.key'), AT);
    assert.ok(checkKitForDeploy(repo, d, pub, 'mainnet', ['TravelRuleGate']));
    const saved = PURPOSES.travel_rule;
    try {
      PURPOSES.travel_rule = { ...saved, retention: { pt: '1 ano', en: '1 year' } };
      assert.throws(() => checkKitForDeploy(repo, d, pub, 'mainnet', ['TravelRuleGate']), /legal basis or retention of purpose travel_rule changed/);
    } finally { PURPOSES.travel_rule = saved; }
  });

  it('erasure: crypto-shredding the party record, refused during retention, under hold or for another root', () => {
    const h = (s: string) => createHash('sha256').update(s).digest('hex');
    const rec = { name_hash: h('n'), account_hash: h('a'), doc_hash: h('d'), vasp_id: h('v'), salt: randomBytes(32).toString('hex') };
    const root = rootOfWitness(rec);
    const d = tmp(), f = path.join(d, 'party.json');
    fs.writeFileSync(f, JSON.stringify(rec), { mode: 0o600 });
    const base = { transfer_id: h('t1'), party: 'originator' as const, root, now: 2_000_000_000, retain_until: 1_900_000_000 };
    assert.throws(() => shredPartyRecord(f, { ...base, retain_until: 2_100_000_000 }), /retention runs until/);
    assert.throws(() => shredPartyRecord(f, { ...base, holds: [h('t1')] }), /legal hold/);
    assert.throws(() => shredPartyRecord(f, { ...base, holds: [h('t1').toUpperCase()] }), /legal hold/); // hold matches whatever the case of the id
    assert.throws(() => shredPartyRecord(f, { ...base, retain_until: NaN }), /finite/);
    assert.throws(() => shredPartyRecord(f, { ...base, root: h('other') }), /does not open the given root/);
    assert.ok(fs.existsSync(f));
    const r = shredPartyRecord(f, { ...base, request_id: h('req') });
    assert.equal(fs.existsSync(f), false);
    assert.deepEqual([r.method, r.ground, r.root, r.request_id], ['crypto-shredding', 'retention_ended', root, h('req')]);
    assert.ok(!JSON.stringify(r).includes(rec.salt) && !JSON.stringify(r).includes(rec.name_hash)); // receipt carries no opening
    // without the salt, the same identifiers do not reproduce the root
    assert.notEqual(rootOfWitness({ ...rec, salt: randomBytes(32).toString('hex') }), root);
    // early erasure only on the listed grounds
    fs.writeFileSync(f, JSON.stringify(rec), { mode: 0o600 });
    assert.equal(shredPartyRecord(f, { ...base, retain_until: 2_100_000_000, early_ground: 'unlawful_processing' }).ground, 'unlawful_processing');
  });
});
