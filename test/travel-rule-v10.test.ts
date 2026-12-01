/**
 * scripts/lib/travel-rule-v10.ts — the network-free part of operating the v10 gate: deployment
 * reading, the module provider handed to midnight-js-contracts (exercised here in the simulator),
 * approver-key rules, witness parsing, grant status and the --plan output.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createCircuitContext, createConstructorContext, encodeContractAddress, ContractState } from '@midnight-ntwrk/compact-runtime';
import { newProviderKey, signSanctionsList, sanctionsListRoot, SanctionsTree, newPepper, pepperCommitment, keyedEntries } from '../scripts/lib/sanctions-list.js';
import * as Gate from '../build/TravelRuleGate/contract/index.js';
import * as Passport from '../build/PsavPassport/contract/index.js';
import * as Registry from '../build/ComplianceRegistry/contract/index.js';
import { simAddress, contractRef, asDeployed, SIM_BLOCK_HASH } from './helpers.js';
import {
  readGateDeployment, moduleProviderFor, zkDirs, plan, b32, hashArg, idArg, hex,
  parseTransferWitness, resolveApproverSecret, checkApproverAgainstLedger, grantStatus, gateLedgerOf, parseProviderKey,
} from '../scripts/lib/travel-rule-v10.js';
import { newAckKey, signAck, ackWitness } from '../scripts/lib/transfer-ack.js';
import { ownerScalar } from '../scripts/owner.js';



const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CPK = '0'.repeat(64);
const T0 = 1_800_000_000;
const GATE = simAddress(0x6a7e), PASSPORT = simAddress(0x9a55), REGISTRY = simAddress(0x4e61);
const OWNER = b32('owner-secret-test-only'), APPROVER = b32('approver-secret-test-only');
const SELF = b32('company:example-vasp');
const PASSPORT_VASP = 'vasp:with-passport';
const PROVIDER_ID = idArg('provider:fictitious');
const PROVIDER = newProviderKey();
const ACK = newAckKey(); // fictitious beneficiary VASP acknowledgement key (v13)
const PEPPER = newPepper();
const ENTRIES = keyedEntries(PEPPER, ['11'.repeat(32)]);
const TREE = new SanctionsTree(ENTRIES);
const LIST = signSanctionsList(Gate as any, PROVIDER.sk, { provider_id: PROVIDER_ID, list_root: sanctionsListRoot(ENTRIES), pepper_commit: pepperCommitment(PEPPER), issued_at: BigInt(T0 - 3600), valid_until: BigInt(T0 + 86_400) });

function depFile(entry: Record<string, unknown>): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'trv10-'));
  const f = path.join(d, 'deployment-preview-v9.json');
  fs.writeFileSync(f, JSON.stringify({ network: 'preview', contracts: { TravelRuleGate: entry, PsavPassport: { contractAddress: PASSPORT, accessControl: 'owner-v3' }, ComplianceRegistry: { contractAddress: REGISTRY, accessControl: 'owner-v3' } } }));
  return f;
}
const V10 = { contractAddress: GATE, accessControl: 'owner-v3', codeVersion: 'v13', links: { PsavPassport: PASSPORT, ComplianceRegistry: REGISTRY } };

const run = async (c: any, circuit: string, state: any, ps: any, ...args: unknown[]) =>
  (await c.circuits[circuit](createCircuitContext({ circuitId: circuit, contractAddress: simAddress(0xffff), coinPublicKeyOrZswapState: CPK, contractState: state, privateState: ps, time: T0 } as any), ...args)).context.callContext.currentQueryContext.state;

/** Simulated chain: passport with one valid id, registry with SELF attested, v10 gate linked to both. */
async function chain() {
  const iss = b32('issuer');
  const pps = { secret: iss };
  const pw: any = { owner_scalar: (x: any) => [x.privateState, ownerScalar(iss, 'PsavPassport')], rule_origins: (x: any) => [x.privateState, [1n, ...Array(15).fill(0n)]], rule_verdicts: (x: any) => [x.privateState, [1n, ...Array(15).fill(0n)]],
    partner_id: (x: any) => [x.privateState, b32('p')], commit_salt: (x: any) => [x.privateState, b32('s')], reviewer_sig_hash: (x: any) => [x.privateState, new Uint8Array(32)],
    evidence_hash: (x: any) => [x.privateState, b32('e')], sponsor_secret: (x: any) => [x.privateState, b32('x')] };
  const p = new Passport.Contract(pw);
  const pInit = (await p.initialState(createConstructorContext(pps, CPK), Passport.pureCircuits.owner_key_of(ownerScalar(iss, 'PsavPassport')))).currentContractState;
  const pIssued = await run(p, 'issuePassport', pInit.data, pps, idArg(PASSPORT_VASP), b32('pack'), b32('1.0.0'), 0n, BigInt(T0 - 60), BigInt(T0 - 60 + 31_536_000));
  // v13: the issuer records the VASP's acknowledgement key (CLI passport-ack-key)
  const pState = await run(p, 'setAckKey', pIssued, pps, idArg(PASSPORT_VASP), Gate.pureCircuits.ack_key_commitment(ACK.pk));
  const rs = b32('reg');
  const r = new Registry.Contract({ owner_scalar: (x: any) => [x.privateState, ownerScalar(rs, 'ComplianceRegistry')], score_salt: (x: any) => [x.privateState, b32('salt')] } as any);
  const rInit = (await r.initialState(createConstructorContext({}, CPK), Registry.pureCircuits.owner_key_of(ownerScalar(rs, 'ComplianceRegistry')))).currentContractState;
  const rState = await run(r, 'attestCompliance', rInit.data, {}, SELF, b32('did'), b32('cid'), 70n, b32('ctx'), 80n, b32('ev'));
  const states: Record<string, any> = { [PASSPORT]: asDeployed(pInit, pState, 'PsavPassport'), [REGISTRY]: asDeployed(rInit, rState, 'ComplianceRegistry') };
  const gate = new Gate.Contract({
    originator_data: (x: any) => [x.privateState, x.privateState.o], beneficiary_data: (x: any) => [x.privateState, x.privateState.b],
    transfer_amount: (x: any) => [x.privateState, 250_000n], sanctions_path: (x: any, key: bigint) => [x.privateState, TREE.path(key)],
    owner_scalar: (x: any) => [x.privateState, ownerScalar(OWNER, 'TravelRuleGate')], approver_scalar: (x: any) => [x.privateState, ownerScalar(x.privateState.approver ?? APPROVER, 'TravelRuleGate')],
    sanctions_list: (x: any) => [x.privateState, LIST], sanctions_pepper: (x: any) => [x.privateState, PEPPER],
    // v13: the beneficiary VASP's signed acknowledgement of the payload envelope
    transfer_ack: (x: any, tid: Uint8Array) => [x.privateState, ackWitness(signAck(Gate as any, ACK.sk, { transfer_id: Buffer.from(tid).toString('hex'), envelope_hash: 'e7'.repeat(32), originator_root: Buffer.from(x.ledger.originator_root.lookup(tid)).toString('hex') }))],
  } as any);
  const gInit0 = (await gate.initialState(createConstructorContext({}, CPK), Gate.pureCircuits.owner_key_of(ownerScalar(OWNER, 'TravelRuleGate')), 100_000n,
    contractRef(PASSPORT), contractRef(REGISTRY), SELF, Gate.pureCircuits.owner_key_of(ownerScalar(APPROVER, 'TravelRuleGate')))).currentContractState;
  // the sanctions-list provider is registered before any evaluation (what `register-provider` does on chain)
  const regd = await gate.circuits.registerSanctionsProvider(createCircuitContext({ circuitId: 'r', contractAddress: GATE, coinPublicKeyOrZswapState: CPK, contractState: gInit0, privateState: {}, time: T0 } as any), PROVIDER_ID, PROVIDER.pk);
  const gInit: any = new ContractState();
  gInit.data = regd.context.callContext.currentQueryContext.state;
  // The SAME module provider the CLI hands the SDK, with a state provider standing in for the indexer.
  const crossContract = { stateProvider: { getContractState: async (_h: string, a: string) => states[a] }, moduleProvider: moduleProviderFor(ROOT, { PsavPassport: PASSPORT, ComplianceRegistry: REGISTRY }) };
  const mk = (state: any, ps: any) => createCircuitContext({ circuitId: 't', contractAddress: GATE, coinPublicKeyOrZswapState: CPK, contractState: state, privateState: ps, time: T0, parentBlockHash: SIM_BLOCK_HASH, crossContract } as any);
  return { gate, gInit, mk };
}

const party = (n: string, vasp: string) => ({ name_hash: hex(hashArg('name:' + n)), account_hash: hex(hashArg('acct:' + n)), doc_hash: hex(hashArg('doc:' + n)), vasp_id: vasp, salt: hex(hashArg('salt:' + n)) });

describe('travel-rule-v10: deployment', () => {
  it('reads the gate and its links; refuses a pre-v10 gate and a missing link', () => {
    const d = readGateDeployment(ROOT, 'preview', depFile(V10));
    assert.equal(d.gate, GATE);
    assert.deepEqual(d.links, { PsavPassport: PASSPORT, ComplianceRegistry: REGISTRY });
    assert.throws(() => readGateDeployment(ROOT, 'preview', depFile({ ...V10, codeVersion: undefined })), /not the v13 layout/);
    // a v10 gate has no in-circuit sanctions screening, a v11 one screens bare identifier hashes: both refused (redeploy as v12)
    assert.throws(() => readGateDeployment(ROOT, 'preview', depFile({ ...V10, codeVersion: 'v10' })), /not the v13 layout \(got v10/);
    assert.throws(() => readGateDeployment(ROOT, 'preview', depFile({ ...V10, codeVersion: 'v11' })), /not the v13 layout \(got v11/);
    // a v13 gate deployed before owner-v3 (owner_commit/approver_commit) is refused too
    assert.throws(() => readGateDeployment(ROOT, 'preview', depFile({ ...V10, accessControl: 'owner-v2' })), /uses owner-v2 access control, not owner-v3/);
    assert.throws(() => readGateDeployment(ROOT, 'preview', depFile({ ...V10, accessControl: undefined })), /unrecorded access control/);
    // ... and so is an owner-v2 passport behind a current gate (the CLI writes to it with the owner key)
    const f2 = depFile(V10); const j2 = JSON.parse(fs.readFileSync(f2, 'utf8')); j2.contracts.PsavPassport.accessControl = 'owner-v2'; fs.writeFileSync(f2, JSON.stringify(j2));
    assert.throws(() => readGateDeployment(ROOT, 'preview', f2), /PsavPassport in .* uses owner-v2 access control/);
    // ... and a gate that still links an earlier passport than the one the file records
    const f3 = depFile(V10); const j3 = JSON.parse(fs.readFileSync(f3, 'utf8')); j3.contracts.PsavPassport.contractAddress = 'ab'.repeat(32); fs.writeFileSync(f3, JSON.stringify(j3));
    assert.throws(() => readGateDeployment(ROOT, 'preview', f3), /links an earlier PsavPassport/);
    const f = depFile({ ...V10, links: { PsavPassport: PASSPORT } });
    const j = JSON.parse(fs.readFileSync(f, 'utf8')); delete j.contracts.ComplianceRegistry; fs.writeFileSync(f, JSON.stringify(j));
    assert.throws(() => readGateDeployment(ROOT, 'preview', f), /link to ComplianceRegistry missing/);
  });

  it('the preview deployment file is either a current v13 gate or refused with the reason', () => {
    const f = path.join(ROOT, 'deployment-preview-v9.json');
    const g = JSON.parse(fs.readFileSync(f, 'utf8')).contracts?.TravelRuleGate;
    let d: ReturnType<typeof readGateDeployment> | undefined; let err: Error | undefined;
    try { d = readGateDeployment(ROOT, 'preview'); } catch (e: any) { err = e; }
    if (d) assert.equal(d.gate, String(g.contractAddress).toLowerCase());
    else assert.match(err!.message, /not the v13 layout|access control, not owner-v3|links an earlier|not in/);
  });
});

describe('travel-rule-v10: cross-contract wiring', () => {
  it('module provider resolves only the linked callees, to modules the runtime accepts', async () => {
    const mp = moduleProviderFor(ROOT, { PsavPassport: PASSPORT, ComplianceRegistry: REGISTRY });
    assert.equal(mp.resolve(simAddress(0x1234)), undefined);
    const m: any = await mp.resolve(PASSPORT.toUpperCase())!();
    assert.equal(typeof m.Contract, 'function');
    assert.ok(m.expectedVk?.isValid && m.circuitSignatures?.isValid, 'callee module carries the tables crossContractCall checks');
    const r: any = await mp.resolve(REGISTRY)!();
    assert.ok(r.circuitSignatures?.hasAttestation);
  });

  it('with that provider: passport-only counterparty PASSes, release passes the registry check', async () => {
    const { gate, gInit, mk } = await chain();
    const T = idArg('transfer-1');
    const ps = { o: parseTransferWitness({ originator: party('o', 'vasp:own'), beneficiary: party('b', PASSPORT_VASP), amount_cents: 250000 }).o,
      b: parseTransferWitness({ originator: party('o', 'vasp:own'), beneficiary: party('b', PASSPORT_VASP), amount_cents: 250000 }).b };
    const e = await gate.circuits.evaluateTransfer(mk(gInit, ps), T, hashArg('policy:v1'));
    assert.equal(e.result, 1n);
    const rel = await gate.circuits.releaseTransfer(mk(e.context.callContext.currentQueryContext.state, ps), T);
    assert.equal(Gate.ledger(rel.context.callContext.currentQueryContext.state).status.lookup(T), 3n);
  });

  it('the gate ledger exposes the linked addresses the CLI checks against the deployment file', async () => {
    const { gInit } = await chain();
    const L = Gate.ledger(gInit.data);
    assert.equal(hex(L.passport.bytes), hex(encodeContractAddress(PASSPORT)));
    assert.equal(hex(L.registry.bytes), hex(encodeContractAddress(REGISTRY)));
  });

  it('ZK sources cover the gate and both callees, with the keys of the called circuits', () => {
    const dirs = zkDirs(ROOT);
    assert.deepEqual(dirs.map((d) => path.basename(d)), ['TravelRuleGate', 'PsavPassport', 'ComplianceRegistry']);
    for (const [d, f] of [[dirs[1], 'isValid'], [dirs[2], 'hasAttestation'], [dirs[0], 'evaluateTransfer']]) {
      assert.ok(fs.existsSync(path.join(d, 'keys', `${f}.prover`)), `${f}.prover missing in ${d}`);
    }
  });
});

describe('travel-rule-v10: approver key', () => {
  it('mainnet takes the approver secret from stdin only; format is checked', () => {
    const s = '22'.repeat(32);
    assert.throws(() => resolveApproverSecret('mainnet', { env: s }), /--approver-secret-stdin/);
    assert.equal(hex(resolveApproverSecret('mainnet', { stdin: s + '\n' })), s);
    assert.equal(hex(resolveApproverSecret('preview', { env: s })), s);
    assert.throws(() => resolveApproverSecret('preview', {}), /Approver secret missing/);
    assert.throws(() => resolveApproverSecret('preview', { env: 'abc' }), /32 bytes of hex/);
  });

  it('refuses the owner secret and a secret whose key is not approver_key', async () => {
    const { gInit } = await chain();
    const L = Gate.ledger(gInit.data);
    assert.throws(() => checkApproverAgainstLedger(Gate, OWNER, L), /owner cannot approve/);
    assert.throws(() => checkApproverAgainstLedger(Gate, b32('someone'), L), /does not match/);
    assert.doesNotThrow(() => checkApproverAgainstLedger(Gate, APPROVER, L));
  });
});

describe('travel-rule-v10: witnesses, grant status, plan', () => {
  it('witness file must hold hashes, not raw values', () => {
    const ok = { originator: party('o', 'vasp:own'), beneficiary: party('b', PASSPORT_VASP), amount_cents: '250000' };
    const w = parseTransferWitness(ok);
    assert.equal(w.amount, 250_000n);
    assert.deepEqual(w.b.vasp_id, idArg(PASSPORT_VASP));
    assert.throws(() => parseTransferWitness({ ...ok, originator: { ...ok.originator, name_hash: 'Maria Silva' } }), /must be 32 bytes of hex/);
    // v11: the screening is proven in-circuit; a legacy sanctions_clear is accepted and ignored
    assert.deepEqual(parseTransferWitness({ ...ok, sanctions_clear: false }), w);
    assert.equal('clear' in w, false);
  });

  it('grant status: requested -> inactive, approved -> active, expired -> inactive', async () => {
    const { gate, gInit, mk } = await chain();
    const T = idArg('transfer-1'), G = idArg('grant-1');
    const ps = { o: parseTransferWitness({ originator: party('o', 'vasp:own'), beneficiary: party('b', PASSPORT_VASP), amount_cents: 1 }).o, b: parseTransferWitness({ originator: party('o', 'vasp:own'), beneficiary: party('b', PASSPORT_VASP), amount_cents: 1 }).b };
    const e = await gate.circuits.evaluateTransfer(mk(gInit, ps), T, hashArg('policy:v1'));
    const g = await gate.circuits.grantDisclosure(mk(e.context.callContext.currentQueryContext.state, ps), G, T, idArg('supervisor:BCB'), 1n, BigInt(T0 + 3600), hashArg('purpose'));
    const s1 = grantStatus(Gate.ledger(g.context.callContext.currentQueryContext.state), G, T0);
    assert.equal(s1.known && !s1.approved && !s1.active, true);
    assert.equal(s1.purpose_hash, hex(hashArg('purpose')));
    const a = await gate.circuits.approveDisclosure(mk(g.context.callContext.currentQueryContext.state, ps), G);
    const La = Gate.ledger(a.context.callContext.currentQueryContext.state);
    assert.equal(grantStatus(La, G, T0).active, true);
    assert.equal(grantStatus(La, G, T0 + 7200).active, false);
    assert.equal(grantStatus(La, idArg('nope'), T0).known, false);
  });

  it('plan: evaluate/release carry the cross-contract call and the three ZK sources; grant does not', () => {
    const d = readGateDeployment(ROOT, 'preview', depFile(V10));
    const ev = plan(ROOT, d, 'evaluate', {});
    assert.equal(ev.circuit, 'evaluateTransfer');
    assert.match(String(ev.crossContract), /PsavPassport.isValid/);
    assert.deepEqual(ev.zkSources, ['build/TravelRuleGate', 'build/PsavPassport', 'build/ComplianceRegistry']);
    assert.equal(ev.moduleProvider?.[PASSPORT], 'build/PsavPassport/contract/index.js');
    assert.match(String(plan(ROOT, d, 'release', {}).crossContract), /hasAttestation/);
    const gr = plan(ROOT, d, 'grant', {});
    assert.equal(gr.crossContract, null);
    assert.deepEqual(gr.zkSources, ['build/TravelRuleGate']);
    assert.match(plan(ROOT, d, 'approve', {}).key, /never the owner/);
    assert.equal(plan(ROOT, d, 'attest-self', {}).address, REGISTRY);
  });

  it('provider key parsing and the register-provider plan', () => {
    assert.deepEqual(parseProviderKey({ x: '12', y: 34 }), { x: 12n, y: 34n });
    assert.throws(() => parseProviderKey({ x: 'abc', y: '1' }), /decimal/);
    const d = readGateDeployment(ROOT, 'preview', depFile(V10));
    const p = plan(ROOT, d, 'register-provider', {});
    assert.equal(p.circuit, 'registerSanctionsProvider');
    assert.equal(p.key, 'owner');
    assert.equal(plan(ROOT, d, 'revoke-provider', {}).circuit, 'revokeSanctionsProvider');
    assert.equal(plan(ROOT, d, 'supersede-lists', {}).circuit, 'setSanctionsMinIssuedAt');
    assert.equal(plan(ROOT, d, 'supersede-lists', {}).key, 'owner');
    assert.match(String(plan(ROOT, d, 'evaluate', {}).crossContract), /signed sanctions list/);
  });

  it('gate ledger is read from the deserialized v9 contract state (midnight-js 5 read shape)', async () => {
    const { gInit } = await chain();
    let asked: any;
    const read = { contractState: { deserialize: (o: any) => { asked = o; return gInit; } } };
    const L = gateLedgerOf(Gate, read, ContractState);
    assert.equal(asked.v9, ContractState);
    assert.equal(hex(L.passport.bytes), hex(encodeContractAddress(PASSPORT)));
    assert.equal(L.sanctions_provider_key.member(PROVIDER_ID), true);
    assert.throws(() => gateLedgerOf(Gate, null, ContractState), /no contract state/);
  });
});
