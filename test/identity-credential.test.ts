/**
 * IdentityCredentialRegistry (compact/IdentityCredentialRegistry.compact, PRD item 2) in the simulator,
 * linked to a simulated AgentRegistry: accredited issuers, predicates proven without the data,
 * verifier-scoped nullifiers, revocation by non-membership, expiry, know-your-agent bindings.
 * Needs build/ (npm run compile). Secrets here are test labels.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createCircuitContext, createConstructorContext } from '@midnight-ntwrk/compact-runtime';
import { Contract, ledger, pureCircuits as pure } from '../build/IdentityCredentialRegistry/contract/index.js';
import * as Agents from '../build/AgentRegistry/contract/index.js';
import { b32, publicStateHex } from './helpers.js';
import { simAddress, contractRef, asDeployed, crossContract, SIM_BLOCK_HASH } from '../scripts/lib/sim-cross-contract.js';
import { credentialWitnesses, issuerKey, makeCredential, RevocationTree, PREDICATES, hex, type CredPS, type Claims } from '../scripts/lib/identity-credential.js';
import { ownerScalar } from '../scripts/owner.js';

const CPK = '0'.repeat(64), ADDR = simAddress(0x1dc1), AGENTS_ADDR = simAddress(0xa9e7), T0 = 1_800_000_000;
const OWNER = b32('registry-owner-test-only'), ISSUER = b32('kyc-issuer-secret-test-only'), HOLDER = b32('holder-secret-test-only'), STRANGER = b32('stranger');
const ISSUER_ID = b32('issuer:kyc-partner (fictitious)'), OTHER_ISSUER = b32('issuer:other (fictitious)');
const AGENT = b32('did:agent:shopper-1'), AGENT_OFF = b32('did:agent:retired');
const BR = 76n, US = 840n;
const CLAIMS: Claims = { kyc_level: 2n, adult: 1n, investor_class: 1n, residence: BR };
const owner: CredPS = { ownerSecret: OWNER };
const issuer = (rev = new RevocationTree()): CredPS => ({ issuerSecret: ISSUER, revocation: rev });

async function setup() {
  const agentOwner = b32('agent-registry-owner');
  const A = new Agents.Contract<any>({ owner_scalar: (c: any) => [c.privateState, ownerScalar(agentOwner, 'AgentRegistry')] } as any);
  const ainit = (await A.initialState(createConstructorContext({}, CPK), Agents.pureCircuits.owner_key_of(ownerScalar(agentOwner, 'AgentRegistry')))).currentContractState;
  let astate: any = ainit.data;
  for (const [did, active] of [[AGENT, true], [AGENT_OFF, false]] as const) {
    let r = await (A.circuits as any).registerAgent(createCircuitContext({ circuitId: 'r', contractAddress: AGENTS_ADDR, coinPublicKeyOrZswapState: CPK, contractState: astate, privateState: {}, time: T0 } as any), did, b32('role:buyer'));
    astate = r.context.callContext.currentQueryContext.state;
    if (!active) {
      r = await (A.circuits as any).deactivateAgent(createCircuitContext({ circuitId: 'd', contractAddress: AGENTS_ADDR, coinPublicKeyOrZswapState: CPK, contractState: astate, privateState: {}, time: T0 } as any), did);
      astate = r.context.callContext.currentQueryContext.state;
    }
  }
  const cross = crossContract({ [AGENTS_ADDR]: { state: asDeployed(ainit, astate, 'AgentRegistry'), module: Agents } });
  const C = new Contract<CredPS>(credentialWitnesses());
  const { currentContractState } = await C.initialState(createConstructorContext({}, CPK), pure.owner_key_of(ownerScalar(OWNER, 'IdentityCredentialRegistry')), contractRef(AGENTS_ADDR));
  const sys = {
    state: currentContractState.data as any,
    async call(circuit: string, ps: CredPS, args: unknown[], time = T0): Promise<any> {
      const r = await (C.circuits as any)[circuit](createCircuitContext({ circuitId: circuit, contractAddress: ADDR, coinPublicKeyOrZswapState: CPK, contractState: sys.state, privateState: ps, time, parentBlockHash: SIM_BLOCK_HASH, crossContract: cross } as any), ...args);
      sys.state = r.context.callContext.currentQueryContext.state;
      return r.result;
    },
    get L() { return ledger(sys.state); },
  };
  return sys;
}

/** Accredited issuer, one credential for HOLDER (expires in 1 year); returns the holder's private state. */
async function withCredential(claims = CLAIMS, expires_at = BigInt(T0 + 31_536_000)) {
  const sys = await setup();
  await sys.call('accreditIssuer', owner, [ISSUER_ID, issuerKey(pure, ISSUER), new RevocationTree().root]);
  const c = makeCredential(pure, { claims, issuer_id: ISSUER_ID, expires_at, holder_commit: pure.holder_commitment(HOLDER), salt: b32('claims-salt') });
  await sys.call('issueCredential', issuer(), [ISSUER_ID, c.leaf]);
  const holder: CredPS = { holderSecret: HOLDER, credential: c.credential, revocation: new RevocationTree() };
  return { sys, c, holder };
}
const AT = BigInt(T0 - 60);
const scope = (s: string) => b32('verifier:' + s);

describe('IdentityCredentialRegistry: issuers', () => {
  it('only the owner accredits; only the accredited issuer inserts, and only under its own id', async () => {
    const sys = await setup();
    await assert.rejects(sys.call('accreditIssuer', { ownerSecret: STRANGER }, [ISSUER_ID, issuerKey(pure, ISSUER), new RevocationTree().root]), /Only the contract owner/);
    await sys.call('accreditIssuer', owner, [ISSUER_ID, issuerKey(pure, ISSUER), new RevocationTree().root]);
    await assert.rejects(sys.call('issueCredential', { issuerSecret: STRANGER }, [ISSUER_ID, b32('leaf')]), /Only the issuer/);
    await assert.rejects(sys.call('issueCredential', issuer(), [OTHER_ISSUER, b32('leaf')]), /Unknown issuer/);
    await sys.call('issueCredential', issuer(), [ISSUER_ID, b32('leaf')]);
    assert.equal(sys.L.total_issued, 1n);
  });

  it('owner and issuer keys are public points; one secret gives the issuer a key apart from the owner', async () => {
    const sys = await setup();
    const xy = (k: any) => `${k.x}:${k.y}`;
    assert.equal(xy(sys.L.owner_key), xy(pure.owner_key_of(ownerScalar(OWNER, 'IdentityCredentialRegistry'))));
    assert.notEqual(xy(issuerKey(pure, OWNER)), xy(sys.L.owner_key));
    // the owner's secret does not act as an issuer whose key came from another secret
    await sys.call('accreditIssuer', owner, [ISSUER_ID, issuerKey(pure, ISSUER), new RevocationTree().root]);
    await assert.rejects(sys.call('issueCredential', { issuerSecret: OWNER }, [ISSUER_ID, b32('leaf')]), /Only the issuer/);
  });

  it('claims outside their ranges are refused before issuance', () => {
    assert.throws(() => makeCredential(pure, { claims: { ...CLAIMS, adult: 2n }, issuer_id: ISSUER_ID, expires_at: 1n, holder_commit: b32('h') }), /adult must be 0 or 1/);
  });
});

describe('IdentityCredentialRegistry: proofs', () => {
  it('predicates hold or revert without revealing the claims; claims, salt and holder secret stay off the ledger', async () => {
    const { sys, holder, c } = await withCredential();
    const n1 = await sys.call('proveClaim', holder, [scope('dex'), PREDICATES.adult, 0n, AT]);
    await sys.call('proveClaim', holder, [scope('bank'), PREDICATES.kyc_level_at_least, 2n, AT]);
    await sys.call('proveClaim', holder, [scope('fund'), PREDICATES.investor_class_at_least, 1n, AT]);
    await sys.call('proveClaim', holder, [scope('br-only'), PREDICATES.resident_in, BR, AT]);
    await sys.call('proveClaim', holder, [scope('no-us'), PREDICATES.not_resident_in, US, AT]);
    await assert.rejects(sys.call('proveClaim', holder, [scope('x1'), PREDICATES.kyc_level_at_least, 3n, AT]), /does not satisfy/);
    await assert.rejects(sys.call('proveClaim', holder, [scope('x2'), PREDICATES.investor_class_at_least, 2n, AT]), /does not satisfy/);
    await assert.rejects(sys.call('proveClaim', holder, [scope('x3'), PREDICATES.resident_in, US, AT]), /does not satisfy/);
    await assert.rejects(sys.call('proveClaim', holder, [scope('x4'), 9n, 0n, AT]), /Unknown predicate/);
    const L = sys.L;
    assert.equal(L.claim_kind.lookup(n1), 2n);
    assert.equal(hex(L.claim_issuer.lookup(n1)), hex(ISSUER_ID));
    assert.equal(L.total_claims, 5n);
    const pub = publicStateHex(sys.state);
    for (const [k, v] of Object.entries({ salt: c.credential.claims_salt, holder_secret: HOLDER, leaf: c.leaf })) assert.ok(!pub.includes(hex(v)), `${k} leaked`);
  });

  it('nullifiers are per verifier: two verifiers get unrelated ones; the same verifier is refused a second proof', async () => {
    const { sys, holder } = await withCredential();
    const a = await sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, AT]);
    const b = await sys.call('proveClaim', holder, [scope('b'), PREDICATES.adult, 0n, AT]);
    assert.notEqual(hex(a), hex(b));
    await assert.rejects(sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, AT]), /Already proven/);
    // a second credential of the same holder does not open a second proof for the same scope
    const c2 = makeCredential(pure, { claims: CLAIMS, issuer_id: ISSUER_ID, expires_at: BigInt(T0 + 31_536_000), holder_commit: pure.holder_commitment(HOLDER), salt: b32('claims-salt-2') });
    await sys.call('issueCredential', issuer(), [ISSUER_ID, c2.leaf]);
    await assert.rejects(sys.call('proveClaim', { ...holder, credential: c2.credential }, [scope('a'), PREDICATES.adult, 0n, AT]), /Already proven/);
  });

  it('not a bearer token: the credential without the holder secret does not prove', async () => {
    const { sys, holder } = await withCredential();
    await assert.rejects(sys.call('proveClaim', { ...holder, holderSecret: STRANGER }, [scope('a'), PREDICATES.adult, 0n, AT]), /credential not in the tree|Merkle path|not issued/);
  });

  it('expired credential, stale or future proof time, and a suspended issuer are refused', async () => {
    const { sys, holder } = await withCredential(CLAIMS, BigInt(T0 + 100));
    await assert.rejects(sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, BigInt(T0 + 120)], T0 + 130), /Credential expired/);
    await assert.rejects(sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, BigInt(T0 - 4000)]), /more than an hour old/);
    await assert.rejects(sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, BigInt(T0 + 60)]), /in the future/);
    await sys.call('suspendIssuer', owner, [ISSUER_ID]);
    await assert.rejects(sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, AT]), /Issuer suspended/);
    await sys.call('reinstateIssuer', owner, [ISSUER_ID]);
    await sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, AT]);
  });

  it('revocation: once the issuer publishes a root with the credential, proofs revert; a stale path does not open the new root', async () => {
    const { sys, holder, c } = await withCredential();
    const rev = new RevocationTree().with(c.bound);
    await assert.rejects(sys.call('setRevocationRoot', { issuerSecret: STRANGER }, [ISSUER_ID, rev.root]), /Only the issuer/);
    await sys.call('setRevocationRoot', issuer(), [ISSUER_ID, rev.root]);
    await assert.rejects(sys.call('proveClaim', holder, [scope('a'), PREDICATES.adult, 0n, AT]), /does not prove against the issuer's root/); // old (empty) list
    await assert.rejects(sys.call('proveClaim', { ...holder, revocation: rev }, [scope('a'), PREDICATES.adult, 0n, AT]), /Credential revoked/);
  });
});

describe('IdentityCredentialRegistry: know your agent', () => {
  it('the owner binds a predicate to an active agent until at + ttl; verifiers read agentHasClaim', async () => {
    const { sys, holder } = await withCredential();
    assert.equal(await sys.call('agentHasClaim', holder, [AGENT, PREDICATES.adult, 0n]), false);
    await sys.call('bindAgent', holder, [AGENT, PREDICATES.adult, 0n, AT, 86_400n]);
    assert.equal(await sys.call('agentHasClaim', holder, [AGENT, PREDICATES.adult, 0n]), true);
    assert.equal(await sys.call('agentHasClaim', holder, [AGENT, PREDICATES.kyc_level_at_least, 3n]), false);
    assert.equal(await sys.call('agentHasClaim', holder, [AGENT, PREDICATES.adult, 0n], T0 + 90_000), false); // past at + ttl
    await assert.rejects(sys.call('bindAgent', holder, [AGENT_OFF, PREDICATES.adult, 0n, AT, 86_400n]), /not active/);
    await assert.rejects(sys.call('bindAgent', holder, [AGENT, PREDICATES.adult, 0n, AT, 0n]), /ttl must be/);
    await sys.call('suspendIssuer', owner, [ISSUER_ID]);
    assert.equal(await sys.call('agentHasClaim', holder, [AGENT, PREDICATES.adult, 0n]), false);
  });

  it('a binding cannot outlive the credential', async () => {
    const { sys, holder } = await withCredential(CLAIMS, BigInt(T0 + 1000));
    await assert.rejects(sys.call('bindAgent', holder, [AGENT, PREDICATES.adult, 0n, AT, 86_400n]), /expires before the binding/);
  });
});
