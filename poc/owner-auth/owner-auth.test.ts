/**
 * Behaviour of the three owner-check variants (simulator). Needs build-poc/ from measure.sh, so
 * it is outside test/ and not part of npm test:
 *   bash poc/owner-auth/measure.sh && node --import tsx --test poc/owner-auth/owner-auth.test.ts
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createCircuitContext, createConstructorContext, dummyContractAddress } from '@midnight-ntwrk/compact-runtime';
import { b32, NOT_OWNER, OWNER_SECRET, STRANGER_SECRET, withPrivateState } from '../../test/helpers.js';
import { ownerScalar } from './owner-auth.js';
import * as P from '../../build-poc/OwnerAuthPersistent/contract/index.js';
import * as T from '../../build-poc/OwnerAuthTransient/contract/index.js';
import * as K from '../../build-poc/OwnerAuthPubkey/contract/index.js';

type PS = { ownerSecret: Uint8Array };
const COIN_PK = '0'.repeat(64);
const witnesses = {
  owner_secret: (c: any) => [c.privateState, (c.privateState as PS).ownerSecret],
  owner_scalar: (c: any) => [c.privateState, ownerScalar((c.privateState as PS).ownerSecret, 'OwnerAuthPoc')],
};

async function deploy(mod: any, ...args: unknown[]) {
  const contract = new mod.Contract(witnesses);
  const ps: PS = { ownerSecret: OWNER_SECRET };
  const { currentContractState } = await contract.initialState(createConstructorContext(ps, COIN_PK), ...args);
  const ctx = createCircuitContext({ circuitId: 'test', contractAddress: dummyContractAddress(), coinPublicKeyOrZswapState: COIN_PK, contractState: currentContractState, privateState: ps });
  return { contract, ctx, mod };
}
const stranger = (ctx: any) => withPrivateState(ctx, { ownerSecret: STRANGER_SECRET });
const DID = b32('did:midnight:agent:42');
const ROLE = b32('role:attestor');

const variants: Array<[string, () => Promise<any>]> = [
  ['A persistentHash', () => deploy(P, P.pureCircuits.owner_commitment(OWNER_SECRET))],
  ['B transientHash + persistent resync', () => deploy(T, T.pureCircuits.owner_commitment(OWNER_SECRET), T.pureCircuits.owner_check_of(OWNER_SECRET))],
  ['C public key', () => deploy(K, K.pureCircuits.owner_key_of(ownerScalar(OWNER_SECRET, 'OwnerAuthPoc')))],
];

for (const [label, setup] of variants) {
  describe(`owner check, variant ${label}`, () => {
    it('lets the owner write and refuses a stranger', async () => {
      const { contract, ctx, mod } = await setup();
      const { context } = await contract.circuits.registerAgent(ctx, DID, ROLE);
      assert.equal(mod.ledger(context.callContext.currentQueryContext.state).agent_statuses.lookup(DID), 1n);
      await assert.rejects(() => contract.circuits.registerAgent(stranger(ctx), DID, ROLE), NOT_OWNER);
      await assert.rejects(() => contract.circuits.deactivateAgent(stranger(context), DID), NOT_OWNER);
    });
  });
}

describe('variant B: recovery when transientHash changes', () => {
  it('a stale owner_check locks the fast path closed; resync with the persistent commitment reopens it', async () => {
    // Simulate an upgrade that changed transientHash: deploy with an owner_check that no longer matches.
    const { contract, ctx } = await deploy(T, T.pureCircuits.owner_commitment(OWNER_SECRET), 12345n);
    await assert.rejects(() => contract.circuits.registerAgent(ctx, DID, ROLE), NOT_OWNER);
    await assert.rejects(() => contract.circuits.resyncOwnerCheck(stranger(ctx), 1n), NOT_OWNER);
    const { context } = await contract.circuits.resyncOwnerCheck(ctx, T.pureCircuits.owner_check_of(OWNER_SECRET));
    const { context: c2 } = await contract.circuits.registerAgent(context, DID, ROLE);
    assert.equal(T.ledger(c2.callContext.currentQueryContext.state).agent_statuses.lookup(DID), 1n);
  });

  it('neither commitment is the bare hash of the secret, and the two differ', () => {
    const p = Buffer.from(T.pureCircuits.owner_commitment(OWNER_SECRET)).toString('hex');
    assert.notEqual(p, Buffer.from(OWNER_SECRET).toString('hex'));
    assert.notEqual(BigInt('0x' + p), T.pureCircuits.owner_check_of(OWNER_SECRET));
  });
});

describe('variant C: per-contract scalar', () => {
  it('the same master secret gives different keys in different contracts', () => {
    const a = K.pureCircuits.owner_key_of(ownerScalar(OWNER_SECRET, 'OwnerAuthPoc'));
    const b = K.pureCircuits.owner_key_of(ownerScalar(OWNER_SECRET, 'AgentRegistry'));
    assert.notDeepEqual(a, b);
  });
});
