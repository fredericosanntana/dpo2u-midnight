/**
 * LegalOrderRegistry (compact/LegalOrderRegistry.compact): four-eyes activation, kinds, validity
 * window at block time, targets frozen after approval, isActiveFor for freeze/clawback/mandates.
 * Runs against the compiled contract in the Compact runtime simulator (needs build/).
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createCircuitContext, createConstructorContext } from '@midnight-ntwrk/compact-runtime';
import { Contract, ledger, pureCircuits } from '../build/LegalOrderRegistry/contract/index.js';
import { b32, simAddress, SIM_BLOCK_HASH, publicStateHex } from './helpers.js';

type PS = { ownerSecret: Uint8Array; approver: Uint8Array };
const OWNER = b32('owner-secret-test-only'), APPROVER = b32('approver-secret-test-only'), STRANGER = b32('stranger');
const witnesses = {
  owner_secret: (c: any) => [c.privateState, c.privateState.ownerSecret],
  approver_secret: (c: any) => [c.privateState, c.privateState.approver],
};
const CPK = '0'.repeat(64), ADDR = simAddress(0x10e6), T0 = 1_800_000_000;
const ORDER = b32('order-1'), AUTH = b32('BR-TJSP-1VC'), HASH = b32('hmac-of-document'), TARGET = b32('transfer-or-account-1');
const st = (r: { context: any }) => r.context.callContext.currentQueryContext.state;

async function setup() {
  const contract = new Contract<PS>(witnesses as any);
  const ps: PS = { ownerSecret: OWNER, approver: APPROVER };
  const { currentContractState } = await contract.initialState(createConstructorContext(ps, CPK), pureCircuits.owner_commitment(OWNER), pureCircuits.approver_commitment(APPROVER));
  const mk = (state: any, p: PS = ps, t = T0) => createCircuitContext({ circuitId: 't', contractAddress: ADDR, coinPublicKeyOrZswapState: CPK, contractState: state, privateState: p, time: t, parentBlockHash: SIM_BLOCK_HASH } as any);
  return { contract, mk, s0: currentContractState };
}
async function registered(kind = 2n) {
  const x = await setup();
  const r = await x.contract.circuits.registerOrder(x.mk(x.s0), ORDER, AUTH, HASH, kind, BigInt(T0 - 10), BigInt(T0 + 86400));
  const t = await x.contract.circuits.addTarget(x.mk(st(r)), ORDER, TARGET);
  return { ...x, s: st(t) };
}

describe('LegalOrderRegistry', () => {
  it('register -> add target -> approve: active for its kind and target only', async () => {
    const { contract, mk, s } = await registered(2n);
    const L = ledger(s);
    assert.equal(L.order_status.lookup(ORDER), 1n);
    assert.deepEqual(L.order_hash.lookup(ORDER), HASH);
    assert.equal((await contract.circuits.isActiveFor(mk(s), ORDER, 2n, TARGET)).result, false); // pending
    const a = await contract.circuits.approveOrder(mk(s), ORDER);
    assert.equal(ledger(st(a)).order_status.lookup(ORDER), 2n);
    assert.equal(ledger(st(a)).total_approved, 1n);
    assert.equal((await contract.circuits.isActiveFor(mk(st(a)), ORDER, 2n, TARGET)).result, true);
    assert.equal((await contract.circuits.isActiveFor(mk(st(a)), ORDER, 3n, TARGET)).result, false); // a freeze order is not a clawback order
    assert.equal((await contract.circuits.isActiveFor(mk(st(a)), ORDER, 2n, b32('other'))).result, false);
    assert.equal((await contract.circuits.isActiveFor(mk(st(a)), b32('unknown'), 2n, TARGET)).result, false);
    assert.equal((await contract.circuits.statusOf(mk(st(a)), b32('unknown'))).result, 0n);
  });

  it('four eyes: only the approver activates; the owner key cannot be the approver; targets freeze after approval', async () => {
    const { contract, mk, s } = await registered();
    await assert.rejects(contract.circuits.approveOrder(mk(s, { ownerSecret: OWNER, approver: STRANGER }), ORDER), /Only the order approver/);
    await assert.rejects(contract.circuits.registerOrder(mk(s, { ownerSecret: STRANGER, approver: APPROVER }), b32('o2'), AUTH, HASH, 1n, BigInt(T0), BigInt(T0 + 10)), /Only the contract owner/);
    const a = await contract.circuits.approveOrder(mk(s), ORDER);
    await assert.rejects(contract.circuits.addTarget(mk(st(a)), ORDER, b32('more')), /only while the order is pending/);
    await assert.rejects(contract.circuits.approveOrder(mk(st(a)), ORDER), /Only a pending order/);
    // a deployment whose approver commitment is approver_commitment(owner secret) still cannot approve with the owner key
    const c2 = new Contract<PS>(witnesses as any);
    const ps: PS = { ownerSecret: OWNER, approver: OWNER };
    const { currentContractState } = await c2.initialState(createConstructorContext(ps, CPK), pureCircuits.owner_commitment(OWNER), pureCircuits.approver_commitment(OWNER));
    const mk2 = (state: any) => createCircuitContext({ circuitId: 't', contractAddress: ADDR, coinPublicKeyOrZswapState: CPK, contractState: state, privateState: ps, time: T0, parentBlockHash: SIM_BLOCK_HASH } as any);
    const r = await c2.circuits.registerOrder(mk2(currentContractState), ORDER, AUTH, HASH, 2n, BigInt(T0), BigInt(T0 + 10));
    await assert.rejects(c2.circuits.approveOrder(mk2(st(r)), ORDER), /owner key cannot approve/);
  });

  it('validity window at block time; reject and close end the order', async () => {
    const { contract, mk, s } = await registered(4n);
    const a = await contract.circuits.approveOrder(mk(s), ORDER);
    assert.equal((await contract.circuits.isActiveFor(mk(st(a), undefined, T0 - 20), ORDER, 4n, TARGET)).result, false); // before valid_from
    assert.equal((await contract.circuits.isActiveFor(mk(st(a), undefined, T0 + 86400), ORDER, 4n, TARGET)).result, false); // at valid_until
    const c = await contract.circuits.closeOrder(mk(st(a)), ORDER);
    assert.equal((await contract.circuits.isActiveFor(mk(st(c)), ORDER, 4n, TARGET)).result, false);
    await assert.rejects(contract.circuits.closeOrder(mk(st(c)), ORDER), /already closed/);
    const x = await registered(1n);
    const rj = await x.contract.circuits.rejectOrder(x.mk(x.s), ORDER);
    assert.equal(ledger(st(rj)).order_status.lookup(ORDER), 4n);
    await assert.rejects(x.contract.circuits.approveOrder(x.mk(st(rj)), ORDER), /Only a pending order/);
  });

  it('input checks; no target or document in clear on the ledger', async () => {
    const { contract, mk, s0, s } = { ...(await setup()), s: (await registered()).s };
    await assert.rejects(contract.circuits.registerOrder(mk(s0), ORDER, AUTH, HASH, 5n, BigInt(T0), BigInt(T0 + 10)), /Kind must be/);
    await assert.rejects(contract.circuits.registerOrder(mk(s0), ORDER, AUTH, HASH, 1n, BigInt(T0 + 10), BigInt(T0 + 10)), /window is empty/);
    await assert.rejects(contract.circuits.registerOrder(mk(s0), ORDER, AUTH, HASH, 1n, BigInt(T0 - 100), BigInt(T0 - 1)), /already expired/);
    await assert.rejects(contract.circuits.registerOrder(mk(s0), ORDER, AUTH, new Uint8Array(32), 1n, BigInt(T0), BigInt(T0 + 10)), /Order hash required/);
    await assert.rejects(contract.circuits.registerOrder(mk(s), ORDER, AUTH, HASH, 1n, BigInt(T0), BigInt(T0 + 10)), /already registered/);
    const hex = publicStateHex(s);
    assert.ok(!hex.includes(Buffer.from(TARGET).toString('hex')), 'target is stored only as target_key(order_id, target)');
    assert.ok(hex.includes(Buffer.from(pureCircuits.target_key(ORDER, TARGET)).toString('hex')));
  });

  it('constructor refuses the same commitment for owner and approver', async () => {
    const c = new Contract<PS>(witnesses as any);
    const same = pureCircuits.owner_commitment(OWNER);
    await assert.rejects(async () => c.initialState(createConstructorContext({ ownerSecret: OWNER, approver: APPROVER }, CPK), same, same), /key apart from the owner/);
  });
});
