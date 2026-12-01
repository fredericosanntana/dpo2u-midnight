/**
 * MandateRegistry (compact/MandateRegistry.compact, PRD item 3) in the simulator, linked to a
 * simulated LegalOrderRegistry: four-eyes activation, holder-only queries that spend budget,
 * window at block time, revocation, renewal (version), and basis 3 tied to an active order.
 * Needs build/ (npm run compile).
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createCircuitContext, createConstructorContext } from '@midnight-ntwrk/compact-runtime';
import { Contract, ledger, pureCircuits as pure } from '../build/MandateRegistry/contract/index.js';
import * as Orders from '../build/LegalOrderRegistry/contract/index.js';
import { b32 } from './helpers.js';
import { simAddress, contractRef, asDeployed, crossContract, SIM_BLOCK_HASH } from '../scripts/lib/sim-cross-contract.js';
import { ownerScalar } from '../scripts/owner.js';

type PS = { owner?: Uint8Array; approver?: Uint8Array; holder?: Uint8Array };
const need = (v: Uint8Array | undefined) => { if (!v) throw new Error('secret not held'); return v; };
const witnesses: any = {
  owner_scalar: (c: any) => [c.privateState, ownerScalar(need(c.privateState.owner), 'MandateRegistry')],
  approver_scalar: (c: any) => [c.privateState, ownerScalar(need(c.privateState.approver), 'MandateRegistry')],
  holder_secret: (c: any) => [c.privateState, need(c.privateState.holder)],
};
const CPK = '0'.repeat(64), ADDR = simAddress(0x3a1d), ORDERS_ADDR = simAddress(0x0bdf), T0 = 1_800_000_000;
const OWNER = b32('owner-secret-test-only'), APPROVER = b32('approver-secret-test-only'), HOLDER = b32('holder-secret-test-only'), STRANGER = b32('stranger');
const M = b32('mandate-1'), SCOPE = b32('scope-commit-1'), PURPOSE = b32('purpose-hash-1'), ZERO = new Uint8Array(32);
const owner: PS = { owner: OWNER }, approver: PS = { approver: APPROVER }, holder: PS = { holder: HOLDER };

async function setup() {
  // order registry with its own keys
  const oo = b32('order-owner'), oa = b32('order-approver');
  const O = new Orders.Contract<any>({ owner_scalar: (c: any) => [c.privateState, ownerScalar(oo, 'LegalOrderRegistry')], approver_scalar: (c: any) => [c.privateState, ownerScalar(oa, 'LegalOrderRegistry')] } as any);
  const oinit = (await O.initialState(createConstructorContext({}, CPK), Orders.pureCircuits.owner_key_of(ownerScalar(oo, 'LegalOrderRegistry')), Orders.pureCircuits.owner_key_of(ownerScalar(oa, 'LegalOrderRegistry')))).currentContractState;
  let ostate: any = oinit.data;
  const ostep = async (circuit: string, args: unknown[]) => {
    const r = await (O.circuits as any)[circuit](createCircuitContext({ circuitId: circuit, contractAddress: ORDERS_ADDR, coinPublicKeyOrZswapState: CPK, contractState: ostate, privateState: {}, time: T0, parentBlockHash: SIM_BLOCK_HASH } as any), ...args);
    ostate = r.context.callContext.currentQueryContext.state;
  };
  let cross = crossContract({ [ORDERS_ADDR]: { state: asDeployed(oinit, ostate, 'LegalOrderRegistry'), module: Orders } });
  const C = new Contract<PS>(witnesses);
  const { currentContractState } = await C.initialState(createConstructorContext({}, CPK), pure.owner_key_of(ownerScalar(OWNER, 'MandateRegistry')), pure.owner_key_of(ownerScalar(APPROVER, 'MandateRegistry')), contractRef(ORDERS_ADDR));
  const sys = {
    state: currentContractState.data as any,
    async call(circuit: string, ps: PS, args: unknown[], time = T0): Promise<any> {
      const r = await (C.circuits as any)[circuit](createCircuitContext({ circuitId: circuit, contractAddress: ADDR, coinPublicKeyOrZswapState: CPK, contractState: sys.state, privateState: ps, time, parentBlockHash: SIM_BLOCK_HASH, crossContract: cross } as any), ...args);
      sys.state = r.context.callContext.currentQueryContext.state;
      return r.result;
    },
    get L() { return ledger(sys.state); },
    async infoOrder(order_id: Uint8Array, target: Uint8Array, approve = true) {
      await ostep('registerOrder', [order_id, b32('BR-BCB (fictitious)'), b32('hmac'), 1n, BigInt(T0 - 10), BigInt(T0 + 86_400)]);
      await ostep('addTarget', [order_id, target]);
      if (approve) await ostep('approveOrder', [order_id]);
      cross = crossContract({ [ORDERS_ADDR]: { state: asDeployed(oinit, ostate, 'LegalOrderRegistry'), module: Orders } });
    },
    async closeOrder(order_id: Uint8Array) {
      await ostep('closeOrder', [order_id]);
      cross = crossContract({ [ORDERS_ADDR]: { state: asDeployed(oinit, ostate, 'LegalOrderRegistry'), module: Orders } });
    },
  };
  return sys;
}
type Sys = Awaited<ReturnType<typeof setup>>;
const register = (sys: Sys, x: { id?: Uint8Array; basis?: bigint; order?: Uint8Array; budget?: bigint; from?: number; until?: number } = {}) =>
  sys.call('registerMandate', owner, [x.id ?? M, pure.holder_commitment(HOLDER), 1n, SCOPE, BigInt(x.from ?? T0 - 10), BigInt(x.until ?? T0 + 86_400), PURPOSE, x.basis ?? 1n, x.order ?? ZERO, x.budget ?? 2n]);
const q = (n: number) => b32('query-' + n);

describe('MandateRegistry', () => {
  it('register -> approve (four eyes) -> holder queries spend budget -> owner records the answer', async () => {
    const sys = await setup();
    await assert.rejects(register(sys).then(() => sys.call('approveMandate', owner, [M])), /secret not held|Only the mandate approver/);
    const s2 = await setup();
    await assert.rejects(s2.call('registerMandate', { owner: STRANGER }, [M, pure.holder_commitment(HOLDER), 1n, SCOPE, BigInt(T0), BigInt(T0 + 10), PURPOSE, 1n, ZERO, 1n]), /Only the contract owner/);
    await register(s2);
    assert.equal(s2.L.mandate_status.lookup(M), 1n);
    assert.equal(await s2.call('isActive', owner, [M]), false);
    await assert.rejects(s2.call('recordQuery', holder, [M, q(1), b32('qh1')]), /not active/);
    await s2.call('approveMandate', approver, [M]);
    assert.equal(await s2.call('isActive', owner, [M]), true);
    await assert.rejects(s2.call('recordQuery', { holder: STRANGER }, [M, q(1), b32('qh1')]), /Only the mandate holder/);
    await s2.call('recordQuery', holder, [M, q(1), b32('qh1')]);
    await assert.rejects(s2.call('recordQuery', holder, [M, q(1), b32('qh1')]), /Query id already used/);
    await s2.call('recordQuery', holder, [M, q(2), b32('qh2')]);
    assert.equal(s2.L.mandate_used.lookup(M), 2n);
    await assert.rejects(s2.call('recordQuery', holder, [M, q(3), b32('qh3')]), /budget exhausted/);
    assert.equal(await s2.call('isActive', owner, [M]), false);
    await assert.rejects(s2.call('recordAnswer', { owner: STRANGER }, [q(1), b32('pack1')]), /Only the contract owner/);
    await s2.call('recordAnswer', owner, [q(1), b32('pack1')]);
    await assert.rejects(s2.call('recordAnswer', owner, [q(1), b32('pack1')]), /already answered/);
    assert.deepEqual([s2.L.total_queries, s2.L.total_answers], [2n, 1n]);
  });

  it('the owner key cannot approve', async () => {
    const sys = await setup();
    await register(sys);
    await assert.rejects(sys.call('approveMandate', { approver: OWNER }, [M]), /Only the mandate approver|owner key cannot approve/);
  });

  it('window at block time; revocation by either key stops queries and answers', async () => {
    const sys = await setup();
    await register(sys, { from: T0 + 100, until: T0 + 200 });
    await sys.call('approveMandate', approver, [M]);
    await assert.rejects(sys.call('recordQuery', holder, [M, q(1), b32('qh')], T0), /not yet valid/);
    await sys.call('recordQuery', holder, [M, q(1), b32('qh')], T0 + 150);
    await assert.rejects(sys.call('recordQuery', holder, [M, q(2), b32('qh')], T0 + 200), /expired/);
    await sys.call('revokeMandateAsApprover', approver, [M]);
    await assert.rejects(sys.call('recordAnswer', owner, [q(1), b32('pack')]), /not active/);
    await assert.rejects(sys.call('revokeMandate', owner, [M]), /already revoked/);
    await assert.rejects(sys.call('renewMandate', owner, [M, BigInt(T0), BigInt(T0 + 500), 2n]), /cannot be renewed/);
  });

  it('renewal: version + 1, back to pending, budget reset; an answer to a query of the old version is refused', async () => {
    const sys = await setup();
    await register(sys, { budget: 1n });
    await sys.call('approveMandate', approver, [M]);
    await sys.call('recordQuery', holder, [M, q(1), b32('qh')]);
    await sys.call('renewMandate', owner, [M, BigInt(T0 - 10), BigInt(T0 + 500), 5n]);
    assert.deepEqual([sys.L.mandate_version.lookup(M), sys.L.mandate_status.lookup(M), sys.L.mandate_used.lookup(M), sys.L.mandate_budget.lookup(M)], [2n, 1n, 0n, 5n]);
    await sys.call('approveMandate', approver, [M]);
    await assert.rejects(sys.call('recordAnswer', owner, [q(1), b32('pack')]), /renewed since the query/);
  });

  it('basis 3 needs an active information order naming the scope commitment, at approval and at each query', async () => {
    const sys = await setup();
    const ORD = b32('order-info-1');
    await assert.rejects(sys.call('registerMandate', owner, [M, pure.holder_commitment(HOLDER), 1n, SCOPE, BigInt(T0 - 10), BigInt(T0 + 86_400), PURPOSE, 3n, ZERO, 2n]), /order id is required/);
    await assert.rejects(sys.call('registerMandate', owner, [M, pure.holder_commitment(HOLDER), 1n, SCOPE, BigInt(T0 - 10), BigInt(T0 + 86_400), PURPOSE, 1n, ORD, 2n]), /order id is required/);
    await register(sys, { basis: 3n, order: ORD });
    await assert.rejects(sys.call('approveMandate', approver, [M]), /No active authority order/);
    await sys.infoOrder(ORD, b32('another-scope'));
    await assert.rejects(sys.call('approveMandate', approver, [M]), /No active authority order/);
    const ORD2 = b32('order-info-2');
    await register(sys, { id: b32('mandate-2'), basis: 3n, order: ORD2 });
    await sys.infoOrder(ORD2, SCOPE);
    await sys.call('approveMandate', approver, [b32('mandate-2')]);
    await sys.call('recordQuery', holder, [b32('mandate-2'), q(1), b32('qh')]);
    await sys.closeOrder(ORD2);
    await assert.rejects(sys.call('recordQuery', holder, [b32('mandate-2'), q(2), b32('qh')]), /No active authority order/);
  });
});
