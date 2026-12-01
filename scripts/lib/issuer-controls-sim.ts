/**
 * IssuerControls in the simulator, linked to a simulated PsavPassport and LegalOrderRegistry
 * (cross-contract isValid and isActiveFor). No network, no funds. Needs `npm run compile`.
 * Used by test/issuer-controls.test.ts.
 */
import { createCircuitContext, createConstructorContext } from '@midnight-ntwrk/compact-runtime';
import * as Controls from '../../build/IssuerControls/contract/index.js';
import * as Passport from '../../build/PsavPassport/contract/index.js';
import * as Orders from '../../build/LegalOrderRegistry/contract/index.js';
import { simAddress, contractRef, asDeployed, crossContract, SIM_BLOCK_HASH } from './sim-cross-contract.js';
import { controlsWitnesses, type ControlsPS } from './issuer-controls.js';
import { ownerScalar } from '../owner.js';

export { Controls, Passport, Orders };
export const CPK = '0'.repeat(64);
export const T0 = 1_800_000_000;
export const CONTROLS_ADDR = simAddress(0x1c01);
export const PASSPORT_ADDR = simAddress(0x9a56);
export const ORDERS_ADDR = simAddress(0x0bde);

export const b32 = (s: string): Uint8Array => {
  const x = Buffer.alloc(32);
  Buffer.from(s, 'utf-8').copy(x, 0, 0, Math.min(Buffer.byteLength(s), 32));
  return new Uint8Array(x);
};

export const P_OK = b32('passport:psav-a (fictitious)');
export const P_REVIEW = b32('passport:psav-b (fictitious)');
export const pure = Controls.pureCircuits;
export const witnesses = controlsWitnesses(pure);

// Order registry keys (the legal team's, apart from the issuer's).
const ORDER_OWNER = b32('order-owner-secret-test-only');
const ORDER_APPROVER = b32('order-approver-secret-test-only');
const ORDER_AUTH = b32('BR-TJSP-1VC (fictitious)');

async function passportChain() {
  const iss = b32('passport-issuer');
  const pw: any = {
    owner_scalar: (x: any) => [x.privateState, ownerScalar(iss, 'PsavPassport')],
    rule_origins: (x: any) => [x.privateState, [1n, ...Array(15).fill(0n)]],
    rule_verdicts: (x: any) => [x.privateState, [1n, ...Array(15).fill(0n)]],
    partner_id: (x: any) => [x.privateState, b32('p')], commit_salt: (x: any) => [x.privateState, b32('s')],
    reviewer_sig_hash: (x: any) => [x.privateState, new Uint8Array(32)], evidence_hash: (x: any) => [x.privateState, b32('e')],
    sponsor_secret: (x: any) => [x.privateState, b32('x')],
  };
  const p = new Passport.Contract(pw);
  const init = (await p.initialState(createConstructorContext({}, CPK), Passport.pureCircuits.owner_key_of(ownerScalar(iss, 'PsavPassport')))).currentContractState;
  const step = async (state: any, circuit: string, ...args: unknown[]) => (await (p.circuits as any)[circuit](createCircuitContext({
    circuitId: circuit, contractAddress: PASSPORT_ADDR, coinPublicKeyOrZswapState: CPK, contractState: state, privateState: {}, time: T0,
  } as any), ...args)).context.callContext.currentQueryContext.state;
  let s = await step(init.data, 'issuePassport', P_OK, b32('pack'), b32('1.0.0'), 0n, BigInt(T0 - 60), BigInt(T0 - 60 + 31_536_000));
  s = await step(s, 'issuePassport', P_REVIEW, b32('pack'), b32('1.0.0'), 1n, BigInt(T0 - 60), BigInt(T0 - 60 + 31_536_000));
  return { init, state: s };
}

async function ordersChain() {
  const ow: any = {
    owner_scalar: (x: any) => [x.privateState, ownerScalar(ORDER_OWNER, 'LegalOrderRegistry')],
    approver_scalar: (x: any) => [x.privateState, ownerScalar(ORDER_APPROVER, 'LegalOrderRegistry')],
  };
  const o = new Orders.Contract(ow);
  const init = (await o.initialState(createConstructorContext({}, CPK), Orders.pureCircuits.owner_key_of(ownerScalar(ORDER_OWNER, 'LegalOrderRegistry')), Orders.pureCircuits.owner_key_of(ownerScalar(ORDER_APPROVER, 'LegalOrderRegistry')))).currentContractState;
  const step = async (state: any, circuit: string, args: unknown[], time = T0) => (await (o.circuits as any)[circuit](createCircuitContext({
    circuitId: circuit, contractAddress: ORDERS_ADDR, coinPublicKeyOrZswapState: CPK, contractState: state, privateState: {}, time, parentBlockHash: SIM_BLOCK_HASH,
  } as any), ...args)).context.callContext.currentQueryContext.state;
  return { init, state: init.data as any, step };
}

export type Sim = Awaited<ReturnType<typeof simulateControls>>;

/** Deploys IssuerControls (issuer = ownerSecret, approver = approverSecret) linked to the simulated passport and order registry. */
export async function simulateControls(ownerSecret: Uint8Array, approverSecret: Uint8Array, assetId: Uint8Array) {
  const C = new Controls.Contract<ControlsPS>(witnesses);
  const pc = await passportChain();
  const oc = await ordersChain();
  const refresh = () => crossContract({
    [PASSPORT_ADDR]: { state: asDeployed(pc.init, pc.state, 'PsavPassport'), module: Passport },
    [ORDERS_ADDR]: { state: asDeployed(oc.init, oc.state, 'LegalOrderRegistry'), module: Orders },
  });
  let cross = refresh();
  const { currentContractState } = await C.initialState(createConstructorContext({ book: new Map(), pending: new Map(), amounts: new Map(), identities: new Map() } as ControlsPS, CPK),
    pure.owner_key_of(ownerScalar(ownerSecret, 'IssuerControls')), pure.owner_key_of(ownerScalar(approverSecret, 'IssuerControls')), assetId, contractRef(PASSPORT_ADDR), contractRef(ORDERS_ADDR));
  const sim = {
    state: currentContractState.data as any,
    async call(circuit: string, ps: ControlsPS, args: unknown[], time = T0): Promise<any> {
      const r = await (C.circuits as any)[circuit](createCircuitContext({
        circuitId: circuit, contractAddress: CONTROLS_ADDR, coinPublicKeyOrZswapState: CPK, contractState: sim.state,
        privateState: ps, time, parentBlockHash: SIM_BLOCK_HASH, crossContract: cross,
      } as any), ...args);
      sim.state = r.context.callContext.currentQueryContext.state;
      return r.result;
    },
    get L() { return Controls.ledger(sim.state); },
    /** Registers an order naming `targets` in the linked registry; approved unless approve = false. */
    async order(order_id: Uint8Array, kind: bigint, targets: Uint8Array[], o: { approve?: boolean; from?: number; until?: number } = {}) {
      oc.state = await oc.step(oc.state, 'registerOrder', [order_id, ORDER_AUTH, b32('hmac:' + Buffer.from(order_id).toString('hex').slice(0, 20)), kind, BigInt(o.from ?? T0 - 10), BigInt(o.until ?? T0 + 86_400)]);
      for (const t of targets) oc.state = await oc.step(oc.state, 'addTarget', [order_id, t]);
      if (o.approve !== false) oc.state = await oc.step(oc.state, 'approveOrder', [order_id]);
      cross = refresh();
    },
    async closeOrder(order_id: Uint8Array) {
      oc.state = await oc.step(oc.state, 'closeOrder', [order_id]);
      cross = refresh();
    },
  };
  return sim;
}
