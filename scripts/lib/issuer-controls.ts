/**
 * scripts/lib/issuer-controls.ts: the network-free side of compact/IssuerControls.compact (PRD item 1).
 * Witnesses fed from one party's private state, the off-chain book (balance, amount, identity and
 * supply openings), and the notice to the account holder about a restriction.
 *
 * Who holds what:
 *   issuer   owner secret, every balance opening, identity openings (from its KYC records), request
 *            and clawback amount openings, the supply opening, the denylist snapshot, pepper and tree
 *   holder   its holder secret; it hands the issuer the opening of each request amount off chain
 *   approver its approver secret; it receives the clawback amount opening to check what it approves
 * A party missing what a witness needs makes the call fail off chain, before any proof.
 */
import { randomBytes } from 'node:crypto';
import type { WitnessContext } from '@midnight-ntwrk/compact-runtime';
import type { Ledger, Witnesses } from '../../build/IssuerControls/contract/index.js';
import type { SanctionsListWitness, SanctionsPath, SanctionsTree } from './sanctions-list.js';
import { ownerScalar } from '../owner.js';

export type Opening = { value: bigint; salt: Uint8Array };
export type Identity = { id_hash: Uint8Array; salt: Uint8Array };

export type ControlsPS = {
  ownerSecret?: Uint8Array;
  approverSecret?: Uint8Array;
  holderSecret?: Uint8Array;
  /** account hex -> current balance opening */
  book: Map<string, Opening>;
  /** account hex -> salt drawn by the last circuit, until settleBalance() confirms it */
  pending: Map<string, Uint8Array>;
  /** request or clawback id hex -> amount opening */
  amounts: Map<string, Opening>;
  /** account hex -> identity opening (issuer's KYC record) */
  identities: Map<string, Identity>;
  supply?: Opening;
  pendingSupply?: Uint8Array;
  list?: SanctionsListWitness;
  pepper?: Uint8Array;
  tree?: SanctionsTree;
  /** TESTS ONLY: deterministic salts. */
  saltSource?: () => Uint8Array;
};

export const hex = (u: Uint8Array) => Buffer.from(u).toString('hex');
export const newPS = (p: Partial<ControlsPS> = {}): ControlsPS =>
  ({ book: new Map(), pending: new Map(), amounts: new Map(), identities: new Map(), ...p });

type Pure = {
  zero_balance_salt(id: Uint8Array): Uint8Array;
  zero_supply_salt(): Uint8Array;
  value_commitment(v: bigint, s: Uint8Array): Uint8Array;
};
type Ctx = WitnessContext<Ledger, ControlsPS>;
const need = <T>(v: T | undefined, what: string): T => {
  if (v === undefined) throw new Error(`${what} is not held by this party`);
  return v;
};
const salt = (ps: ControlsPS) => (ps.saltSource ? ps.saltSource() : new Uint8Array(randomBytes(32)));

export function controlsWitnesses(pure: Pure): Witnesses<ControlsPS> {
  return {
    owner_scalar: (c: Ctx) => [c.privateState, ownerScalar(need(c.privateState.ownerSecret, 'issuer secret'), 'IssuerControls')],
    approver_scalar: (c: Ctx) => [c.privateState, ownerScalar(need(c.privateState.approverSecret, 'approver secret'), 'IssuerControls')],
    holder_secret: (c: Ctx) => [c.privateState, need(c.privateState.holderSecret, 'holder secret')],
    balance_opening: (c: Ctx, id: Uint8Array) =>
      [c.privateState, c.privateState.book.get(hex(id)) ?? { value: 0n, salt: pure.zero_balance_salt(id) }],
    next_salt: (c: Ctx, id: Uint8Array) => {
      const s = salt(c.privateState);
      c.privateState.pending.set(hex(id), s);
      return [c.privateState, s];
    },
    amount_opening: (c: Ctx, ref: Uint8Array) => [c.privateState, need(c.privateState.amounts.get(hex(ref)), `amount opening of ${hex(ref).slice(0, 12)}`)],
    identity_opening: (c: Ctx, id: Uint8Array) => [c.privateState, need(c.privateState.identities.get(hex(id)), `identity opening of account ${hex(id).slice(0, 12)}`)],
    supply_opening: (c: Ctx) => [c.privateState, c.privateState.supply ?? { value: 0n, salt: pure.zero_supply_salt() }],
    next_supply_salt: (c: Ctx) => {
      const s = salt(c.privateState);
      c.privateState.pendingSupply = s;
      return [c.privateState, s];
    },
    sanctions_list: (c: Ctx) => [c.privateState, need(c.privateState.list, 'denylist snapshot')],
    sanctions_pepper: (c: Ctx) => [c.privateState, need(c.privateState.pepper, 'denylist pepper')],
    sanctions_path: (c: Ctx, key: bigint) => [c.privateState, need(c.privateState.tree, 'denylist tree').path(key) as SanctionsPath],
  } as Witnesses<ControlsPS>;
}

/** After a balance write: records the new opening if it opens the commitment now on chain. */
export function settleBalance(ps: ControlsPS, pure: Pure, onChain: Uint8Array, id: Uint8Array, value: bigint): void {
  const s = ps.pending.get(hex(id));
  if (!s) throw new Error('no pending salt for this account');
  if (hex(pure.value_commitment(value, s)) !== hex(onChain)) throw new Error('expected balance does not open the on-chain commitment');
  ps.book.set(hex(id), { value, salt: s });
  ps.pending.delete(hex(id));
}

/** After a supply write (issue, settleRedeem, burnRecovered). */
export function settleSupply(ps: ControlsPS, pure: Pure, onChain: Uint8Array, value: bigint): void {
  const s = ps.pendingSupply;
  if (!s) throw new Error('no pending supply salt');
  if (hex(pure.value_commitment(value, s)) !== hex(onChain)) throw new Error('expected supply does not open the on-chain commitment');
  ps.supply = { value, salt: s };
  ps.pendingSupply = undefined;
}

/** Holder or issuer side: a fresh amount opening and its commitment, for a request or a clawback. */
export function commitAmount(pure: Pure, value: bigint, s: Uint8Array = new Uint8Array(randomBytes(32))): { opening: Opening; commit: Uint8Array } {
  if (value <= 0n) throw new Error('amount must be positive');
  return { opening: { value, salt: s }, commit: pure.value_commitment(value, s) };
}

// ── notice to the account holder (LGPD art. 18, II and VIII; GDPR art. 15) ──

export type Restriction = { kind: 'freeze' | 'clawback'; account_id: string; order_ref: string; authority: string; secrecy_until?: number };

/**
 * The notice the issuer sends the holder of a frozen or clawed-back account. While the order imposes
 * secrecy (secrecy_until in the future) there is no notice: the result says until when it is held
 * back, and the issuer sends it when that date passes. Never names the reason or the amount: the
 * holder asks the authority for the case file.
 */
export function restrictionNotice(r: Restriction, now: number, lang: 'pt' | 'en' = 'pt'): { allowed: false; held_until: number } | { allowed: true; text: string } {
  if (r.secrecy_until !== undefined && !Number.isFinite(r.secrecy_until)) throw new Error('secrecy_until must be a unix time');
  if (r.secrecy_until !== undefined && now < r.secrecy_until) return { allowed: false, held_until: r.secrecy_until };
  const what = lang === 'pt'
    ? (r.kind === 'freeze' ? 'foi bloqueada' : 'teve valores recuperados (clawback)')
    : (r.kind === 'freeze' ? 'has been frozen' : 'has had funds recovered (clawback)');
  const text = lang === 'pt'
    ? `Sua conta ${r.account_id} ${what} em cumprimento à ordem ${r.order_ref} de ${r.authority}. O motivo e os detalhes estão no processo da autoridade. Você pode pedir acesso aos seus dados e informações sobre o compartilhamento (LGPD art. 18) pelo canal do encarregado.`
    : `Your account ${r.account_id} ${what} to comply with order ${r.order_ref} from ${r.authority}. The reason and details are in the authority's case file. You may request access to your data and information on its sharing (GDPR art. 15) through the data protection officer.`;
  return { allowed: true, text };
}
