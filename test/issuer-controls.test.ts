/**
 * compact/IssuerControls.compact in the simulator (PRD item 1): freeze by order, four-eyes clawback,
 * denylist screening, supply commitment, holder requests settled by the issuer. Linked to simulated
 * PsavPassport and LegalOrderRegistry. Setup: scripts/lib/issuer-controls-sim.ts. Needs build/.
 * Secrets here are test labels; real secrets are 32 random bytes.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { publicStateHex } from './helpers.js';
import { newPS, hex, settleBalance, settleSupply, commitAmount, restrictionNotice, type ControlsPS } from '../scripts/lib/issuer-controls.js';
import { simulateControls, pure, b32, T0, P_OK, P_REVIEW, type Sim } from '../scripts/lib/issuer-controls-sim.js';
import { SanctionsTree, keyedEntries, newPepper, newProviderKey, pepperCommitment, signSanctionsList } from '../scripts/lib/sanctions-list.js';
import * as Controls from '../build/IssuerControls/contract/index.js';
import { ownerScalar } from '../scripts/owner.js';

const sha = (s: string) => new Uint8Array(createHash('sha256').update(s).digest());
const ISSUER = b32('issuer-secret-test-only');
const APPROVER = b32('approver-secret-test-only');
const HOLDER_A = b32('holder-a-secret-test-only');
const HOLDER_B = b32('holder-b-secret-test-only');
const STRANGER = b32('someone-else-entirely');
const ASSET = b32('asset:BRL-deposit (example)');

const A = b32('acct:retail-a'), B = b32('acct:retail-b'), PSAV = b32('acct:psav-a');
const ID = { a: { id_hash: sha('cpf:000.000.001-91 (fictitious)'), salt: sha('id-salt-a') }, b: { id_hash: sha('cpf:000.000.002-72 (fictitious)'), salt: sha('id-salt-b') }, psav: { id_hash: sha('lei:psav-a (fictitious)'), salt: sha('id-salt-p') } };
const LISTED = sha('cpf:999.999.999-99 (fictitious, listed)');
const PROVIDER = b32('provider:issuer-compliance');
const hc = (secret: Uint8Array, acct: Uint8Array) => pure.holder_commitment(secret, acct);
const ic = (i: { id_hash: Uint8Array; salt: Uint8Array }) => pure.identity_commitment(i.id_hash, i.salt);

let saltN = 0;
const det = () => sha('salt-' + saltN++);

/** A signed denylist snapshot listing `listed` identifier hashes (keyed by a fresh pepper). */
function snapshot(sk: bigint, listed: Uint8Array[], o: { issued_at?: number; valid_until?: number } = {}) {
  const pepper = newPepper();
  const entries = keyedEntries(pepper, listed.map(hex));
  const tree = new SanctionsTree(entries);
  const list = signSanctionsList({ pureCircuits: pure } as any, sk, {
    provider_id: PROVIDER, list_root: tree.rootBytes, pepper_commit: pepperCommitment(pepper),
    issued_at: BigInt(o.issued_at ?? T0 - 60), valid_until: BigInt(o.valid_until ?? T0 + 86_400),
  });
  return { list, pepper, tree };
}

async function setup(listed: Uint8Array[] = [LISTED]) {
  const sys = await simulateControls(ISSUER, APPROVER, ASSET);
  const key = newProviderKey();
  const snap = snapshot(key.sk, listed);
  const iss: ControlsPS = newPS({ ownerSecret: ISSUER, saltSource: det, ...snap });
  iss.identities.set(hex(A), ID.a); iss.identities.set(hex(B), ID.b); iss.identities.set(hex(PSAV), ID.psav);
  await sys.call('registerSanctionsProvider', iss, [PROVIDER, key.pk]);
  return { sys, iss, key };
}

async function withAccounts() {
  const x = await setup();
  await x.sys.call('enrollAccount', x.iss, [A, hc(HOLDER_A, A), ic(ID.a)]);
  await x.sys.call('enrollAccount', x.iss, [B, hc(HOLDER_B, B), ic(ID.b)]);
  return x;
}

async function issue(sys: Sim, iss: ControlsPS, id: Uint8Array, amount: bigint) {
  const before = iss.book.get(hex(id))?.value ?? 0n;
  const supply = iss.supply?.value ?? 0n;
  await sys.call('issue', iss, [id, amount]);
  settleBalance(iss, pure, sys.L.balance_commit.lookup(id), id, before + amount);
  settleSupply(iss, pure, sys.L.supply_commit, supply + amount);
}

/** Holder files a request; the amount opening reaches the issuer off chain. */
function amount(iss: ControlsPS, ref: Uint8Array, value: bigint) {
  const a = commitAmount(pure, value, sha('amount-salt:' + hex(ref)));
  iss.amounts.set(hex(ref), a.opening);
  return a.commit;
}
const holder = (secret: Uint8Array) => newPS({ holderSecret: secret });

describe('IssuerControls: deployment', () => {
  it('constructor: recovery account at zero, supply at zero, approver apart from the issuer', async () => {
    const { sys } = await setup();
    const L = sys.L;
    const xy = (k: any) => `${k.x}:${k.y}`;
    assert.equal(xy(L.owner_key), xy(pure.owner_key_of(ownerScalar(ISSUER, 'IssuerControls'))));
    assert.equal(xy(L.approver_key), xy(pure.owner_key_of(ownerScalar(APPROVER, 'IssuerControls'))));
    assert.equal(L.account_kind.lookup(pure.recovery_account()), 3n);
    assert.equal(hex(L.balance_commit.lookup(pure.recovery_account())), hex(pure.zero_balance_commitment(pure.recovery_account())));
    assert.equal(hex(L.supply_commit), hex(pure.zero_supply_commitment()));
  });

  it('a deployment whose approver key comes from the issuer secret is refused at the constructor', async () => {
    // one secret gives one key per contract, so approver_key == owner_key and the four-eyes assert fires at deploy
    await assert.rejects(simulateControls(ISSUER, ISSUER, ASSET), /Approver must be a key apart from the issuer/);
  });
});

describe('IssuerControls: enrollment and denylist', () => {
  it('KYC and PSAV routes enroll after screening; identity and its salt stay off the public state', async () => {
    const { sys, iss } = await setup();
    await assert.rejects(sys.call('enrollAccount', newPS({ ownerSecret: STRANGER }), [A, hc(HOLDER_A, A), ic(ID.a)]), /Only the issuer/);
    await sys.call('enrollAccount', iss, [A, hc(HOLDER_A, A), ic(ID.a)]);
    await assert.rejects(sys.call('enrollPsav', iss, [PSAV, P_REVIEW, hc(HOLDER_B, PSAV), ic(ID.psav)]), /PsavPassport is not valid/);
    await sys.call('enrollPsav', iss, [PSAV, P_OK, hc(HOLDER_B, PSAV), ic(ID.psav)]);
    const L = sys.L;
    assert.equal(L.account_kind.lookup(A), 2n);
    assert.equal(L.account_kind.lookup(PSAV), 1n);
    assert.equal(hex(L.account_screened_root.lookup(A)), hex(iss.list!.list_root));
    assert.equal(await sys.call('isEligible', iss, [A]), true);
    assert.equal(await sys.call('isEligible', iss, [pure.recovery_account()]), false);
    const pub = publicStateHex(sys.state);
    for (const [n, v] of Object.entries({ id_a: ID.a.id_hash, salt_a: ID.a.salt, id_p: ID.psav.id_hash, pepper: iss.pepper! })) assert.ok(!pub.includes(hex(v)), `${n} leaked into the public state`);
  });

  it('a listed identity is refused at enrollment; a wrong identity opening is refused', async () => {
    const { sys, iss } = await setup();
    const L1 = b32('acct:listed');
    iss.identities.set(hex(L1), { id_hash: LISTED, salt: sha('s') });
    await assert.rejects(sys.call('enrollAccount', iss, [L1, hc(HOLDER_A, L1), ic({ id_hash: LISTED, salt: sha('s') })]), /on the denylist/);
    await assert.rejects(sys.call('enrollAccount', iss, [A, hc(HOLDER_A, A), ic(ID.b)]), /Identity opening does not match/);
  });

  it('a newly listed holder is stopped at issuance and settlement; the issuer refuses the request', async () => {
    const { sys, iss, key } = await withAccounts();
    await issue(sys, iss, A, 100n);
    const RID = b32('req:redeem-1');
    await sys.call('requestRedeem', holder(HOLDER_A), [RID, A, amount(iss, RID, 10n)]);
    Object.assign(iss, snapshot(key.sk, [LISTED, ID.a.id_hash], { issued_at: T0 - 30 }));
    await assert.rejects(sys.call('issue', iss, [A, 5n]), /on the denylist/);
    await assert.rejects(sys.call('settleRedeem', iss, [RID]), /on the denylist/);
    await sys.call('refuseRequest', iss, [RID]);
    assert.equal(sys.L.request_status.lookup(RID), 3n);
  });

  it('an expired, superseded or unregistered snapshot is refused', async () => {
    const { sys, iss, key } = await withAccounts();
    await assert.rejects(sys.call('issue', iss, [A, 5n], T0 + 90_000), /Sanctions list expired/);
    await sys.call('setSanctionsMinIssuedAt', iss, [PROVIDER, BigInt(T0)]);
    await assert.rejects(sys.call('issue', iss, [A, 5n]), /superseded/);
    Object.assign(iss, snapshot(key.sk, [LISTED], { issued_at: T0 }));
    await sys.call('revokeSanctionsProvider', iss, [PROVIDER]);
    await assert.rejects(sys.call('issue', iss, [A, 5n]), /provider revoked/);
  });
});

describe('IssuerControls: issuance, requests and supply', () => {
  it('issue adds to balance and supply; amounts and balances stay off the public state', async () => {
    const { sys, iss } = await withAccounts();
    await issue(sys, iss, A, 100n);
    await issue(sys, iss, B, 50n);
    assert.equal(iss.supply!.value, 150n);
    assert.equal(sys.L.total_issue_ops, 2n);
    assert.equal(hex(sys.L.supply_commit), hex(pure.value_commitment(150n, iss.supply!.salt)));
    const pub = publicStateHex(sys.state);
    assert.ok(!pub.includes(hex(iss.supply!.salt)) && !pub.includes(hex(iss.book.get(hex(A))!.salt)));
  });

  it('redeem: holder-only request, issuer settles; balance and supply go down; insufficient balance reverts', async () => {
    const { sys, iss } = await withAccounts();
    await issue(sys, iss, A, 100n);
    const R1 = b32('req:r1'), R2 = b32('req:r2');
    await assert.rejects(sys.call('requestRedeem', holder(STRANGER), [R1, A, amount(iss, R1, 30n)]), /Only the account holder/);
    await sys.call('requestRedeem', holder(HOLDER_A), [R1, A, amount(iss, R1, 30n)]);
    await assert.rejects(sys.call('requestRedeem', holder(HOLDER_A), [R1, A, amount(iss, R1, 30n)]), /Request id already used/);
    await assert.rejects(sys.call('settleRedeem', newPS({ ownerSecret: STRANGER }), [R1]), /Only the issuer/);
    await sys.call('settleRedeem', iss, [R1]);
    settleBalance(iss, pure, sys.L.balance_commit.lookup(A), A, 70n);
    settleSupply(iss, pure, sys.L.supply_commit, 70n);
    assert.equal(sys.L.request_status.lookup(R1), 2n);
    await assert.rejects(sys.call('settleRedeem', iss, [R1]), /not pending/);
    await sys.call('requestRedeem', holder(HOLDER_A), [R2, A, amount(iss, R2, 500n)]);
    await assert.rejects(sys.call('settleRedeem', iss, [R2]), /Insufficient balance/);
  });

  it('the issuer settles exactly the committed amount: another opening reverts', async () => {
    const { sys, iss } = await withAccounts();
    await issue(sys, iss, A, 100n);
    const R = b32('req:r3');
    await sys.call('requestRedeem', holder(HOLDER_A), [R, A, amount(iss, R, 30n)]);
    iss.amounts.set(hex(R), { value: 31n, salt: sha('amount-salt:' + hex(R)) });
    await assert.rejects(sys.call('settleRedeem', iss, [R]), /Amount opening does not match/);
  });

  it('transfer: holder of `from` requests, issuer settles; both screened; supply unchanged', async () => {
    const { sys, iss } = await withAccounts();
    await issue(sys, iss, A, 100n);
    const T = b32('req:t1');
    await assert.rejects(sys.call('requestTransfer', holder(HOLDER_B), [T, A, B, amount(iss, T, 40n)]), /Only the account holder/);
    await assert.rejects(sys.call('requestTransfer', holder(HOLDER_A), [T, A, A, amount(iss, T, 40n)]), /same account/);
    await sys.call('requestTransfer', holder(HOLDER_A), [T, A, B, amount(iss, T, 40n)]);
    const supply = hex(sys.L.supply_commit);
    await sys.call('settleTransfer', iss, [T]);
    settleBalance(iss, pure, sys.L.balance_commit.lookup(A), A, 60n);
    settleBalance(iss, pure, sys.L.balance_commit.lookup(B), B, 40n);
    assert.equal(hex(sys.L.supply_commit), supply);
    assert.equal(hex(sys.L.account_screened_root.lookup(B)), hex(iss.list!.list_root));
  });
});

describe('IssuerControls: freeze by order', () => {
  it('freeze needs an active freeze or clawback order naming the account; frozen accounts are stopped', async () => {
    const { sys, iss } = await withAccounts();
    await issue(sys, iss, A, 100n);
    const O = b32('order:freeze-1');
    await assert.rejects(sys.call('freeze', iss, [A, O, 2n]), /No active order/);
    await sys.order(O, 2n, [A], { approve: false });
    await assert.rejects(sys.call('freeze', iss, [A, O, 2n]), /No active order/); // pending
    await assert.rejects(sys.call('freeze', iss, [A, O, 1n]), /freeze \(2\) or clawback \(3\)/);
    const O2 = b32('order:freeze-2');
    await sys.order(O2, 2n, [B]);
    await assert.rejects(sys.call('freeze', iss, [A, O2, 2n]), /No active order/); // names another account
    await sys.order(b32('order:freeze-3'), 2n, [A]);
    await assert.rejects(sys.call('freeze', newPS({ ownerSecret: STRANGER }), [A, b32('order:freeze-3'), 2n]), /Only the issuer/);
    await sys.call('freeze', iss, [A, b32('order:freeze-3'), 2n]);
    assert.ok(sys.L.frozen.member(A));
    assert.equal(sys.L.freeze_order_kind.lookup(pure.freeze_key(A, b32('order:freeze-3'))), 2n);
    assert.equal(sys.L.freeze_orders_applied.lookup(A), 1n);
    await assert.rejects(sys.call('freeze', iss, [A, b32('order:freeze-3'), 2n]), /already applied/);
    assert.equal(await sys.call('isEligible', iss, [A]), false);
    await assert.rejects(sys.call('issue', iss, [A, 1n]), /Account is frozen/);
    const R = b32('req:frozen');
    await assert.rejects(sys.call('requestRedeem', holder(HOLDER_A), [R, A, amount(iss, R, 1n)]), /Account is frozen/);
    const T = b32('req:to-frozen');
    await sys.call('requestTransfer', holder(HOLDER_B), [T, B, A, amount(iss, T, 1n)]);
    await assert.rejects(sys.call('settleTransfer', iss, [T]), /Account is frozen/);
  });

  it('unfreeze only once the order is no longer active', async () => {
    const { sys, iss } = await withAccounts();
    const O = b32('order:freeze-u');
    await sys.order(O, 2n, [A]);
    await sys.call('freeze', iss, [A, O, 2n]);
    await assert.rejects(sys.call('unfreeze', iss, [A, O]), /still active/);
    await sys.closeOrder(O);
    await sys.call('unfreeze', iss, [A, O]);
    assert.equal(sys.L.frozen.member(A), false);
    assert.equal(sys.L.total_freezes, 1n);
  });

  it('an account frozen under two orders stays frozen until both are lifted', async () => {
    const { sys, iss } = await withAccounts();
    const O1 = b32('order:freeze-m1'), O2 = b32('order:clawback-m2');
    await sys.order(O1, 2n, [A]);
    await sys.order(O2, 3n, [A]);
    await sys.call('freeze', iss, [A, O1, 2n]);
    await sys.call('freeze', iss, [A, O2, 3n]);
    assert.equal(sys.L.freeze_orders_applied.lookup(A), 2n);
    await sys.closeOrder(O1);
    await sys.call('unfreeze', iss, [A, O1]);
    assert.ok(sys.L.frozen.member(A)); // O2 still applies
    await assert.rejects(sys.call('unfreeze', iss, [A, O2]), /still active/);
    await assert.rejects(sys.call('unfreeze', iss, [A, O1]), /not applied/);
    await sys.closeOrder(O2);
    await sys.call('unfreeze', iss, [A, O2]);
    assert.equal(sys.L.frozen.member(A), false);
  });

  it('a denylist snapshot dated in the future is refused', async () => {
    const { sys, iss, key } = await withAccounts();
    Object.assign(iss, snapshot(key.sk, [LISTED], { issued_at: T0 + 600 }));
    await assert.rejects(sys.call('issue', iss, [A, 1n]), /issued in the future/);
  });
});

describe('IssuerControls: clawback (four eyes, by order)', () => {
  async function frozenWithClawbackOrder() {
    const x = await withAccounts();
    await issue(x.sys, x.iss, A, 100n);
    const O = b32('order:clawback-1');
    await x.sys.order(O, 3n, [A]);
    await x.sys.call('freeze', x.iss, [A, O, 3n]);
    return { ...x, O };
  }
  const approverPS = (secret = APPROVER) => newPS({ approverSecret: secret });

  it('propose -> approve -> execute moves the amount to recovery; supply unchanged until burn', async () => {
    const { sys, iss, O } = await frozenWithClawbackOrder();
    const C = b32('clawback:1');
    await sys.call('proposeClawback', iss, [C, A, O, amount(iss, C, 25n)]);
    await assert.rejects(sys.call('executeClawback', iss, [C]), /not approved/);
    await assert.rejects(sys.call('approveClawback', approverPS(STRANGER), [C]), /Only the approver/);
    await sys.call('approveClawback', approverPS(), [C]);
    await assert.rejects(sys.call('approveClawback', approverPS(), [C]), /not awaiting approval/);
    const supply = hex(sys.L.supply_commit);
    await sys.call('executeClawback', iss, [C]);
    settleBalance(iss, pure, sys.L.balance_commit.lookup(A), A, 75n);
    settleBalance(iss, pure, sys.L.balance_commit.lookup(pure.recovery_account()), pure.recovery_account(), 25n);
    assert.equal(hex(sys.L.supply_commit), supply);
    assert.equal(sys.L.clawback_status.lookup(C), 3n);
    assert.equal(sys.L.total_clawbacks, 1n);
    await sys.call('burnRecovered', iss, [25n]);
    settleBalance(iss, pure, sys.L.balance_commit.lookup(pure.recovery_account()), pure.recovery_account(), 0n);
    settleSupply(iss, pure, sys.L.supply_commit, 75n);
    await assert.rejects(sys.call('burnRecovered', iss, [1n]), /Recovery balance below/);
  });

  it('needs the account frozen and an active clawback order (a freeze order is not enough)', async () => {
    const { sys, iss } = await withAccounts();
    await issue(sys, iss, A, 100n);
    const F = b32('order:freeze-only'), CO = b32('order:clawback-2'), C = b32('clawback:2');
    await sys.order(CO, 3n, [A]);
    await assert.rejects(sys.call('proposeClawback', iss, [C, A, CO, amount(iss, C, 5n)]), /needs the account frozen/);
    await sys.order(F, 2n, [A]);
    await sys.call('freeze', iss, [A, F, 2n]);
    await assert.rejects(sys.call('proposeClawback', iss, [C, A, F, amount(iss, C, 5n)]), /No active clawback order/);
    await sys.call('proposeClawback', iss, [C, A, CO, amount(iss, C, 5n)]);
    await sys.closeOrder(CO);
    await assert.rejects(sys.call('approveClawback', approverPS(), [C]), /No active clawback order/);
  });

  it('the executed amount is the approved one: another opening reverts', async () => {
    const { sys, iss, O } = await frozenWithClawbackOrder();
    const C = b32('clawback:4');
    await sys.call('proposeClawback', iss, [C, A, O, amount(iss, C, 5n)]);
    await sys.call('approveClawback', approverPS(), [C]);
    iss.amounts.set(hex(C), { value: 99n, salt: sha('amount-salt:' + hex(C)) });
    await assert.rejects(sys.call('executeClawback', iss, [C]), /Amount opening does not match/);
  });
});

describe('IssuerControls: notice to the holder', () => {
  it('held back while the order imposes secrecy, then names the order but not reason or amount', () => {
    const r = { kind: 'freeze' as const, account_id: 'acct:retail-a', order_ref: 'order:freeze-1', authority: 'BR-TJSP-1VC', secrecy_until: T0 + 100 };
    assert.deepEqual(restrictionNotice(r, T0), { allowed: false, held_until: T0 + 100 });
    const n = restrictionNotice(r, T0 + 100);
    assert.ok(n.allowed && /bloqueada/.test(n.text) && /order:freeze-1/.test(n.text));
    assert.ok(restrictionNotice({ ...r, kind: 'clawback', secrecy_until: undefined }, T0, 'en').allowed);
    assert.throws(() => restrictionNotice({ ...r, secrecy_until: NaN }, T0), /unix time/);
  });
});

// Keep the generated module referenced (type-checks the build path the sim uses).
void Controls;
