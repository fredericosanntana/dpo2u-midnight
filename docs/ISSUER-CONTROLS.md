# IssuerControls: freeze, clawback, denylist and supply for a regulated issuer

`compact/IssuerControls.compact` is the register a regulated issuer of a tokenized deposit or stablecoin runs on Midnight (PRD item 1). It takes the reference issuer in `compact/examples/ShieldedDepositIssuer.compact` and adds the controls regulators ask of such an issuer: freezing and seizing funds on a legal order, screening against a denylist, and a supply figure an auditor can test against reserves. Balances, amounts, the supply and the holders' identities never reach the ledger.

Code: the contract, `scripts/lib/issuer-controls.ts` (witnesses, the issuer's book, the holder notice), `scripts/lib/issuer-controls-sim.ts` (simulator linked to PsavPassport and LegalOrderRegistry), `test/issuer-controls.test.ts`.

## Roles

| Role | Key | Does |
|---|---|---|
| Issuer | `owner_scalar` (its key is `owner_key`) | enrolls accounts, issues, settles requests, freezes, proposes and executes clawbacks, burns recovered units |
| Approver | `approver_scalar` (compliance or DPO; its key is `approver_key`, never `owner_key`) | approves each clawback |
| Holder | `holder_secret`, bound to one account | files redemption and transfer requests |
| Legal team | its own keys in `LegalOrderRegistry` | registers and activates the orders that freezes and clawbacks need |

## Controls

**Freeze by order.** `freeze(account, order_id, kind)` needs `LegalOrderRegistry.isActiveFor(order_id, kind, account)` with kind 2 (freeze) or 3 (clawback). Every order that covers the account is applied with its own `freeze` call. `unfreeze(account, order_id)` lifts one applied order once it is no longer active (closed, rejected or expired); the account stays frozen while any applied order remains. Denylist snapshots dated in the future are refused. The issuer cannot freeze on its own suspicion: a denylist hit already stops every operation, and a freeze without a court or administrative order would have no legal basis. A frozen account cannot receive issuance, file requests, or take part in a settlement.

**Clawback with four eyes.** The issuer proposes (`proposeClawback`, amount as a salted commitment), the approver approves, and the issuer executes. Every step checks that the account is frozen and that an active clawback order (kind 3) names it, so closing the order stops a clawback midway. The executed amount must open the commitment the approver saw. Clawed-back units go to the recovery account (`recovery_account()`); `burnRecovered` retires them once they are returned or forfeited under the order.

**Denylist.** Each account carries `identity_commitment(id_hash, salt)`, where `id_hash` is sha256 of the holder's normalized identifier, from the issuer's KYC record. Enrollment, issuance and every settlement prove in the circuit that `id_hash` is not in a signed snapshot. The snapshot format, signature, keyed digests and pepper are the ones of TravelRuleGate v12 (`scripts/lib/sanctions-list.ts`), so a sanctions snapshot signed for the gate works here, and the issuer can sign its own denylist with its compliance key. The ledger records which list root screened each account last (`account_screened_root`).

**Requests settled by the issuer.** Only the issuer holds every balance opening, the identity openings and the pepper, so only it can prove the screening. Holders file `requestRedeem` or `requestTransfer` with their key and a commitment to the amount, and hand the opening to the issuer off chain. The issuer settles (`settleRedeem`, `settleTransfer`) or refuses (`refuseRequest`). Eligibility is re-checked for the receiver of a transfer, not for a redemption, so a lapsed passport does not trap funds.

**Supply commitment.** `supply_commit` commits to issued minus redeemed and burned. Clawbacks leave it unchanged. The auditor gets the opening off chain and tests it against reserves; PRD item 6 links it to SolvencyRegistry.

## What is public

Account ids, kinds, holder and identity commitments, a PSAV account's passport id, balance commitments, when an account is issued to, settled, frozen or clawed back (never how much), the order id behind a freeze or clawback, the denylist root used last per account, and request routes (from, to). The amount of any operation, balances, the supply and identities are not public.

## Data protection (LGPD / GDPR)

- **Legal basis.** Freezes and clawbacks: compliance with a legal or regulatory obligation and with the order (LGPD art. 7, II and VI; GDPR art. 6(1)(c)). Screening: legal obligation under AML rules (Lei 9.613/1998; AMLR).
- **Minimisation.** The denylist holds keyed digests only, never names or CPF. The account holds a salted identity commitment; the opening stays in the issuer's KYC records. The reason for a freeze stays in the order flow (`src/legal-orders`), off chain.
- **Notice to the holder.** `restrictionNotice` (scripts/lib/issuer-controls.ts) writes the notice of a freeze or clawback, naming the order and the authority but not the reason or the amount. While the order imposes secrecy it returns the date until which the notice is held back (LGPD art. 18; GDPR art. 15 and art. 23 restrictions).
- **Erasure.** Identity and balance openings are erased by crypto-shredding at the end of retention (5 years, Lei 9.613 art. 10), as for the Travel Rule (`src/controller-kit/erasure.ts`); an active order holds the erasure.
- **Roles.** The issuer is the controller of its customers' data; DPO2U is the processor of the register. The controller kit (`docs/CONTROLLER-KIT.md`) classifies this contract's fields once both are merged.

## Limits

- The issuer sees every balance, as a bank does; the public and the auditor do not.
- One balance commitment per account: operate each account through one queue.
- The reusable end-user credential (PRD item 2) will replace the KYC route's off-chain enrollment; supervisor mandates (item 3) replace the example's auditor checks.
- No deploy script entry: an issuer deployment needs the issuer's own passport and order registry addresses, so it is set up per client.
