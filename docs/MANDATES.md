# Mandates for auditors and supervisors

A disclosure grant (TravelRuleGate `grantDisclosure`) opens named transfers, case by case. A **mandate** covers a scope for a period: one or more accounts, an asset, all of the operator's transfers in a window, or a case. It has a holder, a purpose, an explicit legal basis, a budget of queries, and can be renewed or revoked. PRD item 3.

Code: `compact/MandateRegistry.compact` (on chain), `src/mandates/mandates.ts` (off chain), tests `test/mandate-registry.test.ts` (simulator, needs build/) and `test/mandates.test.ts`.

## Flow

1. **Terms.** The operator writes the mandate (`dpo2u.mandate/1`): holder and its X25519 key, scope, fields and parties, window, budget, legal basis with the instrument cited, purpose. `checkMandate` validates it.
2. **Register (owner).** `registerMandate` stores the holder's key commitment, the scope kind, a salted `scope_commit` (which account or asset is under supervision is not public), window, `purpose_hash`, legal basis code, order id (basis 3 only) and budget. Status PENDING.
3. **Approve (approver, a key apart).** `approveMandate`. For basis 3 (authority order) an ACTIVE information order (kind 1) in LegalOrderRegistry must name the scope commitment.
4. **Viewing key.** Derived per mandate version by HKDF from the operator's master key, mandate id, scope commitment, window and version. Never stored. `wrapViewingKey` seals it to the holder's X25519 key, and only to the key named in the approved terms: the purpose hash on chain covers `holder_pub`, and the approver confirms off chain that the key is the holder's. Renewal bumps the version and rotates the key.
5. **Query (holder).** The holder records each query on chain (`recordQuery`, its own key), which spends one unit of budget and is visible to it and to anyone reading the ledger. The query hash binds the window and the fields asked.
6. **Answer (owner).** `answerQuery` refuses unless the mandate is ACTIVE at this version, the query is on chain with the same hash, and window and fields sit inside the mandate. It selects transfers from the private index (`TransferIndex`): for an account scope, only the party whose account is under the mandate (the counterparty is a third party and is left out). For each record it includes the four field commitments and the openings of the fields asked, never the party salt, sealed under the viewing key. `recordAnswer` puts the package hash on chain.
7. **Verify (holder).** `verifyMandatePack` decrypts, refuses a record missing any asked field, and checks each opening against its commitment and the commitments against the party root on chain, with the public compact-runtime only.
8. **Revoke.** Either key (`revokeMandate`, `revokeMandateAsApprover`). Takes effect on the next query and the next answer; packages already delivered stay in the log.

Every step is logged in a hash-chained JSONL (`MandateLog`). The log refuses openings, salts and keys.

## Codes

Scope kind 1 account, 2 asset, 3 period, 4 case. Legal basis 1 legal obligation, 2 regular exercise of rights, 3 authority order. Status 1 PENDING, 2 ACTIVE, 3 REVOKED, 4 REJECTED.

## Data protection (LGPD / GDPR)

- **Legal basis per mandate**, explicit and cited: legal obligation (LGPD art. 7, II; GDPR art. 6(1)(c)), regular exercise of rights in proceedings (LGPD art. 7, VI), or an authority order (also tied on chain to LegalOrderRegistry).
- **Minimal scope by default:** fields, parties and window; an account scope excludes counterparties.
- **Log** keeps requests and decisions only; no opening ever enters it.
- **Retention:** 5 years (Lei 9.613/1998 art. 10), then erasure.
- **Foreign supervisor:** an international transfer; the controller kit's transfer map names the mechanism (`foreign_regulator_countries`, `docs/CONTROLLER-KIT.md`).
- **On chain:** a key commitment for the holder, a salted scope commitment, counts and hashes. No personal data.
