# Legal orders, evidence production and the audit scope pack

PRD item 4. An order from a court or an administrative authority goes through one signed, append-only process, from receipt to the evidence the authority can check without DPO2U software. The same tooling builds the scope pack for an independent audit (C6) or a yearly review.

Code: `src/legal-orders/orders.ts` (flow and log), `src/legal-orders/production.ts` (production pack), `src/evidence/audit-scope.ts` (C6 pack), CLI `scripts/legal-orders.ts`, tests `test/legal-orders.test.ts`.

## The flow

| Step | Who (role) | What is recorded |
|---|---|---|
| RECEIVE | intake or legal | order_id, authority code (`BR-COAF`, `BR-TJSP-1VC`), `order_hash`, kind (information, freeze, clawback, preservation), scope (transfers, parties, fields), validity window, secrecy deadline |
| VALIDATE | legal | the four checks, each affirmed by name: authenticity, competence of the authority, proportionality, minimal scope; hash of the written analysis |
| REJECT | legal or approver | reason code (not authentic, not competent, disproportionate, other) and hash of the analysis |
| APPROVE | approver (DPO or compliance) | approval; the approver role cannot receive or validate, and one key cannot appear under two actors |
| EXECUTE | operator | what was done: `pack_produced` (pack root), `hold_set`, `freeze_tx` / `clawback_tx` (transaction reference); only inside the order's window |
| RESPOND | legal or operator | hash of the delivery receipt or the authority's protocol number |
| CLOSE | legal or approver | end of the order |

- Every entry is chained to the previous one by hash and signed with the actor's Ed25519 key. Keys are mode-600 files, and the public keys are listed in a roster file. `verify-log` recomputes the chain, signatures, roles, transitions and four eyes. An edit, a reordering or a removed entry fails verification, and the log refuses to open.
- The order document itself never enters the log. `order_hash = HMAC-SHA256(order key, document)` is keyed, so the log cannot confirm a guessed document such as a template letter. The legal team keeps the document and the key.
- **Legal hold.** Preservation and freeze orders put their transfers on hold from receipt until they are rejected, closed or expire. Nothing is erased while an order is under review. `holds --out FILE` writes the list that the controller kit's erasure takes (`controller-kit.ts shred --holds FILE`, PR #45).
- **Secrecy.** `noticeAllowed` stays false until `secrecy_until`. Until then the data subject is not told about the order (LGPD art. 18 and GDPR art. 15 rights yield to the secrecy of the investigation for the term of the order).

## Production pack (information orders)

`produce` runs only on an APPROVED information order. It reads a vault extract (mode 600, deleted after use) and the on-chain roots, and writes:

- `production.enc.json`: per transfer and party named by the order, the four field commitments plus, for the requested fields only, the opening `{value, blinding}` and the clear value from the VASP's records. Encrypted to the authority's X25519 key (HKDF-SHA256, AES-256-GCM, header as additional data).
- `public.json`: the party roots and the anchoring transactions.
- `manifest.json`: the order's public fields, sha256 of each file, the pack root and the order log head, signed by the operator.

The pack never contains the party salt: with it the authority could derive the blindings of fields the order does not cover and test guesses against them. A record whose witness does not reproduce the on-chain root is refused. The production itself is logged as EXECUTE with the pack root.

The authority checks the pack with `sha256sum`, an Ed25519 verifier, AES-GCM, and the public `@midnight-ntwrk/compact-runtime`: `persistentCommit(value, blinding)` must equal the field commitment, and `persistentHash` of the four commitments must equal the root on chain. The README in each pack gives the steps. `verify-pack` and `check-records` run the same checks.

## Audit scope pack (C6)

`audit-scope` writes the following files, all hashed in a manifest:

- `scope.json`: commit, compiler, and for each contract its source and verifier-key hashes and its deployed address and version. It also lists the off-chain components and what is out of scope.
- `invariants.json`: what the auditor tests, where each invariant is enforced, and which tests cover it.
- `circuit-gating.json`: every exported circuit with its gate and its cross-contract calls, generated from the code.
- `sample.json`: a deterministic sample of verdicts. The seed comes from the commit, the period and the population, so the operator cannot choose verdicts inside the population. The file lists every population id and its root; the auditor checks that list against all attestations the chain holds for the period, because only that check catches a verdict left out of the population.

The pack is generated from the audited checkout: `--commit` must be HEAD and `compact/` must have no uncommitted change, otherwise generation stops.

Invariants I5 (release acknowledgement) and I11 (controller kit gate) refer to PRs #44 and #45.

## Data protection

- **Legal basis:** the order (LGPD art. 7, II and VI, art. 11, II, d; GDPR art. 6(1)(c)).
- **Before producing:** validation checks the authority's competence and the proportionality and minimal scope of the request.
- **What the log holds:** only identifiers, hashes and decisions; it holds no personal data.
- **What the pack carries:** only what the order names.
- **Retention:** the log is kept for 5 years after the order closes.
- **Legal hold and erasure:** a legal hold suspends erasure, and the conflict with the erasure deadline is logged, so the controller can justify the retention.
- **Foreign authority:** the transfer map of the controller kit applies (`international_cooperation` mechanism).

## Not yet

- `LegalOrderRegistry` on chain (order_id, authority, order_hash, kind, window, status). This is the prerequisite that freeze and clawback (PRD item 1) and mandates (item 3) will check in-circuit. It is a new contract, so it needs a compile cycle on srv538623.
- Delivery to the authority through the gateway, and an authority key directory.
