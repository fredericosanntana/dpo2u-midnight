# Controller kit (LGPD/GDPR) tied to the deploy

The Midnight compliance page leaves the DPIA, the legal basis and erasure to the controller of a regulated application. DPO2U generates that kit from the contracts a deploy ships, and a mainnet deploy does not start without it signed by the DPO.

Code: `src/controller-kit/` (`catalog.ts`, `kit.ts`, `erasure.ts`), CLI `scripts/controller-kit.ts`, deploy gate `scripts/lib/controller-kit-gate.ts`, tests `test/controller-kit.test.ts`. Example: `docs/examples/controller.example.json` and the kit generated from it in `docs/examples/controller-kit-example/` (fictitious controller, preview, unsigned).

## What is generated, and from what

| File | Content | Source |
|---|---|---|
| `kit.json` | the kit (format `dpo2u.controller-kit/1`); its canonical sha256 is what the DPO signs | everything below |
| `ripd.pt.md`, `dpia.en.md` | parties, purposes and legal bases, data inventory per contract, international transfers, risks and measures, erasure | contracts + catalog + controller file |
| `ropa.pt.md`, `ropa.en.md` | record of processing per purpose (GDPR art. 30, LGPD art. 37) | same |
| `privacy-notice.pt.md`, `privacy-notice.en.md` | notice to data subjects, with the rights channel tied to DataSubjectRights | same |
| `kit.sig.json` | DPO signature (Ed25519) over the kit hash | `controller-kit.ts sign` |

The technical part is not typed by hand. `kitContract` reads every ledger field and every witness (including parameterized ones) from `compact/<Name>.compact` and classifies each with the first matching rule of `catalog.ts`: class (personal, pseudonymized, not personal), where it lives (public chain or private input held by the operator), purpose, legal basis, retention and erasure method. A field no rule covers stops the kit, so a new field cannot reach a mainnet deploy until a reviewed PR classifies it. The tests also assert that no contract puts personal data in clear on chain.

The controller file holds only what the code cannot know: the controller's identity, its DPO, where the operator's systems run (`hosting`), counterparty and foreign-regulator countries, the transfer mechanism per destination country (`same_country`, `adequacy`, `anpd_scc`, `eu_scc`, `specific_clauses`, `international_cooperation` for public authorities only) and the rights channel. A personal-data flow to a country without a mechanism stops the kit.

## Flow

```bash
# 1. operator: generate for the contracts of the deploy
npx tsx scripts/controller-kit.ts generate --controller controller.json \
    --contracts TravelRuleGate,PsavPassport,ComplianceRegistry --network mainnet --out kits/<institution>-mainnet
# 2. DPO, on their own machine: once, then review and sign each kit
npx tsx scripts/controller-kit.ts dpo-keygen --out ~/dpo-kit.key      # prints DPO2U_DPO_PUBKEY
npx tsx scripts/controller-kit.ts sign --kit kits/<institution>-mainnet --key ~/dpo-kit.key
# 3. operator: deploy with the kit
DPO2U_CONTROLLER_KIT=kits/<institution>-mainnet DPO2U_DPO_PUBKEY=<hex> MIDNIGHT_NETWORK=mainnet npx tsx scripts/deploy-v9.ts --only ...
```

`deploy-v9.ts` checks, before it touches any key or wallet: the signature is the DPO's, `kit.json` is unchanged since signing, the kit is for this network, and every contract of the run is in the kit with the same source hash and the same classification. On mainnet a missing kit is an error; on other networks it is checked when both variables are set and skipped with a note otherwise. Only the DPO's public key is on the server, like `DPO2U_APPROVER_COMMIT`.

Regenerating a kit removes the old `kit.sig.json`: any change to the contracts, the catalog or the controller file needs a new review and signature.

## Erasure and immutability

The chain is never rewritten and holds no personal data in clear. The Travel Rule gate keeps a root of per-field salted commitments per party; the opening (identifier hashes and party salt) is the operator's record. `controller-kit.ts shred` (crypto-shredding):

1. refuses while the transfer is under a legal hold (`--holds`, one transfer id per line; item 4 of the PRD will feed it);
2. refuses before `--retain-until` (5 years under Law 9.613/1998 art. 10 and Regulation (EU) 2023/1113 art. 26), unless the ground is `unlawful_processing` or `excessive_data`; a subject's request during retention is answered with that justification (LGPD art. 16, I);
3. checks that the record reproduces the on-chain root, so it never erases another transfer's record;
4. overwrites the file, removes it, and prints a receipt without personal data for `DataAuditLog.confirmDeletion` and, for a subject request, `DataSubjectRights.fulfillRequest` (operator transactions).

Without the 32-byte salt no proof or disclosure grant can open the root again.

## Not yet

- Anchoring the kit hash in `LgpdKitRegistry`: `registerLgpdKit` takes a 0-100 privacy score, which a controller kit does not have. Anchoring needs a kit-specific circuit (contract change, compile cycle) or an agreed use of that field.
- The PRD's other items (1 to 8) add their own fields to the catalog as they land; v13 fields (`transfer_ack`, `beneficiary_vasp`, `attested_vasp_ack_commit`, `travel_rule_envelope`, PsavPassport `ack_key_commit`) are already classified.
- The legal texts in the catalog (bases, retention) are a starting point for the controller's counsel, not legal advice.
