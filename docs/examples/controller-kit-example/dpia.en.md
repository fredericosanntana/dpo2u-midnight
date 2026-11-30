# Data Protection Impact Assessment (DPIA): Example PSAV Ltda

Generated from `compact/*.compact` by `src/controller-kit` (format `dpo2u.controller-kit/1`). Kit hash: see `kit.sig.json`. Network: preview. Commit: `60f3ad2`.

## Parties

- Controller: Example PSAV Ltda (BR, CNPJ 00.000.000/0001-00 (fictitious)), privacidade@example.com
- DPO: Encarregado de exemplo, dpo@example.com
- Processor: DPO2U (BR), contato@dpo2u.com

## Purposes and legal bases

| Purpose | LGPD basis | GDPR basis | Retention | Subjects |
|---|---|---|---|---|
| Consent records | art. 8, §2 (ônus da prova do consentimento) e art. 7, II | art. 7(1) and art. 6(1)(c) | while consent is valid, plus 5 years (limitation period) | data subjects who gave or withdrew consent |
| Counterparty due diligence (PSAV/VASP passport) | art. 7, II e IX (obrigação legal; legítimo interesse do revisor identificado) | art. 6(1)(c) and (f) | 5 years after the counterparty relationship ends | human reviewers and counterparty representatives |
| Handling data subject rights | art. 7, II; arts. 18 e 19 | art. 6(1)(c); arts. 12 to 22 | 5 years after the response | data subjects who made requests |
| Disclosure to the supervisor under an approved grant (four eyes) | art. 7, II e VI (obrigação legal; exercício regular de direitos) | art. 6(1)(c) (legal obligation) | 5 years after the grant ends, with the disclosure log | parties to the transfers the grant covers |
| Travel Rule and anti-money-laundering (FATF R.16) | art. 7, II (obrigação legal) | art. 6(1)(c) (legal obligation) | 5 years after the transfer (Brazil Law 9.613/1998 art. 10; Regulation (EU) 2023/1113 art. 26) | originators and beneficiaries of virtual-asset transfers |

## Data inventory per contract

Every ledger field and private input (witness) of the contract. Personal data in clear is never on chain.

### ComplianceRegistry

Source sha256: `37145460ed4a27a024c3afdba8252ac2ebfe41e9dd9f2751ee1c7a6f73ab5bde`

No personal data: `owner_commit`, `attestation_verdicts`, `attestation_dids`, `attestation_cids`, `attestation_thresholds`, `attestation_contexts`, `attestation_evidence`, `attestation_score_commit`, `used_contexts`, `attestation_count`, `usecase_verdicts`, `usecase_ids`, `usecase_metadata`, `usecase_attestation_count`, `sponsored_usage`, `sponsor_agent`, `sponsored_total`, `owner_secret`, `score_salt`

### ConsentRegistry

Source sha256: `968ac10d26651cf3e6884f89fbf7b0f92f1010d871ac03d3e8dd699a3543c35b`

| Field | Where | Class | What | Purpose | Erasure |
|---|---|---|---|---|---|
| `consent_status` | chain (public) | pseudonymized | consent state and purposes per salted subject key | Consent records | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `consent_purposes` | chain (public) | pseudonymized | consent state and purposes per salted subject key | Consent records | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `consent_policy_version` | chain (public) | pseudonymized | consent state and purposes per salted subject key | Consent records | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |

No personal data: `owner_commit`, `total_consents_granted`, `total_revocations`, `owner_secret`

### DataAuditLog

Source sha256: `c1575c2e7803e5239c8115c3143aa605f7001b94d9e1084ae9832d5b247684a7`

No personal data: `owner_commit`, `event_count`, `events_by_controller`, `last_event_type`, `last_event_block`, `deletion_requests`, `deletions_confirmed`, `breach_events`, `owner_secret`

### DataSubjectRights

Source sha256: `14a4cc59ccd236f974b2ab6cc2b86c5398e217a6ddfb68ea2a0e2a30445addd1`

| Field | Where | Class | What | Purpose | Erasure |
|---|---|---|---|---|---|
| `request_status` | chain (public) | pseudonymized | request type, state and blocks per request_id (linkable to the subject by the controller) | Handling data subject rights | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `request_type` | chain (public) | pseudonymized | request type, state and blocks per request_id (linkable to the subject by the controller) | Handling data subject rights | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `request_submitted_block` | chain (public) | pseudonymized | request type, state and blocks per request_id (linkable to the subject by the controller) | Handling data subject rights | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `request_resolved_block` | chain (public) | pseudonymized | request type, state and blocks per request_id (linkable to the subject by the controller) | Handling data subject rights | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |

No personal data: `owner_commit`, `total_requests`, `total_fulfilled`, `total_rejected`, `total_overdue`, `owner_secret`

### PsavPassport

Source sha256: `fb8f694a8ff8306a299b5fb7903c97deb7b3572de06f608956450044f52a1631`

| Field | Where | Class | What | Purpose | Erasure |
|---|---|---|---|---|---|
| `reviewer_commit` | chain (public) | pseudonymized | human reviewer commitment or hash | Counterparty due diligence (PSAV/VASP passport) | crypto-shredding: delete the off-chain opening (salt, blinding or pepper); the commitment left on chain can no longer be opened |
| `sp_consent_commit` | chain (public) | pseudonymized | sponsorship consent commitment | Counterparty due diligence (PSAV/VASP passport) | crypto-shredding: delete the off-chain opening (salt, blinding or pepper); the commitment left on chain can no longer be opened |
| `reviewer_sig_hash` | private input (operator) | pseudonymized | human reviewer commitment or hash | Counterparty due diligence (PSAV/VASP passport) | delete the file or vault record when retention ends; witness files are deleted right after use |

No personal data: `owner_commit`, `partner_commit`, `pack_hash`, `pack_version`, `tier`, `issued_at`, `expires_at`, `verdict`, `status`, `machine_rules`, `human_rules`, `third_party_rules`, `evidence_commit`, `total_issued`, `total_pass`, `sp_sponsor`, `sp_passport`, `sp_min_tier`, `sp_status`, `owner_secret`, `rule_origins`, `rule_verdicts`, `partner_id`, `commit_salt`, `evidence_hash`, `sponsor_secret`

### TravelRuleGate

Source sha256: `9d0ecbe315716a2227654916aa02d7cbe7f52ec3d8c1410359c0242733020b4d`

| Field | Where | Class | What | Purpose | Erasure |
|---|---|---|---|---|---|
| `status` | chain (public) | pseudonymized | verdict and reason per transfer_id (the VASP can link the id to the person) | Travel Rule and anti-money-laundering (FATF R.16) | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `fail_reason` | chain (public) | pseudonymized | verdict and reason per transfer_id (the VASP can link the id to the person) | Travel Rule and anti-money-laundering (FATF R.16) | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `originator_root` | chain (public) | pseudonymized | root of per-field salted commitments of the party | Travel Rule and anti-money-laundering (FATF R.16) | crypto-shredding: delete the off-chain opening (salt, blinding or pepper); the commitment left on chain can no longer be opened |
| `beneficiary_root` | chain (public) | pseudonymized | root of per-field salted commitments of the party | Travel Rule and anti-money-laundering (FATF R.16) | crypto-shredding: delete the off-chain opening (salt, blinding or pepper); the commitment left on chain can no longer be opened |
| `grant_transfer` | chain (public) | pseudonymized | transfer_id the grant covers | Disclosure to the supervisor under an approved grant (four eyes) | delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject |
| `originator_data` | private input (operator) | personal | party name, account and document hashes with the party salt | Travel Rule and anti-money-laundering (FATF R.16) | delete the file or vault record when retention ends; witness files are deleted right after use |
| `beneficiary_data` | private input (operator) | personal | party name, account and document hashes with the party salt | Travel Rule and anti-money-laundering (FATF R.16) | delete the file or vault record when retention ends; witness files are deleted right after use |
| `transfer_amount` | private input (operator) | personal | transfer amount (only above/below threshold leaves the circuit) | Travel Rule and anti-money-laundering (FATF R.16) | delete the file or vault record when retention ends; witness files are deleted right after use |
| `sanctions_path` | private input (operator) | pseudonymized | signed sanctions list and Merkle path, entries are keyed digests (pepper) | Travel Rule and anti-money-laundering (FATF R.16) | delete the file or vault record when retention ends; witness files are deleted right after use |
| `sanctions_list` | private input (operator) | pseudonymized | signed sanctions list and Merkle path, entries are keyed digests (pepper) | Travel Rule and anti-money-laundering (FATF R.16) | delete the file or vault record when retention ends; witness files are deleted right after use |

No personal data: `owner_commit`, `approver_commit`, `passport`, `registry`, `self_company_id`, `threshold_cents`, `attested_vasps`, `verdict_policy`, `verdict_sanctions_root`, `verdict_sanctions_provider`, `verdict_sanctions_valid_until`, `verdict_sanctions_pepper_commit`, `verdict_sanctions_issued_at`, `sanctions_provider_key`, `sanctions_provider_revoked`, `sanctions_provider_min_issued_at`, `total_pass`, `total_fail`, `total_released`, `grant_supervisor`, `grant_scope`, `grant_expires`, `grant_revoked`, `grant_purpose`, `grant_approved`, `total_grants`, `sanctions_pepper`, `owner_secret`, `approver_secret`

## International transfers

| Flow | Destination | Data | Class | Mechanism |
|---|---|---|---|---|
| operator_hosting | DE | private inputs in gateway, agent and proof server | personal | ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b) |
| operator_hosting | BR | private inputs in party data vault | personal | same country, no international transfer |
| travel_rule_payload | BR | Travel Rule payload (name, account, document) encrypted to the beneficiary VASP | personal | same country, no international transfer |
| travel_rule_payload | PT | Travel Rule payload (name, account, document) encrypted to the beneficiary VASP | personal | ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b) |
| travel_rule_payload | US | Travel Rule payload (name, account, document) encrypted to the beneficiary VASP | personal | ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b) |
| verdict_mirrors | Stellar, Avalanche, Solana | exported verdict (docs/VERDICT-FORMAT.md) | not personal | no personal data (verdict and policy hashes only) |
| midnight_network | global (Midnight nodes and indexers) | public contract state | pseudonymized | salted or keyed commitments only; without the off-chain opening, node operators cannot identify anyone |

## Risks and measures

| Risk | Measures | Residual risk |
|---|---|---|
| Re-identifying subjects from public commitments | per-party salt and per-field blinding (field_blinding); opening one field opens no other; no clear value on chain | low |
| The chain cannot erase: conflict with the right to erasure | personal data never goes on chain; erasure by crypto-shredding the off-chain opening (src/controller-kit/erasure.ts), recorded in DataAuditLog | low |
| Brute-forcing CPF or account hashes | sanctions list holds keyed digests (pepper per snapshot, v12); unkeyed hashes only in private files, deleted after use | low |
| Undue disclosure to the supervisor | four eyes in the circuit (approver distinct from owner), per-field and per-party scope, expiry, purpose hash and a verifiable hash-chained log | low |
| Leak of private inputs at the operator | mode-600 files deleted after use; never in queues, ledger, HTTP responses or logs; secrets outside the repository | medium |
| International transfer without an adequate safeguard | mechanism per destination in the transfer map; end-to-end encrypted payload (the channel operator cannot read it) | medium |
| Compromise of the owner or approver key | separate keys; on mainnet only the approver commitment is on the server; rotation by recorded redeploy | medium |

## Erasure and immutability

The chain is never rewritten. No personal data in clear goes on it; what stays are salted or keyed commitments. To erase, the operator deletes the off-chain opening (salt, blinding, pepper or the vault record) with `scripts/controller-kit.ts shred`, which first checks that the record opens the on-chain root and refuses during legal retention or under a legal hold. After that no proof can open the field. The receipt goes to DataAuditLog (`confirmDeletion`) and, for a subject request, to DataSubjectRights (`fulfillRequest`).

## Responsibility

This assessment is generated from the code and does not replace the controller's own analysis. The controller reviews it, completes the legal parts, and the DPO signs the kit hash; a mainnet deploy only proceeds with that signature.
