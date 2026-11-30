# Record of processing activities (GDPR art. 30; LGPD art. 37): Example PSAV Ltda

## Consent records

- Controller: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); processor: DPO2U
- Legal basis: LGPD art. 8, §2 (ônus da prova do consentimento) e art. 7, II; GDPR art. 7(1) and art. 6(1)(c)
- Data subjects: data subjects who gave or withdrew consent
- Data: `ConsentRegistry.consent_status`, `ConsentRegistry.consent_purposes`, `ConsentRegistry.consent_policy_version`
- Transfers: DE (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); US (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (salted or keyed commitments only; without the off-chain opening, node operators cannot identify anyone)
- Retention: while consent is valid, plus 5 years (limitation period)
- Security: per-party salt and per-field blinding (field_blinding); opening one field opens no other; no clear value on chain; personal data never goes on chain; erasure by crypto-shredding the off-chain opening (src/controller-kit/erasure.ts), recorded in DataAuditLog; sanctions list holds keyed digests (pepper per snapshot, v12); unkeyed hashes only in private files, deleted after use; four eyes in the circuit (approver distinct from owner), per-field and per-party scope, expiry, purpose hash and a verifiable hash-chained log; mode-600 files deleted after use; never in queues, ledger, HTTP responses or logs; secrets outside the repository; mechanism per destination in the transfer map; end-to-end encrypted payload (the channel operator cannot read it); separate keys; on mainnet only the approver commitment is on the server; rotation by recorded redeploy

## Counterparty due diligence (PSAV/VASP passport)

- Controller: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); processor: DPO2U
- Legal basis: LGPD art. 7, II e IX (obrigação legal; legítimo interesse do revisor identificado); GDPR art. 6(1)(c) and (f)
- Data subjects: human reviewers and counterparty representatives
- Data: `PsavPassport.reviewer_commit`, `PsavPassport.sp_consent_commit`, `PsavPassport.reviewer_sig_hash`
- Transfers: DE (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); US (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (salted or keyed commitments only; without the off-chain opening, node operators cannot identify anyone)
- Retention: 5 years after the counterparty relationship ends
- Security: per-party salt and per-field blinding (field_blinding); opening one field opens no other; no clear value on chain; personal data never goes on chain; erasure by crypto-shredding the off-chain opening (src/controller-kit/erasure.ts), recorded in DataAuditLog; sanctions list holds keyed digests (pepper per snapshot, v12); unkeyed hashes only in private files, deleted after use; four eyes in the circuit (approver distinct from owner), per-field and per-party scope, expiry, purpose hash and a verifiable hash-chained log; mode-600 files deleted after use; never in queues, ledger, HTTP responses or logs; secrets outside the repository; mechanism per destination in the transfer map; end-to-end encrypted payload (the channel operator cannot read it); separate keys; on mainnet only the approver commitment is on the server; rotation by recorded redeploy

## Handling data subject rights

- Controller: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); processor: DPO2U
- Legal basis: LGPD art. 7, II; arts. 18 e 19; GDPR art. 6(1)(c); arts. 12 to 22
- Data subjects: data subjects who made requests
- Data: `DataSubjectRights.request_status`, `DataSubjectRights.request_type`, `DataSubjectRights.request_submitted_block`, `DataSubjectRights.request_resolved_block`
- Transfers: DE (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); US (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (salted or keyed commitments only; without the off-chain opening, node operators cannot identify anyone)
- Retention: 5 years after the response
- Security: per-party salt and per-field blinding (field_blinding); opening one field opens no other; no clear value on chain; personal data never goes on chain; erasure by crypto-shredding the off-chain opening (src/controller-kit/erasure.ts), recorded in DataAuditLog; sanctions list holds keyed digests (pepper per snapshot, v12); unkeyed hashes only in private files, deleted after use; four eyes in the circuit (approver distinct from owner), per-field and per-party scope, expiry, purpose hash and a verifiable hash-chained log; mode-600 files deleted after use; never in queues, ledger, HTTP responses or logs; secrets outside the repository; mechanism per destination in the transfer map; end-to-end encrypted payload (the channel operator cannot read it); separate keys; on mainnet only the approver commitment is on the server; rotation by recorded redeploy

## Disclosure to the supervisor under an approved grant (four eyes)

- Controller: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); processor: DPO2U
- Legal basis: LGPD art. 7, II e VI (obrigação legal; exercício regular de direitos); GDPR art. 6(1)(c) (legal obligation)
- Data subjects: parties to the transfers the grant covers
- Data: `TravelRuleGate.grant_transfer`
- Transfers: DE (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); US (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (salted or keyed commitments only; without the off-chain opening, node operators cannot identify anyone)
- Retention: 5 years after the grant ends, with the disclosure log
- Security: per-party salt and per-field blinding (field_blinding); opening one field opens no other; no clear value on chain; personal data never goes on chain; erasure by crypto-shredding the off-chain opening (src/controller-kit/erasure.ts), recorded in DataAuditLog; sanctions list holds keyed digests (pepper per snapshot, v12); unkeyed hashes only in private files, deleted after use; four eyes in the circuit (approver distinct from owner), per-field and per-party scope, expiry, purpose hash and a verifiable hash-chained log; mode-600 files deleted after use; never in queues, ledger, HTTP responses or logs; secrets outside the repository; mechanism per destination in the transfer map; end-to-end encrypted payload (the channel operator cannot read it); separate keys; on mainnet only the approver commitment is on the server; rotation by recorded redeploy

## Travel Rule and anti-money-laundering (FATF R.16)

- Controller: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); processor: DPO2U
- Legal basis: LGPD art. 7, II (obrigação legal); GDPR art. 6(1)(c) (legal obligation)
- Data subjects: originators and beneficiaries of virtual-asset transfers
- Data: `TravelRuleGate.status`, `TravelRuleGate.fail_reason`, `TravelRuleGate.originator_root`, `TravelRuleGate.beneficiary_root`, `TravelRuleGate.originator_data`, `TravelRuleGate.beneficiary_data`, `TravelRuleGate.transfer_amount`, `TravelRuleGate.sanctions_path`, `TravelRuleGate.sanctions_list`
- Transfers: DE (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); US (ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (salted or keyed commitments only; without the off-chain opening, node operators cannot identify anyone)
- Retention: 5 years after the transfer (Brazil Law 9.613/1998 art. 10; Regulation (EU) 2023/1113 art. 26)
- Security: per-party salt and per-field blinding (field_blinding); opening one field opens no other; no clear value on chain; personal data never goes on chain; erasure by crypto-shredding the off-chain opening (src/controller-kit/erasure.ts), recorded in DataAuditLog; sanctions list holds keyed digests (pepper per snapshot, v12); unkeyed hashes only in private files, deleted after use; four eyes in the circuit (approver distinct from owner), per-field and per-party scope, expiry, purpose hash and a verifiable hash-chained log; mode-600 files deleted after use; never in queues, ledger, HTTP responses or logs; secrets outside the repository; mechanism per destination in the transfer map; end-to-end encrypted payload (the channel operator cannot read it); separate keys; on mainnet only the approver commitment is on the server; rotation by recorded redeploy
