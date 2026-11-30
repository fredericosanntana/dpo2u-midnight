# Relatório de Impacto à Proteção de Dados (RIPD): Example PSAV Ltda

Gerado de `compact/*.compact` por `src/controller-kit` (formato `dpo2u.controller-kit/1`). Hash do kit: ver `kit.sig.json`. Rede: preview. Commit: `60f3ad2`.

## Partes

- Controlador: Example PSAV Ltda (BR, CNPJ 00.000.000/0001-00 (fictitious)), privacidade@example.com
- Encarregado (DPO): Encarregado de exemplo, dpo@example.com
- Operador: DPO2U (BR), contato@dpo2u.com

## Finalidades e bases legais

| Finalidade | Base legal LGPD | Base legal GDPR | Retenção | Titulares |
|---|---|---|---|---|
| Registro de consentimento | art. 8, §2 (ônus da prova do consentimento) e art. 7, II | art. 7(1) and art. 6(1)(c) | enquanto o consentimento valer, mais 5 anos (prazo prescricional) | titulares que deram ou revogaram consentimento |
| Due diligence de contraparte (passaporte PSAV/VASP) | art. 7, II e IX (obrigação legal; legítimo interesse do revisor identificado) | art. 6(1)(c) and (f) | 5 anos após o fim da relação com a contraparte | revisores humanos e representantes das contrapartes |
| Atendimento a direitos do titular | art. 7, II; arts. 18 e 19 | art. 6(1)(c); arts. 12 to 22 | 5 anos após a resposta | titulares que fizeram pedidos |
| Disclosure ao supervisor sob grant aprovado (four-eyes) | art. 7, II e VI (obrigação legal; exercício regular de direitos) | art. 6(1)(c) (legal obligation) | 5 anos após o fim do grant, junto com o log de disclosure | partes das transferências cobertas pelo grant |
| Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | art. 7, II (obrigação legal) | art. 6(1)(c) (legal obligation) | 5 anos após a transferência (Lei 9.613/1998 art. 10; Reg. UE 2023/1113 art. 26) | originadores e beneficiários de transferências de ativos virtuais |

## Inventário de dados por contrato

Cada campo do ledger e cada entrada privada (witness) do contrato. Dado pessoal em claro nunca está na cadeia.

### ComplianceRegistry

Fonte sha256: `37145460ed4a27a024c3afdba8252ac2ebfe41e9dd9f2751ee1c7a6f73ab5bde`

Sem dado pessoal: `owner_commit`, `attestation_verdicts`, `attestation_dids`, `attestation_cids`, `attestation_thresholds`, `attestation_contexts`, `attestation_evidence`, `attestation_score_commit`, `used_contexts`, `attestation_count`, `usecase_verdicts`, `usecase_ids`, `usecase_metadata`, `usecase_attestation_count`, `sponsored_usage`, `sponsor_agent`, `sponsored_total`, `owner_secret`, `score_salt`

### ConsentRegistry

Fonte sha256: `968ac10d26651cf3e6884f89fbf7b0f92f1010d871ac03d3e8dd699a3543c35b`

| Campo | Onde | Classe | O que é | Finalidade | Eliminação |
|---|---|---|---|---|---|
| `consent_status` | cadeia (pública) | pseudonimizado | estado e finalidades do consentimento por chave salgada do titular (subject key) | Registro de consentimento | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `consent_purposes` | cadeia (pública) | pseudonimizado | estado e finalidades do consentimento por chave salgada do titular (subject key) | Registro de consentimento | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `consent_policy_version` | cadeia (pública) | pseudonimizado | estado e finalidades do consentimento por chave salgada do titular (subject key) | Registro de consentimento | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |

Sem dado pessoal: `owner_commit`, `total_consents_granted`, `total_revocations`, `owner_secret`

### DataAuditLog

Fonte sha256: `c1575c2e7803e5239c8115c3143aa605f7001b94d9e1084ae9832d5b247684a7`

Sem dado pessoal: `owner_commit`, `event_count`, `events_by_controller`, `last_event_type`, `last_event_block`, `deletion_requests`, `deletions_confirmed`, `breach_events`, `owner_secret`

### DataSubjectRights

Fonte sha256: `14a4cc59ccd236f974b2ab6cc2b86c5398e217a6ddfb68ea2a0e2a30445addd1`

| Campo | Onde | Classe | O que é | Finalidade | Eliminação |
|---|---|---|---|---|---|
| `request_status` | cadeia (pública) | pseudonimizado | tipo, estado e blocos do pedido por request_id (ligável ao titular pelo controlador) | Atendimento a direitos do titular | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `request_type` | cadeia (pública) | pseudonimizado | tipo, estado e blocos do pedido por request_id (ligável ao titular pelo controlador) | Atendimento a direitos do titular | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `request_submitted_block` | cadeia (pública) | pseudonimizado | tipo, estado e blocos do pedido por request_id (ligável ao titular pelo controlador) | Atendimento a direitos do titular | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `request_resolved_block` | cadeia (pública) | pseudonimizado | tipo, estado e blocos do pedido por request_id (ligável ao titular pelo controlador) | Atendimento a direitos do titular | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |

Sem dado pessoal: `owner_commit`, `total_requests`, `total_fulfilled`, `total_rejected`, `total_overdue`, `owner_secret`

### PsavPassport

Fonte sha256: `fb8f694a8ff8306a299b5fb7903c97deb7b3572de06f608956450044f52a1631`

| Campo | Onde | Classe | O que é | Finalidade | Eliminação |
|---|---|---|---|---|---|
| `reviewer_commit` | cadeia (pública) | pseudonimizado | commitment ou hash do revisor humano | Due diligence de contraparte (passaporte PSAV/VASP) | crypto-shredding: apagar a abertura off-chain (salt, blinding ou pepper); o commitment que fica na cadeia não abre mais |
| `sp_consent_commit` | cadeia (pública) | pseudonimizado | commitment do consentimento do patrocínio | Due diligence de contraparte (passaporte PSAV/VASP) | crypto-shredding: apagar a abertura off-chain (salt, blinding ou pepper); o commitment que fica na cadeia não abre mais |
| `reviewer_sig_hash` | entrada privada (operador) | pseudonimizado | commitment ou hash do revisor humano | Due diligence de contraparte (passaporte PSAV/VASP) | apagar o arquivo ou registro do cofre ao fim da retenção; arquivos de witness são apagados logo após o uso |

Sem dado pessoal: `owner_commit`, `partner_commit`, `pack_hash`, `pack_version`, `tier`, `issued_at`, `expires_at`, `verdict`, `status`, `machine_rules`, `human_rules`, `third_party_rules`, `evidence_commit`, `total_issued`, `total_pass`, `sp_sponsor`, `sp_passport`, `sp_min_tier`, `sp_status`, `owner_secret`, `rule_origins`, `rule_verdicts`, `partner_id`, `commit_salt`, `evidence_hash`, `sponsor_secret`

### TravelRuleGate

Fonte sha256: `9d0ecbe315716a2227654916aa02d7cbe7f52ec3d8c1410359c0242733020b4d`

| Campo | Onde | Classe | O que é | Finalidade | Eliminação |
|---|---|---|---|---|---|
| `status` | cadeia (pública) | pseudonimizado | veredito e motivo por transfer_id (a VASP liga o id à pessoa) | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `fail_reason` | cadeia (pública) | pseudonimizado | veredito e motivo por transfer_id (a VASP liga o id à pessoa) | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `originator_root` | cadeia (pública) | pseudonimizado | root de commitments salgados por campo da parte | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | crypto-shredding: apagar a abertura off-chain (salt, blinding ou pepper); o commitment que fica na cadeia não abre mais |
| `beneficiary_root` | cadeia (pública) | pseudonimizado | root de commitments salgados por campo da parte | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | crypto-shredding: apagar a abertura off-chain (salt, blinding ou pepper); o commitment que fica na cadeia não abre mais |
| `grant_transfer` | cadeia (pública) | pseudonimizado | transfer_id coberto pelo grant | Disclosure ao supervisor sob grant aprovado (four-eyes) | apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular |
| `originator_data` | entrada privada (operador) | pessoal | hashes de nome, conta e documento da parte, com o salt da parte | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | apagar o arquivo ou registro do cofre ao fim da retenção; arquivos de witness são apagados logo após o uso |
| `beneficiary_data` | entrada privada (operador) | pessoal | hashes de nome, conta e documento da parte, com o salt da parte | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | apagar o arquivo ou registro do cofre ao fim da retenção; arquivos de witness são apagados logo após o uso |
| `transfer_amount` | entrada privada (operador) | pessoal | valor da transferência (só o resultado acima/abaixo do limiar sai do circuito) | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | apagar o arquivo ou registro do cofre ao fim da retenção; arquivos de witness são apagados logo após o uso |
| `sanctions_path` | entrada privada (operador) | pseudonimizado | lista de sanções assinada e caminho Merkle, com entradas digest com chave (pepper) | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | apagar o arquivo ou registro do cofre ao fim da retenção; arquivos de witness são apagados logo após o uso |
| `sanctions_list` | entrada privada (operador) | pseudonimizado | lista de sanções assinada e caminho Merkle, com entradas digest com chave (pepper) | Travel Rule e prevenção à lavagem de dinheiro (FATF R.16) | apagar o arquivo ou registro do cofre ao fim da retenção; arquivos de witness são apagados logo após o uso |

Sem dado pessoal: `owner_commit`, `approver_commit`, `passport`, `registry`, `self_company_id`, `threshold_cents`, `attested_vasps`, `verdict_policy`, `verdict_sanctions_root`, `verdict_sanctions_provider`, `verdict_sanctions_valid_until`, `verdict_sanctions_pepper_commit`, `verdict_sanctions_issued_at`, `sanctions_provider_key`, `sanctions_provider_revoked`, `sanctions_provider_min_issued_at`, `total_pass`, `total_fail`, `total_released`, `grant_supervisor`, `grant_scope`, `grant_expires`, `grant_revoked`, `grant_purpose`, `grant_approved`, `total_grants`, `sanctions_pepper`, `owner_secret`, `approver_secret`

## Transferências internacionais

| Fluxo | Destino | Dados | Classe | Mecanismo |
|---|---|---|---|---|
| operator_hosting | DE | entradas privadas no sistema gateway, agent and proof server | pessoal | cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b) |
| operator_hosting | BR | entradas privadas no sistema party data vault | pessoal | mesmo país, sem transferência internacional |
| travel_rule_payload | BR | payload Travel Rule (nome, conta, documento) cifrado para a VASP beneficiária | pessoal | mesmo país, sem transferência internacional |
| travel_rule_payload | PT | payload Travel Rule (nome, conta, documento) cifrado para a VASP beneficiária | pessoal | cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b) |
| travel_rule_payload | US | payload Travel Rule (nome, conta, documento) cifrado para a VASP beneficiária | pessoal | cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b) |
| verdict_mirrors | Stellar, Avalanche, Solana | veredito exportado (docs/VERDICT-FORMAT.md) | não pessoal | sem dado pessoal (só veredito e hashes de política) |
| midnight_network | global (Midnight nodes and indexers) | estado público dos contratos | pseudonimizado | só commitments salgados ou com chave; sem a abertura off-chain, os operadores de nó não identificam ninguém |

## Riscos e medidas

| Risco | Medidas | Risco residual |
|---|---|---|
| Reidentificar titulares a partir de commitments públicos | salt por parte e blinding por campo (field_blinding); abertura de um campo não abre os outros; nenhum valor em claro na cadeia | baixo |
| A cadeia não apaga: conflito com o direito de eliminação | dado pessoal nunca vai para a cadeia; eliminação por crypto-shredding da abertura off-chain (src/controller-kit/erasure.ts), registrada no DataAuditLog | baixo |
| Inverter hash de CPF ou conta por força bruta | lista de sanções com digest com chave (pepper por snapshot, v12); hashes sem chave só nos arquivos privados, apagados após uso | baixo |
| Abertura indevida para o supervisor | four-eyes no circuito (aprovador distinto do dono), escopo por campo e parte, validade, hash da finalidade e log encadeado verificável | baixo |
| Vazamento das entradas privadas no operador | arquivos mode 600, apagados após uso; nunca em fila, ledger, resposta HTTP ou log; segredos fora do repositório | médio |
| Transferência internacional sem garantia adequada | mecanismo por destino no mapa de transferências; payload cifrado ponta a ponta (o operador do canal não lê) | médio |
| Comprometimento de chave do dono ou do aprovador | chaves separadas; em mainnet só o commitment do aprovador fica no servidor; rotação por redeploy registrada | médio |

## Eliminação e imutabilidade

A cadeia não é reescrita. Nenhum dado pessoal em claro vai para ela; o que fica são commitments salgados ou com chave. Para eliminar, o operador apaga a abertura off-chain (salt, blinding, pepper ou o registro do cofre) com `scripts/controller-kit.ts shred`, que confere antes que o registro abre o root on-chain e recusa durante a retenção legal ou sob preservação (legal hold). Depois disso nenhuma prova abre o campo. O recibo vai para o DataAuditLog (`confirmDeletion`) e, se houver pedido do titular, para o DataSubjectRights (`fulfillRequest`).

## Responsabilidade

Este relatório é gerado a partir do código e não substitui a análise do controlador. O controlador revisa, completa o que é jurídico e o DPO assina o hash do kit; o deploy de mainnet só segue com essa assinatura.
