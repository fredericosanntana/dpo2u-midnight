# Registro das operações de tratamento (LGPD art. 37; GDPR art. 30): Example PSAV Ltda

## Registro de consentimento

- Controlador: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); operador: DPO2U
- Base legal: LGPD art. 8, §2 (ônus da prova do consentimento) e art. 7, II; GDPR art. 7(1) and art. 6(1)(c)
- Titulares: titulares que deram ou revogaram consentimento
- Dados: `ConsentRegistry.consent_status`, `ConsentRegistry.consent_purposes`, `ConsentRegistry.consent_policy_version`
- Transferências: DE (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); US (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (só commitments salgados ou com chave; sem a abertura off-chain, os operadores de nó não identificam ninguém)
- Retenção: enquanto o consentimento valer, mais 5 anos (prazo prescricional)
- Segurança: salt por parte e blinding por campo (field_blinding); abertura de um campo não abre os outros; nenhum valor em claro na cadeia; dado pessoal nunca vai para a cadeia; eliminação por crypto-shredding da abertura off-chain (src/controller-kit/erasure.ts), registrada no DataAuditLog; lista de sanções com digest com chave (pepper por snapshot, v12); hashes sem chave só nos arquivos privados, apagados após uso; four-eyes no circuito (aprovador distinto do dono), escopo por campo e parte, validade, hash da finalidade e log encadeado verificável; arquivos mode 600, apagados após uso; nunca em fila, ledger, resposta HTTP ou log; segredos fora do repositório; mecanismo por destino no mapa de transferências; payload cifrado ponta a ponta (o operador do canal não lê); chaves separadas; em mainnet só o commitment do aprovador fica no servidor; rotação por redeploy registrada

## Due diligence de contraparte (passaporte PSAV/VASP)

- Controlador: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); operador: DPO2U
- Base legal: LGPD art. 7, II e IX (obrigação legal; legítimo interesse do revisor identificado); GDPR art. 6(1)(c) and (f)
- Titulares: revisores humanos e representantes das contrapartes
- Dados: `PsavPassport.reviewer_commit`, `PsavPassport.sp_consent_commit`, `PsavPassport.reviewer_sig_hash`
- Transferências: DE (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); US (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (só commitments salgados ou com chave; sem a abertura off-chain, os operadores de nó não identificam ninguém)
- Retenção: 5 anos após o fim da relação com a contraparte
- Segurança: salt por parte e blinding por campo (field_blinding); abertura de um campo não abre os outros; nenhum valor em claro na cadeia; dado pessoal nunca vai para a cadeia; eliminação por crypto-shredding da abertura off-chain (src/controller-kit/erasure.ts), registrada no DataAuditLog; lista de sanções com digest com chave (pepper por snapshot, v12); hashes sem chave só nos arquivos privados, apagados após uso; four-eyes no circuito (aprovador distinto do dono), escopo por campo e parte, validade, hash da finalidade e log encadeado verificável; arquivos mode 600, apagados após uso; nunca em fila, ledger, resposta HTTP ou log; segredos fora do repositório; mecanismo por destino no mapa de transferências; payload cifrado ponta a ponta (o operador do canal não lê); chaves separadas; em mainnet só o commitment do aprovador fica no servidor; rotação por redeploy registrada

## Atendimento a direitos do titular

- Controlador: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); operador: DPO2U
- Base legal: LGPD art. 7, II; arts. 18 e 19; GDPR art. 6(1)(c); arts. 12 to 22
- Titulares: titulares que fizeram pedidos
- Dados: `DataSubjectRights.request_status`, `DataSubjectRights.request_type`, `DataSubjectRights.request_submitted_block`, `DataSubjectRights.request_resolved_block`
- Transferências: DE (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); US (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (só commitments salgados ou com chave; sem a abertura off-chain, os operadores de nó não identificam ninguém)
- Retenção: 5 anos após a resposta
- Segurança: salt por parte e blinding por campo (field_blinding); abertura de um campo não abre os outros; nenhum valor em claro na cadeia; dado pessoal nunca vai para a cadeia; eliminação por crypto-shredding da abertura off-chain (src/controller-kit/erasure.ts), registrada no DataAuditLog; lista de sanções com digest com chave (pepper por snapshot, v12); hashes sem chave só nos arquivos privados, apagados após uso; four-eyes no circuito (aprovador distinto do dono), escopo por campo e parte, validade, hash da finalidade e log encadeado verificável; arquivos mode 600, apagados após uso; nunca em fila, ledger, resposta HTTP ou log; segredos fora do repositório; mecanismo por destino no mapa de transferências; payload cifrado ponta a ponta (o operador do canal não lê); chaves separadas; em mainnet só o commitment do aprovador fica no servidor; rotação por redeploy registrada

## Disclosure ao supervisor sob grant aprovado (four-eyes)

- Controlador: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); operador: DPO2U
- Base legal: LGPD art. 7, II e VI (obrigação legal; exercício regular de direitos); GDPR art. 6(1)(c) (legal obligation)
- Titulares: partes das transferências cobertas pelo grant
- Dados: `TravelRuleGate.grant_transfer`
- Transferências: DE (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); US (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (só commitments salgados ou com chave; sem a abertura off-chain, os operadores de nó não identificam ninguém)
- Retenção: 5 anos após o fim do grant, junto com o log de disclosure
- Segurança: salt por parte e blinding por campo (field_blinding); abertura de um campo não abre os outros; nenhum valor em claro na cadeia; dado pessoal nunca vai para a cadeia; eliminação por crypto-shredding da abertura off-chain (src/controller-kit/erasure.ts), registrada no DataAuditLog; lista de sanções com digest com chave (pepper por snapshot, v12); hashes sem chave só nos arquivos privados, apagados após uso; four-eyes no circuito (aprovador distinto do dono), escopo por campo e parte, validade, hash da finalidade e log encadeado verificável; arquivos mode 600, apagados após uso; nunca em fila, ledger, resposta HTTP ou log; segredos fora do repositório; mecanismo por destino no mapa de transferências; payload cifrado ponta a ponta (o operador do canal não lê); chaves separadas; em mainnet só o commitment do aprovador fica no servidor; rotação por redeploy registrada

## Travel Rule e prevenção à lavagem de dinheiro (FATF R.16)

- Controlador: Example PSAV Ltda; DPO: Encarregado de exemplo (dpo@example.com); operador: DPO2U
- Base legal: LGPD art. 7, II (obrigação legal); GDPR art. 6(1)(c) (legal obligation)
- Titulares: originadores e beneficiários de transferências de ativos virtuais
- Dados: `TravelRuleGate.status`, `TravelRuleGate.fail_reason`, `TravelRuleGate.originator_root`, `TravelRuleGate.beneficiary_root`, `TravelRuleGate.originator_data`, `TravelRuleGate.beneficiary_data`, `TravelRuleGate.transfer_amount`, `TravelRuleGate.sanctions_path`, `TravelRuleGate.sanctions_list`
- Transferências: DE (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); PT (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); US (cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)); global (Midnight nodes and indexers) (só commitments salgados ou com chave; sem a abertura off-chain, os operadores de nó não identificam ninguém)
- Retenção: 5 anos após a transferência (Lei 9.613/1998 art. 10; Reg. UE 2023/1113 art. 26)
- Segurança: salt por parte e blinding por campo (field_blinding); abertura de um campo não abre os outros; nenhum valor em claro na cadeia; dado pessoal nunca vai para a cadeia; eliminação por crypto-shredding da abertura off-chain (src/controller-kit/erasure.ts), registrada no DataAuditLog; lista de sanções com digest com chave (pepper por snapshot, v12); hashes sem chave só nos arquivos privados, apagados após uso; four-eyes no circuito (aprovador distinto do dono), escopo por campo e parte, validade, hash da finalidade e log encadeado verificável; arquivos mode 600, apagados após uso; nunca em fila, ledger, resposta HTTP ou log; segredos fora do repositório; mecanismo por destino no mapa de transferências; payload cifrado ponta a ponta (o operador do canal não lê); chaves separadas; em mainnet só o commitment do aprovador fica no servidor; rotação por redeploy registrada
