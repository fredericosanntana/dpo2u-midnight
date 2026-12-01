/**
 * Personal-data classification of every ledger field and witness of the DPO2U contracts.
 *
 * The controller kit (kit.ts) reads the fields from the Compact sources (src/evidence/circuit-spec.ts)
 * and classifies each one with the first matching rule below. A field no rule matches stops the
 * kit: a new ledger field or witness cannot reach a deploy without someone deciding, here, in a
 * reviewed PR, whether it is personal data, where it lives, why, on which legal basis and how it
 * is erased. Nothing in the generated RIPD/DPIA, ROPA or transfer map is typed by hand per deploy.
 */

export type L = { pt: string; en: string };

/** personal: identifies a natural person in clear (never on chain);
 *  pseudonymized: salted/keyed commitment, keyed digest or an address/id the controller can link to a person;
 *  not_personal: legal entities, aggregates, policy and list metadata, access-control commitments. */
export type DataClass = 'personal' | 'pseudonymized' | 'not_personal';
/** chain: public ledger (replicated by every node); private_input: witness held by the operator, never on chain. */
export type Location = 'chain' | 'private_input';

export type Purpose = {
  id: string;
  name: L;
  basis_lgpd: string;
  basis_gdpr: string;
  retention: L;
  subjects: L;
};

export const PURPOSES: Record<string, Purpose> = {
  travel_rule: {
    id: 'travel_rule',
    name: { pt: 'Travel Rule e prevenção à lavagem de dinheiro (FATF R.16)', en: 'Travel Rule and anti-money-laundering (FATF R.16)' },
    basis_lgpd: 'art. 7, II (obrigação legal)',
    basis_gdpr: 'art. 6(1)(c) (legal obligation)',
    retention: { pt: '5 anos após a transferência (Lei 9.613/1998 art. 10; Reg. UE 2023/1113 art. 26)', en: '5 years after the transfer (Brazil Law 9.613/1998 art. 10; Regulation (EU) 2023/1113 art. 26)' },
    subjects: { pt: 'originadores e beneficiários de transferências de ativos virtuais', en: 'originators and beneficiaries of virtual-asset transfers' },
  },
  disclosure: {
    id: 'disclosure',
    name: { pt: 'Disclosure ao supervisor sob grant aprovado (four-eyes)', en: 'Disclosure to the supervisor under an approved grant (four eyes)' },
    basis_lgpd: 'art. 7, II e VI (obrigação legal; exercício regular de direitos)',
    basis_gdpr: 'art. 6(1)(c) (legal obligation)',
    retention: { pt: '5 anos após o fim do grant, junto com o log de disclosure', en: '5 years after the grant ends, with the disclosure log' },
    subjects: { pt: 'partes das transferências cobertas pelo grant', en: 'parties to the transfers the grant covers' },
  },
  counterparty_dd: {
    id: 'counterparty_dd',
    name: { pt: 'Due diligence de contraparte (passaporte PSAV/VASP)', en: 'Counterparty due diligence (PSAV/VASP passport)' },
    basis_lgpd: 'art. 7, II e IX (obrigação legal; legítimo interesse do revisor identificado)',
    basis_gdpr: 'art. 6(1)(c) and (f)',
    retention: { pt: '5 anos após o fim da relação com a contraparte', en: '5 years after the counterparty relationship ends' },
    subjects: { pt: 'revisores humanos e representantes das contrapartes', en: 'human reviewers and counterparty representatives' },
  },
  attestation: {
    id: 'attestation',
    name: { pt: 'Atestação de compliance (score privado, prova pública)', en: 'Compliance attestation (private score, public proof)' },
    basis_lgpd: 'art. 7, IX (legítimo interesse) para pessoa jurídica; sem dado de pessoa natural',
    basis_gdpr: 'art. 6(1)(f) (legitimate interests)',
    retention: { pt: 'enquanto a atestação valer, mais 5 anos', en: 'while the attestation is valid, plus 5 years' },
    subjects: { pt: 'nenhum titular pessoa natural (empresas atestadas)', en: 'no natural-person subjects (attested companies)' },
  },
  consent: {
    id: 'consent',
    name: { pt: 'Registro de consentimento', en: 'Consent records' },
    basis_lgpd: 'art. 8, §2 (ônus da prova do consentimento) e art. 7, II',
    basis_gdpr: 'art. 7(1) and art. 6(1)(c)',
    retention: { pt: 'enquanto o consentimento valer, mais 5 anos (prazo prescricional)', en: 'while consent is valid, plus 5 years (limitation period)' },
    subjects: { pt: 'titulares que deram ou revogaram consentimento', en: 'data subjects who gave or withdrew consent' },
  },
  data_subject_rights: {
    id: 'data_subject_rights',
    name: { pt: 'Atendimento a direitos do titular', en: 'Handling data subject rights' },
    basis_lgpd: 'art. 7, II; arts. 18 e 19',
    basis_gdpr: 'art. 6(1)(c); arts. 12 to 22',
    retention: { pt: '5 anos após a resposta', en: '5 years after the response' },
    subjects: { pt: 'titulares que fizeram pedidos', en: 'data subjects who made requests' },
  },
  accountability: {
    id: 'accountability',
    name: { pt: 'Registro de operações e incidentes (accountability)', en: 'Processing and incident records (accountability)' },
    basis_lgpd: 'art. 7, II; arts. 37 e 48',
    basis_gdpr: 'art. 6(1)(c); arts. 30 and 33',
    retention: { pt: '5 anos', en: '5 years' },
    subjects: { pt: 'nenhum titular identificado (controladores e contagens)', en: 'no identified subjects (controllers and counts)' },
  },
  agents_payments: {
    id: 'agents_payments',
    name: { pt: 'Agentes, carteiras, escrow e pagamentos por invocação', en: 'Agents, wallets, escrow and per-invocation payments' },
    basis_lgpd: 'art. 7, V (execução de contrato)',
    basis_gdpr: 'art. 6(1)(b) (contract)',
    retention: { pt: '5 anos após o pagamento (registro fiscal e contábil)', en: '5 years after payment (tax and accounting records)' },
    subjects: { pt: 'donos de agentes e carteiras quando pessoas naturais', en: 'owners of agents and wallets who are natural persons' },
  },
  legal_orders: {
    id: 'legal_orders',
    name: { pt: 'Cumprimento de ordens judiciais e administrativas', en: 'Compliance with court and administrative orders' },
    basis_lgpd: 'art. 7, II e VI (obrigação legal; exercício regular de direitos em processo)',
    basis_gdpr: 'art. 6(1)(c) (legal obligation)',
    retention: { pt: '5 anos após o encerramento da ordem', en: '5 years after the order is closed' },
    subjects: { pt: 'titulares das contas ou transferências alcançadas pela ordem', en: 'holders of the accounts or transfers the order covers' },
  },
  identity_credential: {
    id: 'identity_credential',
    name: { pt: 'Credencial de KYC do usuário e know your agent (divulgação seletiva)', en: 'User KYC credential and know your agent (selective disclosure)' },
    basis_lgpd: 'art. 7, II e V (obrigação legal de KYC do emissor; execução de contrato com o titular); DPO2U atua como operadora',
    basis_gdpr: 'art. 6(1)(b) and (c) (contract; the issuer\'s KYC legal obligation); DPO2U acts as processor',
    retention: { pt: 'enquanto a credencial valer, mais 5 anos (Lei 9.613/1998 art. 10)', en: 'while the credential is valid, plus 5 years (Brazil Law 9.613/1998 art. 10)' },
    subjects: { pt: 'titulares das credenciais e donos de agentes vinculados', en: 'credential holders and owners of bound agents' },
  },
  issuer_controls: {
    id: 'issuer_controls',
    name: { pt: 'Registro de titulares e controles do emissor (resgate, transferência, congelamento, recuperação)', en: 'Holder register and issuer controls (redemption, transfer, freeze, clawback)' },
    basis_lgpd: 'art. 7, II e V (obrigação legal; execução de contrato com o titular da conta)',
    basis_gdpr: 'art. 6(1)(b) and (c) (contract; legal obligation)',
    retention: { pt: '5 anos após o encerramento da conta (Lei 9.613/1998 art. 10)', en: '5 years after the account is closed (Brazil Law 9.613/1998 art. 10)' },
    subjects: { pt: 'titulares de contas no registro do ativo', en: 'account holders in the asset register' },
  },
  operations: {
    id: 'operations',
    name: { pt: 'Configuração e segurança do contrato', en: 'Contract configuration and security' },
    basis_lgpd: 'não se aplica (sem dado pessoal)',
    basis_gdpr: 'not applicable (no personal data)',
    retention: { pt: 'vida do contrato', en: 'life of the contract' },
    subjects: { pt: 'nenhum', en: 'none' },
  },
};

export type Rule = {
  contracts: string[] | '*';
  match: RegExp;
  location?: Location;            // restricts the rule to ledger fields or to witnesses
  cls: DataClass;
  purpose: keyof typeof PURPOSES;
  what: L;                        // what the field holds
};

const SHRED: L = {
  pt: 'crypto-shredding: apagar a abertura off-chain (salt, blinding ou pepper); o commitment que fica na cadeia não abre mais',
  en: 'crypto-shredding: delete the off-chain opening (salt, blinding or pepper); the commitment left on chain can no longer be opened',
};
const DELETE_INPUT: L = {
  pt: 'apagar o arquivo ou registro do cofre ao fim da retenção; arquivos de witness são apagados logo após o uso',
  en: 'delete the file or vault record when retention ends; witness files are deleted right after use',
};
const UNLINK: L = {
  pt: 'apagar o vínculo off-chain entre o identificador e a pessoa; o identificador on-chain fica sem titular',
  en: 'delete the off-chain link between the identifier and the person; the on-chain identifier is left without a subject',
};
const NA: L = { pt: 'não se aplica', en: 'not applicable' };

/** How a field of a given class and location is erased (the chain itself is never rewritten). */
export function erasureOf(cls: DataClass, location: Location, what: L): L {
  if (cls === 'not_personal') return NA;
  if (location === 'private_input') return DELETE_INPUT;
  return /commit|root|digest|hash/i.test(what.en) ? SHRED : UNLINK;
}

const T = (pt: string, en: string): L => ({ pt, en });
const COUNTER = /^total_|_count$|^event_count$|^deletion_requests$|^deletions_confirmed$|^breach_events$|^sponsored_total$|_pool$|^total_distributed$|^total_night_deposited$|^delegator_count$|^lp_count$|^protocol_treasury$/;

/** First match wins. Keep specific rules above generic ones. */
export const RULES: Rule[] = [
  // ── access control and secrets, every contract ──
  { contracts: '*', match: /^(owner_commit|approver_commit|owner_key|approver_key)$/, location: 'chain', cls: 'not_personal', purpose: 'operations', what: T('commitment ou chave pública de acesso', 'access-key commitment or public key') },
  { contracts: '*', match: /^(owner_secret|owner_scalar|approver_secret|approver_scalar|sponsor_secret|commit_salt|score_salt|sanctions_pepper)$/, location: 'private_input', cls: 'not_personal', purpose: 'operations', what: T('segredo ou salt (chave, não dado do titular)', 'secret or salt (a key, not subject data)') },
  { contracts: '*', match: COUNTER, location: 'chain', cls: 'not_personal', purpose: 'operations', what: T('contador agregado', 'aggregate counter') },

  // ── TravelRuleGate ──
  { contracts: ['TravelRuleGate'], match: /^(originator_data|beneficiary_data)$/, location: 'private_input', cls: 'personal', purpose: 'travel_rule', what: T('hashes de nome, conta e documento da parte, com o salt da parte', 'party name, account and document hashes with the party salt') },
  { contracts: ['TravelRuleGate'], match: /^transfer_amount$/, location: 'private_input', cls: 'personal', purpose: 'travel_rule', what: T('valor da transferência (só o resultado acima/abaixo do limiar sai do circuito)', 'transfer amount (only above/below threshold leaves the circuit)') },
  { contracts: ['TravelRuleGate'], match: /^(sanctions_list|sanctions_path)$/, location: 'private_input', cls: 'pseudonymized', purpose: 'travel_rule', what: T('lista de sanções assinada e caminho Merkle, com entradas digest com chave (pepper)', 'signed sanctions list and Merkle path, entries are keyed digests (pepper)') },
  { contracts: ['TravelRuleGate'], match: /^transfer_ack$/, location: 'private_input', cls: 'not_personal', purpose: 'travel_rule', what: T('assinatura da VASP beneficiária sobre o hash do envelope', 'beneficiary VASP signature over the envelope hash') },
  { contracts: ['TravelRuleGate'], match: /^(originator_root|beneficiary_root)$/, location: 'chain', cls: 'pseudonymized', purpose: 'travel_rule', what: T('root de commitments salgados por campo da parte', 'root of per-field salted commitments of the party') },
  { contracts: ['TravelRuleGate'], match: /^(status|fail_reason|total_released)$/, location: 'chain', cls: 'pseudonymized', purpose: 'travel_rule', what: T('veredito e motivo por transfer_id (a VASP liga o id à pessoa)', 'verdict and reason per transfer_id (the VASP can link the id to the person)') },
  { contracts: ['TravelRuleGate'], match: /^(verdict_policy|verdict_sanctions_\w+|sanctions_provider_\w+|travel_rule_envelope)$/, location: 'chain', cls: 'not_personal', purpose: 'travel_rule', what: T('hash da política, metadados da lista de sanções ou hash do envelope', 'policy hash, sanctions list metadata or envelope hash') },
  { contracts: ['TravelRuleGate'], match: /^(passport|registry|self_company_id|threshold_cents|attested_vasps|beneficiary_vasp|attested_vasp_ack_commit)$/, location: 'chain', cls: 'not_personal', purpose: 'operations', what: T('configuração e VASPs (pessoas jurídicas)', 'configuration and VASPs (legal persons)') },
  { contracts: ['TravelRuleGate'], match: /^grant_transfer$/, location: 'chain', cls: 'pseudonymized', purpose: 'disclosure', what: T('transfer_id coberto pelo grant', 'transfer_id the grant covers') },
  { contracts: ['TravelRuleGate'], match: /^grant_\w+$/, location: 'chain', cls: 'not_personal', purpose: 'disclosure', what: T('supervisor, escopo, validade, aprovação e hash da finalidade do grant', 'grant supervisor, scope, expiry, approval and purpose hash') },

  // ── PsavPassport (passports are of legal persons) ──
  { contracts: ['PsavPassport'], match: /^(reviewer_commit|reviewer_sig_hash)$/, cls: 'pseudonymized', purpose: 'counterparty_dd', what: T('commitment ou hash do revisor humano', 'human reviewer commitment or hash') },
  { contracts: ['PsavPassport'], match: /^sp_consent_commit$/, location: 'chain', cls: 'pseudonymized', purpose: 'counterparty_dd', what: T('commitment do consentimento do patrocínio', 'sponsorship consent commitment') },
  { contracts: ['PsavPassport'], match: /./, cls: 'not_personal', purpose: 'counterparty_dd', what: T('dados do passaporte da instituição (pessoa jurídica)', 'institution passport data (legal person)') },

  // ── ComplianceRegistry (companies) ──
  { contracts: ['ComplianceRegistry'], match: /./, location: 'chain', cls: 'not_personal', purpose: 'attestation', what: T('atestação de empresa: veredito, contexto, hashes e commitment do score', 'company attestation: verdict, context, hashes and score commitment') },

  // ── ConsentRegistry, DataSubjectRights, DataAuditLog ──
  { contracts: ['ConsentRegistry'], match: /^consent_/, location: 'chain', cls: 'pseudonymized', purpose: 'consent', what: T('estado e finalidades do consentimento por chave salgada do titular (subject key)', 'consent state and purposes per salted subject key') },
  { contracts: ['DataSubjectRights'], match: /^request_/, location: 'chain', cls: 'pseudonymized', purpose: 'data_subject_rights', what: T('tipo, estado e blocos do pedido por request_id (ligável ao titular pelo controlador)', 'request type, state and blocks per request_id (linkable to the subject by the controller)') },
  { contracts: ['DataAuditLog'], match: /^(events_by_controller|last_event_type|last_event_block)$/, location: 'chain', cls: 'not_personal', purpose: 'accountability', what: T('eventos por controlador (pessoa jurídica)', 'events per controller (legal person)') },

  // ── agents, wallets, escrow, payments ──
  { contracts: ['AgentRegistry', 'AgentWalletFactory'], match: /^agent_/, location: 'chain', cls: 'pseudonymized', purpose: 'agents_payments', what: T('id, estado, papel ou carteira do agente (ligável ao dono)', 'agent id, status, role or wallet (linkable to its owner)') },
  { contracts: ['ComplianceEscrow', 'ComplianceEscrowV2'], match: /^(escrow_payers|escrow_beneficiaries|escrow_amounts)$/, location: 'chain', cls: 'pseudonymized', purpose: 'agents_payments', what: T('endereços e valores do escrow (ligáveis a pessoas naturais)', 'escrow addresses and amounts (linkable to natural persons)') },
  { contracts: ['ComplianceEscrow', 'ComplianceEscrowV2'], match: /^(escrow_use_cases|escrow_status|escrow_evidence|used_contexts)$/, location: 'chain', cls: 'not_personal', purpose: 'agents_payments', what: T('caso de uso, estado e hash de evidência do escrow', 'escrow use case, status and evidence hash') },
  { contracts: ['FeeDistributor'], match: /^lp_shares$/, location: 'chain', cls: 'pseudonymized', purpose: 'agents_payments', what: T('cotas por endereço de provedor de liquidez', 'shares per liquidity-provider address') },
  { contracts: ['PaymentGateway'], match: /^delegated_night$/, location: 'chain', cls: 'pseudonymized', purpose: 'agents_payments', what: T('NIGHT delegado por endereço', 'NIGHT delegated per address') },

  // ── LegalOrderRegistry ──
  { contracts: ['LegalOrderRegistry'], match: /^order_targets$/, location: 'chain', cls: 'pseudonymized', purpose: 'legal_orders', what: T('digest do alvo da ordem: hash(order_id, id da transferência ou conta)', 'order target digest: hash(order_id, transfer or account id)') },
  { contracts: ['LegalOrderRegistry'], match: /^order_/, location: 'chain', cls: 'not_personal', purpose: 'legal_orders', what: T('autoridade, hash com chave do documento, tipo, janela e estado da ordem', 'authority, keyed document hash, kind, window and status of the order') },

  // ── IdentityCredentialRegistry ──
  { contracts: ['IdentityCredentialRegistry'], match: /^(agents|issuer_\w+)$/, location: 'chain', cls: 'not_personal', purpose: 'identity_credential', what: T('contrato de agentes e chave, suspensão e root de revogação do emissor credenciado (pessoa jurídica)', 'agents contract and accredited issuer key, suspension and revocation root (legal person)') },
  { contracts: ['IdentityCredentialRegistry'], match: /^(credentials|nullifiers)$/, location: 'chain', cls: 'pseudonymized', purpose: 'identity_credential', what: T('árvore de commitments de credenciais e nullifiers de prova por escopo', 'tree of credential commitments and per-scope proof nullifiers') },
  { contracts: ['IdentityCredentialRegistry'], match: /^(claim_\w+|agent_claim_\w+)$/, location: 'chain', cls: 'pseudonymized', purpose: 'identity_credential', what: T('predicado provado por nullifier ou agente: escopo, tipo, valor, emissor e data (sem o dado de KYC)', 'predicate proved per nullifier or agent: scope, kind, value, issuer and time (no KYC data)') },
  { contracts: ['IdentityCredentialRegistry'], match: /^(credential|credential_path|revocation_path)$/, location: 'private_input', cls: 'personal', purpose: 'identity_credential', what: T('atributos da credencial de KYC e caminhos Merkle (só o predicado sai do circuito)', 'KYC credential attributes and Merkle paths (only the predicate leaves the circuit)') },
  { contracts: ['IdentityCredentialRegistry'], match: /^(issuer_secret|issuer_scalar|holder_secret)$/, location: 'private_input', cls: 'not_personal', purpose: 'operations', what: T('segredo do emissor ou do titular', 'issuer or holder secret') },

  // ── MandateRegistry ──
  { contracts: ['MandateRegistry'], match: /^orders$/, location: 'chain', cls: 'not_personal', purpose: 'operations', what: T('contrato de ordens', 'orders contract') },
  { contracts: ['MandateRegistry'], match: /^(mandate_scope_commit|query_hash|query_answer)$/, location: 'chain', cls: 'pseudonymized', purpose: 'disclosure', what: T('commitment do escopo do mandato e hashes da consulta e da resposta (ligáveis às contas consultadas)', 'mandate scope commitment and query and answer hashes (linkable to the accounts queried)') },
  { contracts: ['MandateRegistry'], match: /^(mandate_\w+|query_mandate|query_version)$/, location: 'chain', cls: 'not_personal', purpose: 'disclosure', what: T('detentor (autoridade), tipo de escopo, janela, finalidade, base, ordem, orçamento, versão e estado do mandato', 'mandate holder (authority), scope kind, window, purpose, basis, order, budget, version and status') },
  { contracts: ['MandateRegistry'], match: /^holder_secret$/, location: 'private_input', cls: 'not_personal', purpose: 'operations', what: T('segredo do detentor do mandato', 'mandate holder secret') },

  // ── IssuerControls ──
  { contracts: ['IssuerControls'], match: /^(asset_id|passport|orders)$/, location: 'chain', cls: 'not_personal', purpose: 'operations', what: T('ativo e contratos de passaporte e ordens', 'asset and the passport and orders contracts') },
  { contracts: ['IssuerControls'], match: /^(account_\w+|passport_bound|balance_commit)$/, location: 'chain', cls: 'pseudonymized', purpose: 'issuer_controls', what: T('tipo, commitment do titular e da identidade, PSAV, root de sanções e commitment do saldo por conta', 'kind, holder and identity commitment, PSAV, sanctions root and balance commitment per account') },
  { contracts: ['IssuerControls'], match: /^request_\w+$/, location: 'chain', cls: 'pseudonymized', purpose: 'issuer_controls', what: T('tipo, contas, commitment do valor e estado do pedido de resgate ou transferência', 'kind, accounts, amount commitment and status of the redemption or transfer request') },
  { contracts: ['IssuerControls'], match: /^(frozen|freeze_\w+|clawback_\w+)$/, location: 'chain', cls: 'pseudonymized', purpose: 'legal_orders', what: T('congelamento por conta e ordem, e conta, ordem, commitment do valor e estado da recuperação', 'freeze per account and order, and clawback account, order, amount commitment and status') },
  { contracts: ['IssuerControls'], match: /^(supply_commit|sanctions_provider_\w+)$/, location: 'chain', cls: 'not_personal', purpose: 'issuer_controls', what: T('commitment da oferta total e metadados do provedor de sanções', 'total supply commitment and sanctions provider metadata') },
  { contracts: ['IssuerControls'], match: /^(balance_opening|amount_opening|identity_opening)$/, location: 'private_input', cls: 'personal', purpose: 'issuer_controls', what: T('aberturas de saldo, valor e identidade do titular (só os commitments saem do circuito)', 'openings of the holder balance, amount and identity (only commitments leave the circuit)') },
  { contracts: ['IssuerControls'], match: /^(holder_secret|next_salt|next_supply_salt|supply_opening)$/, location: 'private_input', cls: 'not_personal', purpose: 'operations', what: T('segredo do titular, salts e abertura da oferta total', 'holder secret, salts and total supply opening') },
  { contracts: ['IssuerControls'], match: /^(sanctions_list|sanctions_path)$/, location: 'private_input', cls: 'pseudonymized', purpose: 'issuer_controls', what: T('lista de sanções assinada e caminho Merkle, com entradas digest com chave (pepper)', 'signed sanctions list and Merkle path, entries are keyed digests (pepper)') },

  // ── registries without personal data ──
  { contracts: ['SolvencyRegistry', 'LegalSourceManifest', 'TrustStackRegistry', 'LgpdKitRegistry'], match: /./, location: 'chain', cls: 'not_personal', purpose: 'accountability', what: T('hashes, versões e vereditos de entidades, fontes legais ou kits', 'hashes, versions and verdicts of entities, legal sources or kits') },
];

export function classify(contract: string, name: string, location: Location): Rule | undefined {
  return RULES.find((r) => (r.contracts === '*' || r.contracts.includes(contract)) && (!r.location || r.location === location) && r.match.test(name));
}
