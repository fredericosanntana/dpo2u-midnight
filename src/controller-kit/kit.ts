/**
 * Controller kit (LGPD/GDPR) generated from the contracts a deploy ships: RIPD (PT) / DPIA (EN),
 * record of processing (ROPA, GDPR art. 30 / LGPD art. 37), international transfer map, erasure
 * procedure and privacy notice. The technical part (fields, where they live, class, purpose, legal
 * basis, retention, erasure) comes from compact/*.compact through catalog.ts; only the controller's
 * identity, its DPO, where it hosts and its transfer mechanisms come from the controller file.
 *
 * The DPO signs the kit hash (Ed25519, key in a mode-600 file). deploy-v9.ts on mainnet refuses to
 * deploy a contract the signed kit does not cover, or whose source or classification changed since
 * the DPO signed (checkKitForDeploy). The DPO public key is the only kit input the server needs.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { contractSpec } from '../evidence/circuit-spec.js';
import { canonical } from '../disclosure/governance.js';
import { PURPOSES, classify, erasureOf, type DataClass, type L, type Location, type Purpose } from './catalog.js';

export const KIT_FORMAT = 'dpo2u.controller-kit/1';
export const SIG_FORMAT = 'dpo2u.controller-kit-signature/1';
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

export const MECHANISMS = ['same_country', 'adequacy', 'anpd_scc', 'eu_scc', 'specific_clauses', 'international_cooperation'] as const;
export type Mechanism = (typeof MECHANISMS)[number];
const MECH_TEXT: Record<Mechanism | 'not_personal' | 'pseudonymized_only', L> = {
  same_country: { pt: 'mesmo país, sem transferência internacional', en: 'same country, no international transfer' },
  adequacy: { pt: 'decisão de adequação (LGPD art. 33, I; GDPR art. 45)', en: 'adequacy decision (LGPD art. 33, I; GDPR art. 45)' },
  anpd_scc: { pt: 'cláusulas-padrão contratuais da ANPD (Res. CD/ANPD 19/2024; LGPD art. 33, II, b)', en: 'ANPD standard contractual clauses (Resolution CD/ANPD 19/2024; LGPD art. 33, II, b)' },
  eu_scc: { pt: 'cláusulas-padrão da Comissão Europeia (Decisão 2021/914; GDPR art. 46(2)(c))', en: 'European Commission SCCs (Decision 2021/914; GDPR art. 46(2)(c))' },
  specific_clauses: { pt: 'cláusulas contratuais específicas aprovadas (LGPD art. 33, II, a; GDPR art. 46(3)(a))', en: 'approved specific contractual clauses (LGPD art. 33, II, a; GDPR art. 46(3)(a))' },
  international_cooperation: { pt: 'cooperação jurídica internacional entre órgãos públicos (LGPD art. 33, III; GDPR art. 49(1)(d))', en: 'international legal cooperation between public bodies (LGPD art. 33, III; GDPR art. 49(1)(d))' },
  not_personal: { pt: 'sem dado pessoal (só veredito e hashes de política)', en: 'no personal data (verdict and policy hashes only)' },
  pseudonymized_only: { pt: 'só commitments salgados ou com chave; sem a abertura off-chain, os operadores de nó não identificam ninguém', en: 'salted or keyed commitments only; without the off-chain opening, node operators cannot identify anyone' },
};

export type ControllerConfig = {
  controller: { name: string; country: string; registration?: string; contact: string };
  dpo: { name: string; contact: string };
  operator?: { name: string; country: string; contact: string };
  /** where the operator's systems that hold private inputs run (vault, gateway, agent, proof server) */
  hosting: { system: string; country: string }[];
  /** countries of counterparty VASPs that receive the Travel Rule payload */
  counterparty_countries?: string[];
  /** countries of foreign supervisors that may receive disclosures under a mandate */
  foreign_regulator_countries?: string[];
  /** mechanism per destination country (ISO 3166-1 alpha-2) */
  mechanisms?: Record<string, Mechanism>;
  /** how data subjects send rights requests (registered in DataSubjectRights) */
  rights_channel: string;
};

export type KitField = { name: string; type: string; location: Location; cls: DataClass; purpose: string; what: L; erasure: L };
export type KitContract = { contract: string; source_sha256: string; fields: KitField[] };
export type Transfer = { flow: string; destination: string; data: L; personal: DataClass; mechanism: string; mechanism_text: L; purposes: string[] };
export type Risk = { id: string; risk: L; measures: L; residual: 'low' | 'medium' };
export type Kit = {
  format: typeof KIT_FORMAT; network: string; generated_at: string; repo_commit: string | null;
  controller: ControllerConfig['controller']; dpo: ControllerConfig['dpo']; operator: NonNullable<ControllerConfig['operator']>;
  rights_channel: string;
  contracts: KitContract[]; purposes: string[]; transfers: Transfer[]; risks: Risk[];
  /** The catalog terms (name, legal bases, retention, subjects) of each purpose, as the DPO signed them. */
  purpose_terms: Record<string, Purpose>;
};

export const DEFAULT_OPERATOR = { name: 'DPO2U', country: 'BR', contact: 'contato@dpo2u.com' };

/** Fields of one contract, each classified; throws on any field no catalog rule covers. */
export function kitContract(repoRoot: string, name: string): KitContract {
  const spec = contractSpec(repoRoot, name);
  const items: { name: string; type: string; location: Location }[] = [
    ...spec.public_ledger.map((l) => ({ name: l.name, type: l.type, location: 'chain' as const })),
    ...spec.private_witnesses.map((w) => ({ name: w.name, type: w.type, location: 'private_input' as const })),
  ];
  const missing = items.filter((i) => !classify(name, i.name, i.location));
  if (missing.length) throw new Error(`${name}: unclassified field(s) ${missing.map((m) => `${m.name} (${m.location})`).join(', ')}: add a rule to src/controller-kit/catalog.ts`);
  return {
    contract: name, source_sha256: spec.source_sha256,
    fields: items.map((i) => { const r = classify(name, i.name, i.location)!; return { ...i, cls: r.cls, purpose: r.purpose, what: r.what, erasure: erasureOf(r.cls, i.location, r.what) }; }),
  };
}

const iso2 = (c: string) => { if (!/^[A-Z]{2}$/.test(c)) throw new Error(`country must be ISO 3166-1 alpha-2 in upper case, got "${c}"`); return c; };

export function checkConfig(c: ControllerConfig): void {
  for (const [k, v] of [['controller.name', c.controller?.name], ['controller.contact', c.controller?.contact], ['dpo.name', c.dpo?.name], ['dpo.contact', c.dpo?.contact], ['rights_channel', c.rights_channel]] as const)
    if (typeof v !== 'string' || !v.trim()) throw new Error(`controller file: ${k} is required`);
  iso2(c.controller.country);
  if (!Array.isArray(c.hosting) || !c.hosting.length) throw new Error('controller file: hosting must list where the vault/gateway/agent run');
  for (const h of c.hosting) iso2(h.country);
  for (const x of [...(c.counterparty_countries ?? []), ...(c.foreign_regulator_countries ?? [])]) iso2(x);
  for (const [k, m] of Object.entries(c.mechanisms ?? {})) { iso2(k); if (!MECHANISMS.includes(m)) throw new Error(`controller file: mechanism for ${k} must be one of ${MECHANISMS.join(', ')}`); }
}

function transfersOf(c: ControllerConfig, contracts: KitContract[]): Transfer[] {
  const home = c.controller.country;
  const has = (n: string) => contracts.some((k) => k.contract === n);
  const mech = (dest: string, flow: string): Mechanism => {
    if (dest === home) return 'same_country';
    const m = c.mechanisms?.[dest];
    if (!m) throw new Error(`controller file: no transfer mechanism for ${dest} (flow ${flow}); set mechanisms.${dest}`);
    if (flow !== 'foreign_regulator' && m === 'international_cooperation') throw new Error(`${flow} to ${dest}: international_cooperation is only for transfers to public authorities`);
    return m;
  };
  const t = (flow: string, destination: string, data: L, personal: DataClass, m: Mechanism | 'not_personal' | 'pseudonymized_only', purposes: string[]): Transfer =>
    ({ flow, destination, data, personal, mechanism: m, mechanism_text: MECH_TEXT[m], purposes: [...new Set(purposes)].sort() });
  const purposesWhere = (pred: (f: KitField) => boolean) => contracts.flatMap((k) => k.fields.filter((f) => f.cls !== 'not_personal' && pred(f)).map((f) => f.purpose));
  const out: Transfer[] = [];
  const inputPurposes = purposesWhere((f) => f.location === 'private_input');
  if (inputPurposes.length) for (const h of c.hosting) out.push(t('operator_hosting', h.country, { pt: `entradas privadas no sistema ${h.system}`, en: `private inputs in ${h.system}` }, 'personal', mech(h.country, 'operator_hosting'), inputPurposes));
  if (has('TravelRuleGate')) {
    for (const d of [...new Set(c.counterparty_countries ?? [])]) out.push(t('travel_rule_payload', d, { pt: 'payload Travel Rule (nome, conta, documento) cifrado para a VASP beneficiária', en: 'Travel Rule payload (name, account, document) encrypted to the beneficiary VASP' }, 'personal', mech(d, 'travel_rule_payload'), ['travel_rule']));
    for (const d of [...new Set(c.foreign_regulator_countries ?? [])]) out.push(t('foreign_regulator', d, { pt: 'campos abertos sob grant aprovado', en: 'fields opened under an approved grant' }, 'personal', mech(d, 'foreign_regulator'), ['disclosure']));
    out.push(t('verdict_mirrors', 'Stellar, Avalanche, Solana', { pt: 'veredito exportado (docs/VERDICT-FORMAT.md)', en: 'exported verdict (docs/VERDICT-FORMAT.md)' }, 'not_personal', 'not_personal', []));
  }
  const chainPurposes = purposesWhere((f) => f.location === 'chain' && f.cls === 'pseudonymized');
  if (chainPurposes.length)
    out.push(t('midnight_network', 'global (Midnight nodes and indexers)', { pt: 'estado público dos contratos', en: 'public contract state' }, 'pseudonymized', 'pseudonymized_only', chainPurposes));
  return out;
}

function risksOf(contracts: KitContract[], transfers: Transfer[]): Risk[] {
  const f = contracts.flatMap((k) => k.fields);
  const r: Risk[] = [];
  const R = (id: string, risk: L, measures: L, residual: Risk['residual']) => r.push({ id, risk, measures, residual });
  if (f.some((x) => x.location === 'chain' && x.cls === 'pseudonymized')) {
    R('reidentification', { pt: 'Reidentificar titulares a partir de commitments públicos', en: 'Re-identifying subjects from public commitments' },
      { pt: 'salt por parte e blinding por campo (field_blinding); abertura de um campo não abre os outros; nenhum valor em claro na cadeia', en: 'per-party salt and per-field blinding (field_blinding); opening one field opens no other; no clear value on chain' }, 'low');
    R('immutability', { pt: 'A cadeia não apaga: conflito com o direito de eliminação', en: 'The chain cannot erase: conflict with the right to erasure' },
      { pt: 'dado pessoal nunca vai para a cadeia; eliminação por crypto-shredding da abertura off-chain (src/controller-kit/erasure.ts), registrada no DataAuditLog', en: 'personal data never goes on chain; erasure by crypto-shredding the off-chain opening (src/controller-kit/erasure.ts), recorded in DataAuditLog' }, 'low');
  }
  if (contracts.some((k) => k.contract === 'TravelRuleGate')) {
    R('bruteforce', { pt: 'Inverter hash de CPF ou conta por força bruta', en: 'Brute-forcing CPF or account hashes' },
      { pt: 'lista de sanções com digest com chave (pepper por snapshot, v12); hashes sem chave só nos arquivos privados, apagados após uso', en: 'sanctions list holds keyed digests (pepper per snapshot, v12); unkeyed hashes only in private files, deleted after use' }, 'low');
    R('disclosure', { pt: 'Abertura indevida para o supervisor', en: 'Undue disclosure to the supervisor' },
      { pt: 'four-eyes no circuito (aprovador distinto do dono), escopo por campo e parte, validade, hash da finalidade e log encadeado verificável', en: 'four eyes in the circuit (approver distinct from owner), per-field and per-party scope, expiry, purpose hash and a verifiable hash-chained log' }, 'low');
  }
  if (f.some((x) => x.location === 'private_input' && x.cls === 'personal'))
    R('private_inputs', { pt: 'Vazamento das entradas privadas no operador', en: 'Leak of private inputs at the operator' },
      { pt: 'arquivos mode 600, apagados após uso; nunca em fila, ledger, resposta HTTP ou log; segredos fora do repositório', en: 'mode-600 files deleted after use; never in queues, ledger, HTTP responses or logs; secrets outside the repository' }, 'medium');
  if (transfers.some((t) => t.personal === 'personal' && t.mechanism !== 'same_country'))
    R('international', { pt: 'Transferência internacional sem garantia adequada', en: 'International transfer without an adequate safeguard' },
      { pt: 'mecanismo por destino no mapa de transferências; payload cifrado ponta a ponta (o operador do canal não lê)', en: 'mechanism per destination in the transfer map; end-to-end encrypted payload (the channel operator cannot read it)' }, 'medium');
  R('keys', { pt: 'Comprometimento de chave do dono ou do aprovador', en: 'Compromise of the owner or approver key' },
    { pt: 'chaves separadas; em mainnet só o commitment do aprovador fica no servidor; rotação por redeploy registrada', en: 'separate keys; on mainnet only the approver commitment is on the server; rotation by recorded redeploy' }, 'medium');
  return r;
}

export function buildKit(repoRoot: string, cfg: ControllerConfig, o: { contracts: string[]; network: string; generatedAt: string; commit?: string }): Kit {
  checkConfig(cfg);
  if (!o.contracts.length) throw new Error('no contracts for the kit');
  const contracts = [...new Set(o.contracts)].sort().map((n) => kitContract(repoRoot, n));
  const transfers = transfersOf(cfg, contracts);
  const purposes = [...new Set(contracts.flatMap((k) => k.fields.filter((f) => f.cls !== 'not_personal').map((f) => f.purpose)))].sort();
  return {
    format: KIT_FORMAT, network: o.network, generated_at: o.generatedAt, repo_commit: o.commit ?? null,
    controller: cfg.controller, dpo: cfg.dpo, operator: cfg.operator ?? DEFAULT_OPERATOR, rights_channel: cfg.rights_channel,
    contracts, purposes, transfers, risks: risksOf(contracts, transfers),
    purpose_terms: Object.fromEntries(purposes.map((p) => [p, PURPOSES[p]])),
  };
}

export const kitHash = (k: Kit) => sha(canonical(k));

// ── rendering ──

type Lang = 'pt' | 'en';
const CLS: Record<DataClass, L> = {
  personal: { pt: 'pessoal', en: 'personal' }, pseudonymized: { pt: 'pseudonimizado', en: 'pseudonymized' }, not_personal: { pt: 'não pessoal', en: 'not personal' },
};
const LOC: Record<Location, L> = { chain: { pt: 'cadeia (pública)', en: 'chain (public)' }, private_input: { pt: 'entrada privada (operador)', en: 'private input (operator)' } };
const esc = (s: string) => s.replace(/\|/g, '\\|');

export function renderAssessment(k: Kit, lang: Lang): string {
  const t = (x: L) => x[lang];
  const pt = lang === 'pt';
  const out: string[] = [
    pt ? `# Relatório de Impacto à Proteção de Dados (RIPD): ${k.controller.name}` : `# Data Protection Impact Assessment (DPIA): ${k.controller.name}`, '',
    pt ? `Gerado de \`compact/*.compact\` por \`src/controller-kit\` (formato \`${k.format}\`). Hash do kit: ver \`kit.sig.json\`. Rede: ${k.network}. Commit: \`${k.repo_commit ?? 'desconhecido'}\`.`
       : `Generated from \`compact/*.compact\` by \`src/controller-kit\` (format \`${k.format}\`). Kit hash: see \`kit.sig.json\`. Network: ${k.network}. Commit: \`${k.repo_commit ?? 'unknown'}\`.`, '',
    pt ? '## Partes' : '## Parties', '',
    `- ${pt ? 'Controlador' : 'Controller'}: ${k.controller.name} (${k.controller.country}${k.controller.registration ? ', ' + k.controller.registration : ''}), ${k.controller.contact}`,
    `- ${pt ? 'Encarregado (DPO)' : 'DPO'}: ${k.dpo.name}, ${k.dpo.contact}`,
    `- ${pt ? 'Operador' : 'Processor'}: ${k.operator.name} (${k.operator.country}), ${k.operator.contact}`, '',
    pt ? '## Finalidades e bases legais' : '## Purposes and legal bases', '',
    pt ? '| Finalidade | Base legal LGPD | Base legal GDPR | Retenção | Titulares |' : '| Purpose | LGPD basis | GDPR basis | Retention | Subjects |', '|---|---|---|---|---|',
    ...k.purposes.map((p) => { const x = k.purpose_terms[p]; return `| ${t(x.name)} | ${x.basis_lgpd} | ${x.basis_gdpr} | ${t(x.retention)} | ${t(x.subjects)} |`; }), '',
    pt ? '## Inventário de dados por contrato' : '## Data inventory per contract', '',
    pt ? 'Cada campo do ledger e cada entrada privada (witness) do contrato. Dado pessoal em claro nunca está na cadeia.' : 'Every ledger field and private input (witness) of the contract. Personal data in clear is never on chain.', '',
  ];
  for (const c of k.contracts) {
    out.push(`### ${c.contract}`, '', `${pt ? 'Fonte' : 'Source'} sha256: \`${c.source_sha256}\``, '');
    const pers = c.fields.filter((f) => f.cls !== 'not_personal');
    if (pers.length) out.push(pt ? '| Campo | Onde | Classe | O que é | Finalidade | Eliminação |' : '| Field | Where | Class | What | Purpose | Erasure |', '|---|---|---|---|---|---|',
      ...pers.map((f) => `| \`${f.name}\` | ${t(LOC[f.location])} | ${t(CLS[f.cls])} | ${esc(t(f.what))} | ${t(k.purpose_terms[f.purpose].name)} | ${esc(t(f.erasure))} |`), '');
    const np = c.fields.filter((f) => f.cls === 'not_personal').map((f) => `\`${f.name}\``);
    out.push(`${pt ? 'Sem dado pessoal' : 'No personal data'}: ${np.join(', ') || (pt ? 'nenhum' : 'none')}`, '');
  }
  out.push(pt ? '## Transferências internacionais' : '## International transfers', '',
    pt ? '| Fluxo | Destino | Dados | Classe | Mecanismo |' : '| Flow | Destination | Data | Class | Mechanism |', '|---|---|---|---|---|',
    ...k.transfers.map((x) => `| ${x.flow} | ${x.destination} | ${t(x.data)} | ${t(CLS[x.personal])} | ${t(x.mechanism_text)} |`), '',
    pt ? '## Riscos e medidas' : '## Risks and measures', '',
    pt ? '| Risco | Medidas | Risco residual |' : '| Risk | Measures | Residual risk |', '|---|---|---|',
    ...k.risks.map((x) => `| ${t(x.risk)} | ${t(x.measures)} | ${pt ? (x.residual === 'low' ? 'baixo' : 'médio') : x.residual} |`), '',
    pt ? '## Eliminação e imutabilidade' : '## Erasure and immutability', '',
    pt ? 'A cadeia não é reescrita. Nenhum dado pessoal em claro vai para ela; o que fica são commitments salgados ou com chave. Para eliminar, o operador apaga a abertura off-chain (salt, blinding, pepper ou o registro do cofre) com `scripts/controller-kit.ts shred`, que confere antes que o registro abre o root on-chain e recusa durante a retenção legal ou sob preservação (legal hold). Depois disso nenhuma prova abre o campo. O recibo vai para o DataAuditLog (`confirmDeletion`) e, se houver pedido do titular, para o DataSubjectRights (`fulfillRequest`).'
       : 'The chain is never rewritten. No personal data in clear goes on it; what stays are salted or keyed commitments. To erase, the operator deletes the off-chain opening (salt, blinding, pepper or the vault record) with `scripts/controller-kit.ts shred`, which first checks that the record opens the on-chain root and refuses during legal retention or under a legal hold. After that no proof can open the field. The receipt goes to DataAuditLog (`confirmDeletion`) and, for a subject request, to DataSubjectRights (`fulfillRequest`).', '',
    pt ? '## Responsabilidade' : '## Responsibility', '',
    pt ? 'Este relatório é gerado a partir do código e não substitui a análise do controlador. O controlador revisa, completa o que é jurídico e o DPO assina o hash do kit; o deploy de mainnet só segue com essa assinatura.'
       : 'This assessment is generated from the code and does not replace the controller\'s own analysis. The controller reviews it, completes the legal parts, and the DPO signs the kit hash; a mainnet deploy only proceeds with that signature.', '');
  return out.join('\n');
}

export function renderRopa(k: Kit, lang: Lang): string {
  const t = (x: L) => x[lang];
  const pt = lang === 'pt';
  const out = [pt ? `# Registro das operações de tratamento (LGPD art. 37; GDPR art. 30): ${k.controller.name}` : `# Record of processing activities (GDPR art. 30; LGPD art. 37): ${k.controller.name}`, ''];
  for (const p of k.purposes) {
    const x = k.purpose_terms[p];
    const fields = k.contracts.flatMap((c) => c.fields.filter((f) => f.purpose === p && f.cls !== 'not_personal').map((f) => `${c.contract}.${f.name}`));
    const dests = [...new Set(k.transfers.filter((tr) => tr.personal !== 'not_personal' && tr.mechanism !== 'same_country' && tr.purposes.includes(p)).map((tr) => `${tr.destination} (${t(tr.mechanism_text)})`))];
    out.push(`## ${t(x.name)}`, '',
      `- ${pt ? 'Controlador' : 'Controller'}: ${k.controller.name}; ${pt ? 'DPO' : 'DPO'}: ${k.dpo.name} (${k.dpo.contact}); ${pt ? 'operador' : 'processor'}: ${k.operator.name}`,
      `- ${pt ? 'Base legal' : 'Legal basis'}: LGPD ${x.basis_lgpd}; GDPR ${x.basis_gdpr}`,
      `- ${pt ? 'Titulares' : 'Data subjects'}: ${t(x.subjects)}`,
      `- ${pt ? 'Dados' : 'Data'}: ${fields.map((f) => '`' + f + '`').join(', ')}`,
      `- ${pt ? 'Transferências' : 'Transfers'}: ${dests.join('; ') || (pt ? 'nenhuma' : 'none')}`,
      `- ${pt ? 'Retenção' : 'Retention'}: ${t(x.retention)}`,
      `- ${pt ? 'Segurança' : 'Security'}: ${k.risks.map((r) => t(r.measures)).join('; ')}`, '');
  }
  return out.join('\n');
}

export function renderNotice(k: Kit, lang: Lang): string {
  const t = (x: L) => x[lang];
  const pt = lang === 'pt';
  const pseudo = k.contracts.some((c) => c.fields.some((f) => f.location === 'chain' && f.cls === 'pseudonymized'));
  return [pt ? `# Aviso de privacidade: ${k.controller.name}` : `# Privacy notice: ${k.controller.name}`, '',
    pseudo
      ? (pt ? `${k.controller.name} trata seus dados para as finalidades abaixo. Nenhum identificador seu em claro (nome, documento, conta) é publicado na blockchain. Lá ficam provas e commitments pseudonimizados: eles continuam sendo dado pessoal pela LGPD e pelo GDPR, mas não o identificam sem dados que guardamos fora da cadeia, e deixam de poder ser abertos quando esses dados são eliminados.`
            : `${k.controller.name} processes your data for the purposes below. None of your identifiers (name, document, account) is published in clear on the blockchain. It holds pseudonymized proofs and commitments: they are still personal data under the GDPR and the LGPD, but they do not identify you without data we keep off chain, and they can no longer be opened once that data is erased.`)
      : (pt ? `${k.controller.name} trata seus dados para as finalidades abaixo. Os contratos cobertos por este aviso não publicam dado pessoal seu na blockchain.`
            : `${k.controller.name} processes your data for the purposes below. The contracts this notice covers publish none of your personal data on the blockchain.`), '',
    ...k.purposes.map((p) => { const x = k.purpose_terms[p]; return `- **${t(x.name)}**: ${pt ? 'base legal' : 'legal basis'} LGPD ${x.basis_lgpd} / GDPR ${x.basis_gdpr}; ${pt ? 'guardado por' : 'kept for'} ${t(x.retention)}.`; }), '',
    pt ? `**Seus direitos** (LGPD art. 18; GDPR arts. 15 a 22): confirmação, acesso, correção, eliminação, portabilidade, informação sobre compartilhamento e revisão. Peça por ${k.rights_channel}. Cada pedido recebe um número registrado on-chain (DataSubjectRights) com o prazo de resposta, sem dado seu. Dados sob obrigação legal de guarda só são eliminados ao fim do prazo legal.`
       : `**Your rights** (GDPR arts. 15 to 22; LGPD art. 18): access, rectification, erasure, portability, information on sharing and review. Ask via ${k.rights_channel}. Each request gets a number recorded on chain (DataSubjectRights) with its response deadline, without any of your data. Data under a legal retention duty is erased only when that period ends.`, '',
    `${pt ? 'Encarregado (DPO)' : 'Data protection officer'}: ${k.dpo.name}, ${k.dpo.contact}.`, ''].join('\n');
}

export const KIT_FILES = ['kit.json', 'ripd.pt.md', 'dpia.en.md', 'ropa.pt.md', 'ropa.en.md', 'privacy-notice.pt.md', 'privacy-notice.en.md'] as const;

export function writeKit(dir: string, k: Kit): string {
  fs.mkdirSync(dir, { recursive: true });
  const files: Record<string, string> = {
    'kit.json': JSON.stringify(k, null, 2) + '\n',
    'ripd.pt.md': renderAssessment(k, 'pt'), 'dpia.en.md': renderAssessment(k, 'en'),
    'ropa.pt.md': renderRopa(k, 'pt'), 'ropa.en.md': renderRopa(k, 'en'),
    'privacy-notice.pt.md': renderNotice(k, 'pt'), 'privacy-notice.en.md': renderNotice(k, 'en'),
  };
  for (const [n, c] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), c);
  const sig = path.join(dir, 'kit.sig.json');
  if (fs.existsSync(sig)) fs.unlinkSync(sig); // a regenerated kit needs a new signature
  return kitHash(k);
}

export const readKit = (dir: string): Kit => JSON.parse(fs.readFileSync(path.join(dir, 'kit.json'), 'utf8'));

// ── DPO signature ──

export type KitSignature = { format: typeof SIG_FORMAT; kit_hash: string; dpo_pub: string; signed_at: string; sig: string };

export function dpoKeygen(file: string): string {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const raw = (privateKey.export({ format: 'jwk' }) as any).d as string;
  fs.writeFileSync(file, Buffer.from(raw, 'base64url').toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  return pubHex(publicKey);
}
const pubHex = (k: ReturnType<typeof createPublicKey>) => Buffer.from((k.export({ format: 'jwk' }) as any).x, 'base64url').toString('hex');
const pubKey = (hex: string) => createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hex, 'hex').toString('base64url') }, format: 'jwk' });

function loadDpoKey(file: string) {
  if ((fs.statSync(file).mode & 0o077) !== 0) throw new Error(`DPO key ${file} must be mode 600`);
  const d = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
  if (d.length !== 32) throw new Error('DPO key must be 32 bytes hex');
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), d]), format: 'der', type: 'pkcs8' });
  return { priv, pub: pubHex(createPublicKey(priv)) };
}

const sigMessage = (h: string) => Buffer.from(`dpo2u/controller-kit/v1:${h}`);

export function signKit(dir: string, keyFile: string, signedAt: string): KitSignature {
  const h = kitHash(readKit(dir));
  const { priv, pub } = loadDpoKey(keyFile);
  const s: KitSignature = { format: SIG_FORMAT, kit_hash: h, dpo_pub: pub, signed_at: signedAt, sig: sign(null, sigMessage(h), priv).toString('hex') };
  fs.writeFileSync(path.join(dir, 'kit.sig.json'), JSON.stringify(s, null, 2) + '\n');
  return s;
}

/** Checks the kit directory against the DPO public key; returns the kit when kit.json is unchanged since signing. */
export function verifyKit(dir: string, dpoPub: string): Kit {
  const sigFile = path.join(dir, 'kit.sig.json');
  if (!fs.existsSync(sigFile)) throw new Error(`controller kit ${dir} is not signed (kit.sig.json missing)`);
  const s: KitSignature = JSON.parse(fs.readFileSync(sigFile, 'utf8'));
  const k = readKit(dir);
  if (s.format !== SIG_FORMAT) throw new Error('controller kit signature: unknown format');
  if (s.dpo_pub.toLowerCase() !== dpoPub.toLowerCase()) throw new Error('controller kit was signed by another key than the DPO key given');
  if (s.kit_hash !== kitHash(k)) throw new Error('controller kit changed after the DPO signed it');
  if (!verify(null, sigMessage(s.kit_hash), pubKey(dpoPub), Buffer.from(s.sig, 'hex'))) throw new Error('controller kit signature invalid');
  return k;
}

/** Deploy gate: the signed kit covers every contract to deploy, for this network, with the current source and classification. */
export function checkKitForDeploy(repoRoot: string, dir: string, dpoPub: string, network: string, contracts: string[]): Kit {
  const k = verifyKit(dir, dpoPub);
  if (k.network !== network) throw new Error(`controller kit is for ${k.network}, not ${network}`);
  for (const n of contracts) {
    const inKit = k.contracts.find((c) => c.contract === n);
    if (!inKit) throw new Error(`controller kit does not cover ${n}: regenerate it with ${n} and have the DPO sign it`);
    const now = kitContract(repoRoot, n);
    if (now.source_sha256 !== inKit.source_sha256) throw new Error(`${n} source changed since the controller kit was signed: regenerate and re-sign`);
    if (canonical(now.fields) !== canonical(inKit.fields)) throw new Error(`${n} data classification changed since the controller kit was signed: regenerate and re-sign`);
  }
  for (const p of k.purposes) {
    if (!PURPOSES[p]) throw new Error(`purpose ${p} in the controller kit is no longer in the catalog: regenerate and re-sign`);
    if (canonical(PURPOSES[p]) !== canonical(k.purpose_terms?.[p])) throw new Error(`legal basis or retention of purpose ${p} changed since the controller kit was signed: regenerate and re-sign`);
  }
  return k;
}
