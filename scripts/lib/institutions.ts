/**
 * One TravelRuleGate per institution (journey hook E6), pure part.
 *
 * The shared PsavPassport and ComplianceRegistry stay under `contracts`; each institution gets its
 * own gate, recorded in deployment-<network>-v9.json as
 *   institutions.<id>.TravelRuleGate = { contractAddress, ..., codeVersion, links, institution,
 *                                        selfCompanyId, approverKey, thresholdCents }
 * The approver key is the INSTITUTION's: only its public key for the gate is given (--approver-key or
 * DPO2U_APPROVER_KEYS.TravelRuleGate), never a secret and never derived from the operator's seed.
 */
import { parseKey } from '../owner.js';

export const INSTITUTION_ID = /^[a-z0-9][a-z0-9-]{1,62}$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;
const KEY = /^[0-9a-fA-F]{1,64}:[0-9a-fA-F]{1,64}$/;

export function checkInstitutionId(id: string): string {
  if (!INSTITUTION_ID.test(id)) throw new Error('institution id must be 2-63 chars of a-z, 0-9 and "-" (no client names with spaces or accents; use the gateway clientId)');
  return id;
}

/**
 * The 32 bytes of a company_id, the same in every place it is used: the TravelRuleGate constructor
 * (self_company_id), ComplianceRegistry.attestCompliance and the agent's company_attestation item.
 * 64 hex chars (the gateway's sha256 company id) -> those 32 bytes; any other label -> its UTF-8
 * padded to 32 bytes (the older b32 convention for labels such as "bench-company").
 */
export function companyIdBytes(s: string): Uint8Array {
  const v = s.trim();
  if (HEX64.test(v)) return new Uint8Array(Buffer.from(v, 'hex'));
  if (Buffer.byteLength(v) > 32) throw new Error('company_id label longer than 32 bytes: pass the 64-hex company id instead');
  const b = Buffer.alloc(32); Buffer.from(v, 'utf-8').copy(b); return new Uint8Array(b);
}

export type InstitutionGateInput = { institution: string; selfCompanyId?: string; approverKey?: string; thresholdCents?: string };

/** Validated constructor inputs (after owner_commit) for an institution's gate. */
export function institutionGateInputs(i: InstitutionGateInput, env: Record<string, string | undefined> = process.env) {
  checkInstitutionId(i.institution);
  let fromEnv: string | undefined;
  try { fromEnv = env.DPO2U_APPROVER_KEYS ? JSON.parse(env.DPO2U_APPROVER_KEYS).TravelRuleGate : undefined; } catch { fromEnv = undefined; }
  const approver = (i.approverKey ?? fromEnv ?? '').trim();
  if (!KEY.test(approver)) throw new Error(`institution ${i.institution}: the approver key is required (--approver-key or DPO2U_APPROVER_KEYS.TravelRuleGate, "<x hex>:<y hex>") — the institution's own key, never derived here`);
  const self = (i.selfCompanyId ?? env.TRAVEL_RULE_SELF_COMPANY_ID ?? '').trim();
  if (!self) throw new Error(`institution ${i.institution}: --self-company-id is required (company_id it is attested under in the ComplianceRegistry)`);
  const threshold = BigInt(i.thresholdCents ?? env.TRAVEL_RULE_THRESHOLD_CENTS ?? '100000');
  if (threshold <= 0n) throw new Error('threshold must be > 0 cents');
  return { approverKey: parseKey(approver), selfCompanyId: self, thresholdCents: threshold };
}

/** The institution's gate entry from a deployment file object, or undefined. */
export const institutionGate = (deployment: any, id: string) => deployment?.institutions?.[checkInstitutionId(id)]?.TravelRuleGate;

/** Writes the gate entry under institutions.<id> (mutates and returns the deployment object). */
export function recordInstitutionGate(deployment: any, id: string, entry: Record<string, unknown>) {
  checkInstitutionId(id);
  deployment.institutions ??= {};
  deployment.institutions[id] = { ...(deployment.institutions[id] ?? {}), TravelRuleGate: entry };
  return deployment;
}
