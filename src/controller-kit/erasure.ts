/**
 * Erasure by crypto-shredding. The chain keeps per-field salted commitments of each party
 * (TravelRuleGate originator_root / beneficiary_root); the opening (identifier hashes + party salt)
 * lives only in the operator's record. Deleting that record leaves a commitment nobody can open:
 * without the 32-byte salt no proof or disclosure reproduces the root.
 *
 * shredPartyRecord checks first that the record is the one behind the given root (so the right
 * record is erased), refuses during the legal retention period or under a legal hold, overwrites
 * the file and removes it, and returns a receipt with no personal data for DataAuditLog
 * (confirmDeletion) and, for a subject request, DataSubjectRights (fulfillRequest).
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import { rootOfWitness } from '../travel-rule/payload.js';

export const ERASURE_FORMAT = 'dpo2u.erasure-receipt/1';

export type PartyRecord = { name_hash: string; account_hash: string; doc_hash: string; vasp_id: string; salt: string };
export type ErasureReceipt = {
  format: typeof ERASURE_FORMAT; transfer_id: string; party: 'originator' | 'beneficiary'; root: string;
  method: 'crypto-shredding'; ground: string; shredded_at: number; request_id?: string;
};
/** Grounds for erasing before retention ends are limited: data processed unlawfully or beyond its purpose (LGPD art. 16 / 18, IV and VI; GDPR art. 17(1)(d)). */
export const EARLY_GROUNDS = ['unlawful_processing', 'excessive_data'] as const;

export function shredPartyRecord(file: string, o: {
  transfer_id: string; party: 'originator' | 'beneficiary'; root: string; now: number;
  retain_until: number; holds?: string[]; early_ground?: (typeof EARLY_GROUNDS)[number]; request_id?: string;
}): ErasureReceipt {
  if (!Number.isFinite(o.now) || !Number.isFinite(o.retain_until)) throw new Error('now and retain_until must be finite unix times: refusing to erase without a known retention end');
  const tid = o.transfer_id.toLowerCase();
  if (o.holds?.some((h) => h.toLowerCase() === tid)) throw new Error(`transfer ${o.transfer_id} is under a legal hold: erasure suspended while the order is active`);
  if (o.now < o.retain_until && !o.early_ground) throw new Error(`retention runs until ${new Date(o.retain_until * 1000).toISOString()} (legal obligation, LGPD art. 16, I): refuse the erasure request with that justification`);
  if (o.early_ground && !EARLY_GROUNDS.includes(o.early_ground)) throw new Error(`early erasure ground must be one of ${EARLY_GROUNDS.join(', ')}`);
  const rec: PartyRecord = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (rootOfWitness(rec) !== o.root.toLowerCase()) throw new Error('record does not open the given root: refusing to erase a record that may belong to another transfer');
  const size = fs.statSync(file).size;
  const fd = fs.openSync(file, 'r+');
  try { fs.writeSync(fd, randomBytes(size), 0, size, 0); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.unlinkSync(file);
  return {
    format: ERASURE_FORMAT, transfer_id: o.transfer_id, party: o.party, root: o.root.toLowerCase(), method: 'crypto-shredding',
    ground: o.early_ground ?? 'retention_ended', shredded_at: o.now, ...(o.request_id ? { request_id: o.request_id } : {}),
  };
}
