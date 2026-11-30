/**
 * Midnight -> Solana relay, network-free part: a TravelRuleGate verdict in the common format
 * (docs/VERDICT-FORMAT.md, from scripts/export-verdict.ts) turned into the fixed-size fields a
 * Solana program stores, and the Anchor instruction data that carries them.
 *
 * Trust model (same as the Stellar and Avalanche mirrors): the relayer reads the public verdict on
 * Midnight and writes it to the Solana program; the program trusts its authorized relayers, it does
 * not verify the Midnight proof. The digest lets anyone re-export the verdict at the anchored tx and
 * compare. No party data: only salted roots, as on Midnight.
 *
 * Layout: SOLANA_VERDICT_LAYOUT below is the field order the Anchor program takes as borsh args.
 * It is a proposal until dpo2u-solana fixes it; change it in one place.
 */
import { createHash } from 'node:crypto';
import { checkVerdict, verdictDigest, type Verdict } from './verdict.js';

type FieldType = 'u8' | 'bool' | 'i64' | 'bytes32';
export type Layout = { instruction: string; fields: [string, FieldType][] };

export const SOLANA_VERDICT_LAYOUT: Layout = {
  instruction: 'record_verdict',
  fields: [
    ['transfer_id', 'bytes32'], ['verdict', 'u8'], ['released', 'bool'], ['reason', 'u8'],
    ['policy_hash', 'bytes32'], ['originator_root', 'bytes32'], ['beneficiary_root', 'bytes32'],
    ['source_contract', 'bytes32'], ['source_tx', 'bytes32'], ['block_height', 'i64'],
    ['sanctions_list_root', 'bytes32'], ['sanctions_valid_until', 'i64'], ['digest', 'bytes32'],
  ],
};

const HEX64 = /^[0-9a-f]{64}$/;
const ZERO32 = '0'.repeat(64);

/** The verdict as the program's fields; refuses a verdict that fails the format check or is not anchored. */
export function verdictFields(v: Verdict): Record<string, bigint | boolean | string> {
  const errs = checkVerdict(v);
  if (errs.length) throw new Error('verdict invalid: ' + errs.join('; '));
  if (!v.tx || !v.block) throw new Error('verdict must be anchored to a Midnight tx (export-verdict.ts --tx): the mirror records where it came from');
  if (!v.source_chain.startsWith('midnight:')) throw new Error(`source_chain must be midnight:<network>, got ${v.source_chain}`);
  const contract = v.source_contract.toLowerCase().replace(/^0x/, '');
  if (!HEX64.test(contract)) throw new Error('source_contract must be the 32-byte Midnight contract address (hex)');
  if (!HEX64.test(v.tx)) throw new Error('tx must be 32 bytes of hex');
  return {
    transfer_id: v.transfer_id, verdict: v.verdict === 'PASS' ? 1n : 2n, released: v.released, reason: BigInt(v.reason.code),
    policy_hash: v.policy_hash, originator_root: v.originator_root, beneficiary_root: v.beneficiary_root,
    source_contract: contract, source_tx: v.tx, block_height: BigInt(v.block.height),
    sanctions_list_root: v.sanctions?.list_root ?? ZERO32, sanctions_valid_until: BigInt(v.sanctions?.valid_until ?? 0),
    digest: verdictDigest(v),
  };
}

/** Anchor instruction discriminator: first 8 bytes of sha256("global:<name>"). */
export const anchorDiscriminator = (name: string) => createHash('sha256').update(`global:${name}`).digest().subarray(0, 8);

/** Borsh encoding of the layout's fields, after the discriminator. */
export function encodeInstruction(fields: Record<string, bigint | boolean | string>, layout: Layout = SOLANA_VERDICT_LAYOUT): Buffer {
  const parts: Buffer[] = [anchorDiscriminator(layout.instruction)];
  for (const [name, t] of layout.fields) {
    const x = fields[name];
    if (x === undefined) throw new Error(`field ${name} missing`);
    if (t === 'bytes32') {
      if (typeof x !== 'string' || !HEX64.test(x)) throw new Error(`${name} must be 32 bytes of hex`);
      parts.push(Buffer.from(x, 'hex'));
    } else if (t === 'bool') {
      if (typeof x !== 'boolean') throw new Error(`${name} must be a boolean`);
      parts.push(Buffer.from([x ? 1 : 0]));
    } else if (t === 'u8') {
      const n = BigInt(x as bigint); if (n < 0n || n > 255n) throw new Error(`${name} out of u8 range`);
      parts.push(Buffer.from([Number(n)]));
    } else {
      const b = Buffer.alloc(8); b.writeBigInt64LE(BigInt(x as bigint)); parts.push(b);
    }
  }
  return Buffer.concat(parts);
}

/** Seeds of the verdict account (one per Midnight gate and transfer). */
export const verdictPdaSeeds = (f: Record<string, unknown>): Buffer[] =>
  [Buffer.from('verdict'), Buffer.from(String(f.source_contract), 'hex'), Buffer.from(String(f.transfer_id), 'hex')];
