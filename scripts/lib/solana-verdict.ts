/**
 * Midnight -> Solana relay, network-free part: a TravelRuleGate verdict in the common format
 * (docs/VERDICT-FORMAT.md, from scripts/export-verdict.ts) turned into the fixed-size args of the
 * DPO2U verdict program on Solana, and the Anchor instruction data that carries them.
 *
 * Trust model (same as the Stellar and Avalanche mirrors): the relayer reads the public verdict on
 * Midnight and writes it to the Solana program; the program trusts its relayer quorum, it does not
 * verify the Midnight proof. The Midnight tx hash and block are the proof commitment, and the digest
 * lets anyone re-export the verdict at that tx and compare.
 *
 * Data minimisation (LGPD/GDPR): originator_root and beneficiary_root stay on Midnight. They are
 * not program args, not in --plan output, not in memos or logs. Solana gets the verdict, the rule
 * pack (policy_hash), the sanctions snapshot and where the verdict came from, nothing about the parties.
 *
 * Layout: SOLANA_VERDICT_LAYOUT is VerdictArgs of record_verdict in the dpo2u Solana program
 * (devnet, provisional ID below), borsh in this order, 254 bytes with the discriminator.
 */
import { createHash } from 'node:crypto';
import { checkVerdict, verdictDigest, type Verdict } from './verdict.js';

type FieldType = 'u8' | 'u16' | 'bool' | 'i64' | 'u64' | 'bytes32';
export type Layout = { instruction: string; fields: [string, FieldType][] };
export type Fields = Record<string, bigint | boolean | string>;

/** Devnet, provisional: overridable with SOLANA_VERDICT_PROGRAM_ID. */
export const SOLANA_VERDICT_PROGRAM_ID_DEVNET = '8yTsEFFpRwq2L8mBoGEdbBaw5wxxhjwaxzZSQXDDWDDc';
/** The program refuses verdicts from gates older than v12 (keyed screening, superseded snapshots refused). */
export const MIN_CODE_VERSION = 12;
export const NETWORK_CODES: Readonly<Record<string, number>> = { preview: 0, preprod: 1, mainnet: 2 };

export const SOLANA_VERDICT_LAYOUT: Layout = {
  instruction: 'record_verdict',
  fields: [
    ['network', 'u8'], ['code_version', 'u16'], ['source_contract', 'bytes32'], ['transfer_id', 'bytes32'],
    ['verdict', 'u8'], ['released', 'bool'], ['reason', 'u8'], ['policy_hash', 'bytes32'],
    ['sanctions_list_root', 'bytes32'], ['sanctions_valid_until', 'i64'],
    ['midnight_tx_hash', 'bytes32'], ['midnight_block', 'u64'], ['digest', 'bytes32'], ['payment_ref', 'bytes32'],
  ],
};

const HEX64 = /^[0-9a-f]{64}$/;
const ZERO32 = '0'.repeat(64);

/** 'v12' | '12' | 12 -> 12. */
export function parseCodeVersion(x: string | number): number {
  const n = Number(String(x).trim().replace(/^v/i, ''));
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new Error(`code version must look like v12, got ${x}`);
  return n;
}

/**
 * The 32-byte Midnight tx hash. A Midnight transaction id as midnight-js prints it is one tag byte
 * (00) followed by the 32-byte hash; that tag is dropped. A bare 32-byte hash is taken as is.
 */
export function midnightTxHash(tx: string): string {
  const t = tx.toLowerCase().replace(/^0x/, '');
  if (HEX64.test(t)) return t;
  if (/^00[0-9a-f]{64}$/.test(t)) return t.slice(2);
  throw new Error('tx must be a 32-byte Midnight tx hash, or a 33-byte tx id with the 00 tag');
}

/** payment_ref: sha256 of the x402 settlement tx signature as its base58 string (UTF-8 bytes), not of the decoded 64 bytes; same rule as the gateway. */
export const paymentRefOf = (signature: string) => createHash('sha256').update(signature, 'utf8').digest('hex');

/**
 * The verdict as VerdictArgs. Refuses a verdict that fails the format check, is not anchored, does
 * not come from a Midnight network the program knows, or from a gate older than v12.
 */
export function verdictFields(v: Verdict, opts: { code_version: string | number; payment_ref?: string | null }): Fields {
  const errs = checkVerdict(v);
  if (errs.length) throw new Error('verdict invalid: ' + errs.join('; '));
  if (!v.tx || !v.block) throw new Error('verdict must be anchored to a Midnight tx (export-verdict.ts --tx): the program records where it came from');
  const m = /^midnight:(.+)$/.exec(v.source_chain);
  if (!m) throw new Error(`source_chain must be midnight:<network>, got ${v.source_chain}`);
  const network = NETWORK_CODES[m[1]];
  if (network === undefined) throw new Error(`source_chain ${v.source_chain}: the program takes midnight:preview, midnight:preprod or midnight:mainnet`);
  const code_version = parseCodeVersion(opts.code_version);
  if (code_version < MIN_CODE_VERSION) throw new Error(`gate code version v${code_version}: the program takes v${MIN_CODE_VERSION} or later`);
  const contract = v.source_contract.toLowerCase().replace(/^0x/, '');
  if (!HEX64.test(contract)) throw new Error('source_contract must be the 32-byte Midnight contract address (hex)');
  const tx = midnightTxHash(v.tx);
  if (tx === ZERO32) throw new Error('midnight tx hash is zero');
  if (v.released && v.verdict !== 'PASS') throw new Error('released is only valid with PASS');
  const pay = (opts.payment_ref ?? ZERO32).toLowerCase();
  if (!HEX64.test(pay)) throw new Error('payment_ref must be 32 bytes of hex (sha256 of the x402 payment signature)');
  return {
    network: BigInt(network), code_version: BigInt(code_version), source_contract: contract, transfer_id: v.transfer_id,
    verdict: v.verdict === 'PASS' ? 1n : 2n, released: v.released, reason: BigInt(v.reason.code), policy_hash: v.policy_hash,
    sanctions_list_root: v.sanctions?.list_root ?? ZERO32, sanctions_valid_until: BigInt(v.sanctions?.valid_until ?? 0),
    midnight_tx_hash: tx, midnight_block: BigInt(v.block.height), digest: verdictDigest(v), payment_ref: pay,
  };
}

/** Anchor instruction discriminator: first 8 bytes of sha256("global:<name>"). */
export const anchorDiscriminator = (name: string) => createHash('sha256').update(`global:${name}`).digest().subarray(0, 8);

const INT: Record<string, { bytes: number; signed: boolean }> = { u8: { bytes: 1, signed: false }, u16: { bytes: 2, signed: false }, i64: { bytes: 8, signed: true }, u64: { bytes: 8, signed: false } };

/** Borsh encoding of the layout's fields, after the discriminator. */
export function encodeInstruction(fields: Fields, layout: Layout = SOLANA_VERDICT_LAYOUT): Buffer {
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
    } else {
      const { bytes, signed } = INT[t];
      const n = BigInt(x as bigint);
      const lo = signed ? -(1n << BigInt(bytes * 8 - 1)) : 0n;
      const hi = signed ? (1n << BigInt(bytes * 8 - 1)) - 1n : (1n << BigInt(bytes * 8)) - 1n;
      if (n < lo || n > hi) throw new Error(`${name} out of ${t} range`);
      const b = Buffer.alloc(bytes);
      if (t === 'u8') b.writeUInt8(Number(n)); else if (t === 'u16') b.writeUInt16LE(Number(n));
      else if (t === 'i64') b.writeBigInt64LE(n); else b.writeBigUInt64LE(n);
      parts.push(b);
    }
  }
  return Buffer.concat(parts);
}

/** Seeds of the config account and of the verdict account (one per Midnight gate and transfer). */
export const CONFIG_SEEDS: Buffer[] = [Buffer.from('config')];
export const verdictPdaSeeds = (f: Fields): Buffer[] =>
  [Buffer.from('verdict'), Buffer.from(String(f.source_contract), 'hex'), Buffer.from(String(f.transfer_id), 'hex')];
