/**
 * Owner key for the access-controlled DPO2U contracts.
 *
 * Two owner schemes coexist while the contracts migrate (see ownerScheme):
 *   owner-v3 (owner key): the ledger keeps owner_key = ecMulGenerator(scalar) on Jubjub, and each
 *     owner-only circuit asserts owner_key_of(owner_scalar()) == owner_key. The scalar is derived
 *     here per contract (ownerScalar), so one secret gives a different key in each contract. No
 *     SHA-256 in the check, so small circuits fit in k <= 10.
 *   owner-v2 (owner commitment): owner_commit = persistentHash(["dpo2u/owner/v1", <contract>, secret]),
 *     checked with assert(owner_commitment(owner_secret()) == owner_commit). Forces k >= 13.
 * Always compute the constructor value with ownerCommit below, never with a generic hash.
 *
 * Secret source, in order:
 *   1. DPO2U_OWNER_SECRET: 32-byte hex, kept apart from the wallet seed. REQUIRED on mainnet.
 *   2. Testnets only: derived from the wallet seed, sha256("dpo2u/owner/v1" || seed).
 * The secret is never printed or written to disk.
 * Also: the ComplianceRegistry score salt and the approver key of the four-eyes contracts (below).
 */
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Jubjub scalar-field order; ownerScalar stays below it. */
const JUBJUB_ORDER = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;

/**
 * Per-contract owner scalar for the owner-v3 scheme: SHA-256("dpo2u/owner-scalar/v1" | 0 | contract | 0 | secret),
 * truncated to 248 bits (below the Jubjub order). Never printed or stored.
 */
export function ownerScalar(secret: Uint8Array, contract: string): bigint {
  if (!contract) throw new Error('ownerScalar needs the contract name (the scalar is per contract)');
  const h = createHash('sha256').update('dpo2u/owner-scalar/v1').update('\0').update(contract).update('\0').update(secret).digest();
  const k = BigInt('0x' + h.subarray(0, 31).toString('hex'));
  if (k === 0n || k >= JUBJUB_ORDER) throw new Error('ownerScalar out of range');
  return k;
}

/** owner-v3 when compact/<contract>.compact declares the owner_scalar witness, else owner-v2. Stored as accessControl in deployment files. */
export function ownerScheme(contract: string): 'owner-v2' | 'owner-v3' {
  const dirs = [path.join(ROOT, 'compact'), path.join(ROOT, 'compact', 'examples')];
  for (const d of dirs) {
    const f = path.join(d, `${contract}.compact`);
    if (fs.existsSync(f)) return /^\s*witness\s+owner_scalar\s*\(/m.test(fs.readFileSync(f, 'utf8')) ? 'owner-v3' : 'owner-v2';
  }
  throw new Error(`No compact source for ${contract}`);
}

/** network defaults to MIDNIGHT_NETWORK (the same default as networkConfig). Mainnet never derives from the seed. */
export function ownerSecret(seedHex?: string, network: string = process.env.MIDNIGHT_NETWORK ?? 'preview'): Uint8Array {
  const explicit = (process.env.DPO2U_OWNER_SECRET ?? '').trim();
  if (explicit) {
    if (!/^[0-9a-fA-F]{64}$/.test(explicit)) throw new Error('DPO2U_OWNER_SECRET must be 32 bytes of hex');
    return new Uint8Array(Buffer.from(explicit, 'hex'));
  }
  if (network === 'mainnet') throw new Error('Mainnet needs DPO2U_OWNER_SECRET (32 bytes of hex, kept apart from the wallet seed): the owner secret is never derived from the seed on mainnet');
  const seed = (seedHex ?? process.env.MIDNIGHT_SEED ?? '').trim();
  if (!/^[0-9a-fA-F]+$/.test(seed)) throw new Error('Set DPO2U_OWNER_SECRET or MIDNIGHT_SEED to derive the contract owner secret');
  return new Uint8Array(createHash('sha256').update('dpo2u/owner/v1').update(Buffer.from(seed, 'hex')).digest());
}

// ── ComplianceRegistry score salt ──
// attestCompliance stores persistentCommit(score, score_salt). The salt is derived, not stored:
//   sha256("dpo2u/score-salt/v1" || owner_secret || context)
// so the owner can always re-derive it to open the commitment for the company or an auditor, and
// it differs per attestation (context is anti-replay, so unique). Never printed.
export function scoreSalt(secret: Uint8Array, context: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update('dpo2u/score-salt/v1').update(secret).update(context).digest());
}

let pendingScoreSalt: Uint8Array | undefined;
/** Sets the salt the score_salt witness answers on the next attestCompliance. */
export function setScoreSalt(salt: Uint8Array | undefined): void { pendingScoreSalt = salt; }

/**
 * Witnesses object for CompiledContract.withWitnesses: owner_secret (owner-v2) or owner_scalar
 * (owner-v3, needs the contract name) for every owner-only circuit,
 * plus score_salt (declared only by ComplianceRegistry; other contracts ignore it). score_salt
 * refuses unless setScoreSalt ran first, so no attestation is sealed with a forgotten salt.
 */
export function ownerWitnesses(secret: Uint8Array, contract?: string) {
  return {
    owner_secret: (ctx: any) => [ctx.privateState, secret] as const,
    owner_scalar: (ctx: any) => [ctx.privateState, ownerScalar(secret, contract ?? '')] as const,
    score_salt: (ctx: any) => {
      if (!pendingScoreSalt) throw new Error('score_salt not set: call setScoreSalt(scoreSalt(secret, context)) before attestCompliance');
      return [ctx.privateState, pendingScoreSalt] as const;
    },
  };
}

// ── Approver (second key: DPO or compliance) ──
// Contracts with four eyes (TravelRuleGate, LegalOrderRegistry, MandateRegistry, IssuerControls)
// keep approver_key = owner_key_of(ownerScalar(approver_secret, <contract>)): the same per-contract
// derivation as the owner, so one secret gives one key and the constructor's approver_key != owner_key
// keeps the roles on different secrets. For deploy only the public keys are needed:
//   1. DPO2U_APPROVER_KEYS: JSON {"<Contract>": "<x hex>:<y hex>", ...}, printed on the approver's own
//      machine by scripts/approver-keys.ts. Public keys only; the approver never hands over the secret.
//   2. DPO2U_APPROVER_SECRET: 32-byte hex secret; the key is computed here (testnets, tests).
//   3. Testnets only: derived from the wallet seed with its own label. Mainnet refuses this.
// Refuses a secret equal to the owner secret.

export type KeyPoint = { x: bigint; y: bigint };
/** "<x hex>:<y hex>" for a Jubjub key (public, safe to print and to keep on the server). */
export const formatKey = (k: KeyPoint): string => `${k.x.toString(16).padStart(64, '0')}:${k.y.toString(16).padStart(64, '0')}`;
export function parseKey(s: string): KeyPoint {
  const m = /^([0-9a-fA-F]{1,64}):([0-9a-fA-F]{1,64})$/.exec(s.trim());
  if (!m) throw new Error('A key is "<x hex>:<y hex>" (from scripts/approver-keys.ts)');
  return { x: BigInt('0x' + m[1]), y: BigInt('0x' + m[2]) };
}

/** The approver's public key for one contract's constructor. */
export function approverKey(contractModule: any, contract: string, network: string, ownerSecretBytes: Uint8Array, seedHex?: string): KeyPoint {
  const raw = (process.env.DPO2U_APPROVER_KEYS ?? '').trim();
  if (raw) {
    let keys: Record<string, string>;
    try { keys = JSON.parse(raw); } catch { throw new Error('DPO2U_APPROVER_KEYS must be JSON {"<Contract>": "<x hex>:<y hex>"}'); }
    if (!keys[contract]) throw new Error(`DPO2U_APPROVER_KEYS has no key for ${contract}: run scripts/approver-keys.ts on the approver's machine`);
    return parseKey(keys[contract]);
  }
  if (process.env.DPO2U_APPROVER_COMMIT) throw new Error('DPO2U_APPROVER_COMMIT is the old SHA-256 commitment; set DPO2U_APPROVER_KEYS (scripts/approver-keys.ts) instead');
  return ownerCommit(contractModule, approverSecret(network, ownerSecretBytes, seedHex), contract);
}

export function approverSecret(network: string, ownerSecretBytes: Uint8Array, seedHex?: string): Uint8Array {
  const explicit = (process.env.DPO2U_APPROVER_SECRET ?? '').trim();
  let s: Uint8Array;
  if (explicit) {
    if (!/^[0-9a-fA-F]{64}$/.test(explicit)) throw new Error('DPO2U_APPROVER_SECRET must be 32 bytes of hex');
    s = new Uint8Array(Buffer.from(explicit, 'hex'));
  } else {
    if (network === 'mainnet') throw new Error('Mainnet needs DPO2U_APPROVER_KEYS (public keys) or DPO2U_APPROVER_SECRET (a key apart from DPO2U_OWNER_SECRET)');
    const seed = (seedHex ?? process.env.MIDNIGHT_SEED ?? '').trim();
    if (!/^[0-9a-fA-F]+$/.test(seed)) throw new Error('Set DPO2U_APPROVER_SECRET or MIDNIGHT_SEED to derive the disclosure approver secret');
    s = new Uint8Array(createHash('sha256').update('dpo2u/approver/v1').update(Buffer.from(seed, 'hex')).digest());
  }
  if (Buffer.from(s).equals(Buffer.from(ownerSecretBytes))) throw new Error('DPO2U_APPROVER_SECRET must differ from the owner secret');
  return s;
}

/** Witnesses for the approver's session (approveDisclosure, approveOrder, approveMandate, approveClawback...). */
export function approverWitnesses(secret: Uint8Array, contract: string) {
  return { approver_scalar: (ctx: any) => [ctx.privateState, ownerScalar(secret, contract)] as const };
}

/**
 * The owner value for the constructor, computed with the contract's own pure circuit:
 * owner_key (a Jubjub point) for owner-v3 contracts, owner_commit (32 bytes) for owner-v2.
 */
export function ownerCommit(contractModule: any, secret: Uint8Array, contract?: string): any {
  const key = contractModule?.pureCircuits?.owner_key_of;
  if (typeof key === 'function') return key(ownerScalar(secret, contract ?? ''));
  const f = contractModule?.pureCircuits?.owner_commitment;
  if (typeof f !== 'function') throw new Error('Contract has no owner_commitment or owner_key_of pure circuit; recompile with compact/ from this branch');
  return f(secret);
}

/** Short, non-secret fingerprint of an owner value for logs (hex of a commit, or of a point's coordinates). */
export function ownerFingerprint(v: any): string {
  if (v instanceof Uint8Array) return Buffer.from(v).toString('hex').slice(0, 12);
  if (v && typeof v.x === 'bigint') return `${v.x.toString(16).slice(0, 6)}…${v.y.toString(16).slice(0, 6)}`;
  return String(v).slice(0, 12);
}
