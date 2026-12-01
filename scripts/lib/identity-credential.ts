/**
 * scripts/lib/identity-credential.ts: the network-free side of compact/IdentityCredentialRegistry.compact
 * (PRD item 2): issuer-side credential building, the issuer's revocation tree, and the holder's
 * witnesses. Shared with test/identity-credential.test.ts.
 *
 * The issuer keeps, per credential, only what it needs to revoke it (the bound leaf). The holder keeps
 * its credential (claims, salt, issuer id, expiry) and holder secret; nobody else needs them.
 * Raw attributes (birth date, document number, name) stay in the issuer's KYC file and are never
 * part of the credential: the issuer derives the claims vector from them.
 */
import { randomBytes } from 'node:crypto';
import { CompactTypeBytes, CompactTypeVector, persistentHash, type WitnessContext } from '@midnight-ntwrk/compact-runtime';
import type { Ledger, Witnesses } from '../../build/IdentityCredentialRegistry/contract/index.js';
import { SanctionsTree, type SanctionsPath } from './sanctions-list.js';
import { ownerScalar } from '../owner.js';

const CONTRACT = 'IdentityCredentialRegistry';

/**
 * An accredited issuer's scalar: the owner derivation under its own label, so the same secret never
 * gives the issuer and the owner the same key. The issuer computes it on its own machine; only
 * issuerKey(...) (a public point) goes to the owner for accreditIssuer.
 */
export const issuerScalar = (secret: Uint8Array): bigint => ownerScalar(secret, `${CONTRACT}/issuer`);
export const issuerKey = (pure: { owner_key_of(s: bigint): { x: bigint; y: bigint } }, secret: Uint8Array) => pure.owner_key_of(issuerScalar(secret));

export type Claims = { kyc_level: bigint; adult: bigint; investor_class: bigint; residence: bigint };
export type Credential = { claims: Claims; claims_salt: Uint8Array; issuer_id: Uint8Array; expires_at: bigint };
export const PREDICATES = { kyc_level_at_least: 1n, adult: 2n, investor_class_at_least: 3n, resident_in: 4n, not_resident_in: 5n } as const;

type Pure = {
  claims_commitment(c: Claims, salt: Uint8Array): Uint8Array;
  holder_commitment(secret: Uint8Array): Uint8Array;
  credential_leaf(cc: Uint8Array, hc: Uint8Array, expires_at: bigint): Uint8Array;
  bound_leaf(issuer_id: Uint8Array, leaf: Uint8Array): Uint8Array;
};

export const hex = (u: Uint8Array) => Buffer.from(u).toString('hex');

/** Checks a claims vector before issuance (the circuit trusts the issuer for these values). */
export function checkClaims(c: Claims): string[] {
  const e: string[] = [];
  if (c.kyc_level < 0n || c.kyc_level > 3n) e.push('kyc_level must be 0..3');
  if (c.adult !== 0n && c.adult !== 1n) e.push('adult must be 0 or 1');
  if (c.investor_class < 0n || c.investor_class > 2n) e.push('investor_class must be 0..2');
  if (c.residence < 1n || c.residence > 999n) e.push('residence must be an ISO 3166-1 numeric code');
  return e;
}

/**
 * Issuer side: the credential for one holder and the leaf to insert (issueCredential). The holder
 * sends only holder_commitment(its secret); the claims salt is drawn here and handed to the holder
 * with the credential. The issuer keeps `bound` to revoke later.
 */
export function makeCredential(pure: Pure, o: { claims: Claims; issuer_id: Uint8Array; expires_at: bigint; holder_commit: Uint8Array; salt?: Uint8Array }) {
  const errs = checkClaims(o.claims);
  if (errs.length) throw new Error('claims: ' + errs.join('; '));
  const claims_salt = o.salt ?? new Uint8Array(randomBytes(32));
  const leaf = pure.credential_leaf(pure.claims_commitment(o.claims, claims_salt), o.holder_commit, o.expires_at);
  const credential: Credential = { claims: o.claims, claims_salt, issuer_id: o.issuer_id, expires_at: o.expires_at };
  return { credential, leaf, bound: pure.bound_leaf(o.issuer_id, leaf) };
}

// ── revocation tree (indexed tree over revocation keys, same hashing as the sanctions tree) ──

const B32 = new CompactTypeBytes(32);
const V2 = new CompactTypeVector(2, B32);
const tag = (s: string) => { const b = new Uint8Array(32); b.set(Buffer.from(s, 'utf8')); return b; };
const REVOKE_TAG = tag('dpo2u/credential-revoke/v1');
/** The 32-byte digest whose first 16 bytes are IdentityCredentialRegistry.revocation_key(bound). */
export const revocationDigest = (bound: Uint8Array): string => hex(persistentHash(V2, [REVOKE_TAG, bound]));

/** The issuer's revocation list. Its root goes on chain (setRevocationRoot); the list is published so holders can build paths. */
export class RevocationTree {
  readonly tree: SanctionsTree;
  constructor(readonly revoked: Uint8Array[] = []) { this.tree = new SanctionsTree(revoked.map(revocationDigest)); }
  get root(): Uint8Array { return this.tree.rootBytes; }
  path(key: bigint): SanctionsPath { return this.tree.path(key); }
  with(bound: Uint8Array): RevocationTree { return new RevocationTree([...this.revoked, bound]); }
}

// ── holder witnesses ──

export type CredPS = {
  ownerSecret?: Uint8Array;
  issuerSecret?: Uint8Array;
  holderSecret?: Uint8Array;
  credential?: Credential;
  /** The revocation list of the credential's issuer, as published (path for any key). */
  revocation?: RevocationTree;
};

type Ctx = WitnessContext<Ledger, CredPS>;
const need = <T>(v: T | undefined, what: string): T => { if (v === undefined) throw new Error(`${what} is not held by this party`); return v; };

export function credentialWitnesses(): Witnesses<CredPS> {
  return {
    owner_scalar: (c: Ctx) => [c.privateState, ownerScalar(need(c.privateState.ownerSecret, 'owner secret'), CONTRACT)],
    issuer_scalar: (c: Ctx) => [c.privateState, issuerScalar(need(c.privateState.issuerSecret, 'issuer secret'))],
    holder_secret: (c: Ctx) => [c.privateState, need(c.privateState.holderSecret, 'holder secret')],
    credential: (c: Ctx) => [c.privateState, need(c.privateState.credential, 'credential')],
    // From the PUBLIC tree; the contract binds the path to the bound leaf.
    credential_path: (c: Ctx, bound: Uint8Array) => {
      const p = c.ledger.credentials.findPathForLeaf(bound);
      if (!p) throw new Error('credential not in the tree');
      return [c.privateState, p];
    },
    revocation_path: (c: Ctx, key: bigint) => [c.privateState, need(c.privateState.revocation, 'issuer revocation list').path(key)],
  } as Witnesses<CredPS>;
}

/** A recent public time for proveClaim / bindAgent: now, rounded down to the minute (the circuit accepts up to an hour old). */
export const proofTime = (nowSeconds = Math.floor(Date.now() / 1000)) => BigInt(nowSeconds - (nowSeconds % 60));
