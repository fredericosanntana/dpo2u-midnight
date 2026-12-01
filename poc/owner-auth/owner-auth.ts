/**
 * Off-chain helpers for the owner-check proof of concept (poc/owner-auth).
 * Variant C needs one scalar per contract: derive it from the master owner secret, so the same
 * secret never gives the same public key in two contracts.
 */
import { createHash } from 'node:crypto';

/** Per-contract scalar for variant C: SHA-256(tag | contract | secret), truncated to 248 bits so it is below the Jubjub scalar order. */
export function ownerScalar(secret: Uint8Array, contract: string): bigint {
  const h = createHash('sha256').update('dpo2u/owner-scalar/v1').update('\0').update(contract).update('\0').update(secret).digest();
  return BigInt('0x' + h.subarray(0, 31).toString('hex'));
}
