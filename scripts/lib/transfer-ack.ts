/**
 * Travel Rule payload acknowledgement (TravelRuleGate v13, PAYLOAD ACKNOWLEDGEMENT): the beneficiary
 * VASP signs, with its Jubjub Schnorr key, ack_message(transfer_id, envelope_hash, originator_root)
 * after checking the payload against the gate roots. The originating VASP passes that signature to
 * releaseTransfer (witness transfer_ack). The key's commitment (ack_key_commitment) is recorded by the
 * PsavPassport issuer (setAckKey) or, for an attested VASP without a passport, by the gate owner
 * (setAttestedVaspAckKey).
 *
 * The acknowledgement is public data (hashes, a public key, a signature): it may travel through the
 * gateway and the agent queue. It holds nothing about the parties.
 */
import { CompactTypeField, CompactTypeVector, jubjubSchnorrSign, jubjubSchnorrVerify, jubjubSchnorrVerifyingKey, sampleJubjubSchnorrSk, type JubjubPoint, type JubjubSchnorrSignature } from '@midnight-ntwrk/compact-runtime';

type GateModule = { pureCircuits: {
  ack_message(transferId: Uint8Array, envelopeHash: Uint8Array, originatorRoot: Uint8Array): bigint[];
  ack_key_commitment(key: JubjubPoint): Uint8Array;
} };
export type TransferAckWitness = { envelope_hash: Uint8Array; key: JubjubPoint; signature: JubjubSchnorrSignature };
export type TransferAckPayload = {
  transfer_id: string; envelope_hash: string; originator_root: string;
  key: { x: string; y: string };
  signature: { announcement: { x: string; y: string }; response: string };
};

const MSG = new CompactTypeVector(4, CompactTypeField);
const HEX64 = /^[0-9a-f]{64}$/;
const DEC = /^\d+$/;
const u8 = (h: string) => new Uint8Array(Buffer.from(h, 'hex'));
const hex = (u: Uint8Array) => Buffer.from(u).toString('hex');

export const newAckKey = () => { const sk = sampleJubjubSchnorrSk(); return { sk, pk: jubjubSchnorrVerifyingKey(sk) }; };
export const ackKeyCommitment = (gate: GateModule, pk: JubjubPoint) => hex(gate.pureCircuits.ack_key_commitment(pk));

/** Beneficiary VASP side: sign after the payload opened against the roots. */
export function signAck(gate: GateModule, sk: bigint, a: { transfer_id: string; envelope_hash: string; originator_root: string }): TransferAckPayload {
  for (const k of ['transfer_id', 'envelope_hash', 'originator_root'] as const) if (!HEX64.test(a[k])) throw new Error(`${k} must be 32 bytes of lowercase hex`);
  const msg = gate.pureCircuits.ack_message(u8(a.transfer_id), u8(a.envelope_hash), u8(a.originator_root));
  const sig = jubjubSchnorrSign(MSG, msg, sk);
  const pk = jubjubSchnorrVerifyingKey(sk);
  return { ...a, key: { x: pk.x.toString(), y: pk.y.toString() },
    signature: { announcement: { x: sig.announcement.x.toString(), y: sig.announcement.y.toString() }, response: sig.response.toString() } };
}

/** Parses the payload (no defaults) into the release witness. */
export function ackWitness(p: any): TransferAckWitness {
  if (!p || !HEX64.test(String(p.envelope_hash)) || !HEX64.test(String(p.transfer_id)) || !HEX64.test(String(p.originator_root))) throw new Error('ack: transfer_id, envelope_hash and originator_root must be 32 bytes of lowercase hex');
  const s = p.signature, k = p.key;
  if (![k?.x, k?.y, s?.announcement?.x, s?.announcement?.y, s?.response].every((x) => DEC.test(String(x)))) throw new Error('ack: key { x, y } and signature { announcement: { x, y }, response } must be decimal strings');
  return { envelope_hash: u8(p.envelope_hash), key: { x: BigInt(k.x), y: BigInt(k.y) },
    signature: { announcement: { x: BigInt(s.announcement.x), y: BigInt(s.announcement.y) }, response: BigInt(s.response) } };
}

/** The same check the circuit does, off chain (before spending DUST on a release that would revert). */
export function verifyAck(gate: GateModule, p: TransferAckPayload, expect: { transfer_id: string; originator_root: string; key_commit: string }): boolean {
  if (p.transfer_id !== expect.transfer_id || p.originator_root !== expect.originator_root.toLowerCase()) return false;
  const w = ackWitness(p);
  if (ackKeyCommitment(gate, w.key) !== expect.key_commit.toLowerCase()) return false;
  return jubjubSchnorrVerify(MSG, gate.pureCircuits.ack_message(u8(p.transfer_id), w.envelope_hash, u8(p.originator_root)), w.key, w.signature);
}
