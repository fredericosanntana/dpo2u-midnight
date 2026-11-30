/**
 * Midnight -> Solana relay (scripts/lib/solana-verdict.ts, scripts/relay-solana.ts): the anchored
 * cross-chain vectors map to the program's VerdictArgs and encode to 254 bytes of Anchor
 * instruction data; party roots never reach Solana.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { PublicKey, SystemProgram } from '@solana/web3.js';
import { verdictFields, encodeInstruction, anchorDiscriminator, verdictPdaSeeds, midnightTxHash, paymentRefOf, SOLANA_VERDICT_LAYOUT, SOLANA_VERDICT_PROGRAM_ID_DEVNET } from '../scripts/lib/solana-verdict.js';
import { buildInstruction, codeVersionFromDeployments } from '../scripts/relay-solana.js';

const VEC = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'vectors', 'verdict-v1-crosschain.json'), 'utf8')).vectors as any[];
const by = (n: string) => VEC.find((x) => x.name === n);
const OPTS = { code_version: 'v12' };
const SIZE = 254;
// offsets in the instruction data
const O = { network: 8, code_version: 9, source_contract: 11, transfer_id: 43, verdict: 75, released: 76, reason: 77, policy_hash: 78,
  list_root: 110, valid_until: 142, tx: 150, block: 182, digest: 190, payment_ref: 222 };

describe('solana verdict relay: args and instruction data', () => {
  it('an anchored verdict maps to VerdictArgs, with the pinned digest and no party roots', () => {
    const x = by('pass-released-anchored');
    const f = verdictFields(x.verdict, OPTS);
    assert.equal(f.digest, x.digest);
    assert.equal(f.network, 0n); assert.equal(f.code_version, 12n);
    assert.equal(f.verdict, 1n); assert.equal(f.released, true); assert.equal(f.reason, 0n);
    assert.equal(f.midnight_tx_hash, x.verdict.tx); assert.equal(f.midnight_block, BigInt(x.verdict.block.height));
    assert.equal(f.payment_ref, '0'.repeat(64));
    assert.deepEqual(Object.keys(f).sort(), SOLANA_VERDICT_LAYOUT.fields.map(([n]) => n).sort());
    for (const root of [x.verdict.originator_root, x.verdict.beneficiary_root]) assert.ok(!Object.values(f).includes(root));
    const hit = verdictFields(by('fail-4-sanctions-hit-anchored').verdict, OPTS);
    assert.equal(hit.verdict, 2n); assert.equal(hit.reason, 4n); assert.equal(hit.released, false);
  });

  it('refuses unanchored, broken, non-Midnight, unknown-network and pre-v12 verdicts', () => {
    assert.throws(() => verdictFields(by('pass-released').verdict, OPTS), /anchored/);
    const v = by('pass-released-anchored').verdict;
    assert.throws(() => verdictFields({ ...v, verdict: 'FAIL' }, OPTS), /verdict invalid/);
    assert.throws(() => verdictFields({ ...v, source_chain: 'stellar:testnet' }, OPTS), /midnight:/);
    assert.throws(() => verdictFields({ ...v, source_chain: 'midnight:devnet' }, OPTS), /preview, midnight:preprod/);
    assert.throws(() => verdictFields(v, { code_version: 'v11' }), /v12 or later/);
    assert.throws(() => verdictFields(v, { code_version: 'x' }), /look like v12/);
    assert.throws(() => verdictFields(v, { ...OPTS, payment_ref: 'zz' }), /payment_ref/);
    assert.equal(verdictFields({ ...v, source_chain: 'midnight:mainnet' }, OPTS).network, 2n);
  });

  it('payment_ref hashes the base58 signature string, not its decoded bytes (gateway rule)', () => {
    const sig = '5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW';
    assert.equal(paymentRefOf(sig), createHash('sha256').update(Buffer.from(sig, 'utf8')).digest('hex'));
  });

  it('tx: a 33-byte Midnight tx id drops its 00 tag; anything else is refused', () => {
    const h = 'ab'.repeat(32);
    assert.equal(midnightTxHash(h), h);
    assert.equal(midnightTxHash('00' + h), h);
    assert.throws(() => midnightTxHash('01' + h), /32-byte/);
    assert.throws(() => midnightTxHash('ab'), /32-byte/);
  });

  it('instruction data: discriminator + borsh VerdictArgs in the program order, 254 bytes', () => {
    const x = by('pass-released-anchored');
    const pay = paymentRefOf('x402-signature-example');
    const f = verdictFields(x.verdict, { ...OPTS, payment_ref: pay });
    const d = encodeInstruction(f);
    assert.equal(d.length, SIZE);
    assert.deepEqual(d.subarray(0, 8), createHash('sha256').update('global:record_verdict').digest().subarray(0, 8));
    assert.deepEqual(d.subarray(0, 8), anchorDiscriminator(SOLANA_VERDICT_LAYOUT.instruction));
    assert.equal(d[O.network], 0);
    assert.equal(d.readUInt16LE(O.code_version), 12);
    assert.equal(d.subarray(O.source_contract, O.transfer_id).toString('hex'), x.verdict.source_contract);
    assert.equal(d.subarray(O.transfer_id, O.verdict).toString('hex'), x.verdict.transfer_id);
    assert.deepEqual([...d.subarray(O.verdict, O.policy_hash)], [1, 1, 0]);
    assert.equal(d.subarray(O.policy_hash, O.list_root).toString('hex'), x.verdict.policy_hash);
    assert.equal(d.subarray(O.list_root, O.valid_until).toString('hex'), x.verdict.sanctions.list_root);
    assert.equal(d.readBigInt64LE(O.valid_until), BigInt(x.verdict.sanctions.valid_until));
    assert.equal(d.subarray(O.tx, O.block).toString('hex'), x.verdict.tx);
    assert.equal(d.readBigUInt64LE(O.block), BigInt(x.verdict.block.height));
    assert.equal(d.subarray(O.digest, O.payment_ref).toString('hex'), x.digest);
    assert.equal(d.subarray(O.payment_ref).toString('hex'), pay);
    for (const root of [x.verdict.originator_root, x.verdict.beneficiary_root]) assert.ok(!d.toString('hex').includes(root));
    assert.throws(() => encodeInstruction({ ...f, digest: undefined as any }), /digest missing/);
    assert.throws(() => encodeInstruction({ ...f, reason: 300n }), /u8 range/);
    assert.throws(() => encodeInstruction({ ...f, code_version: 70000n }), /u16 range/);
    assert.throws(() => encodeInstruction({ ...f, midnight_block: -1n }), /u64 range/);
  });

  it('every anchored Midnight vector encodes; no-sanctions verdicts carry zero list root', () => {
    for (const x of VEC.filter((v) => v.verdict.tx && v.verdict.source_chain !== 'midnight:simulator'))
      assert.equal(encodeInstruction(verdictFields(x.verdict, OPTS)).length, SIZE, x.name);
    const ns = verdictFields(by('pass-released-anchored-no-sanctions').verdict, OPTS);
    assert.equal(ns.sanctions_list_root, '0'.repeat(64)); assert.equal(ns.sanctions_valid_until, 0n);
  });

  it('accounts: payer, config PDA, verdict PDA (gate + transfer), system program, extra relayers', () => {
    const f = verdictFields(by('pass-released-anchored').verdict, OPTS);
    const s = verdictPdaSeeds(f);
    assert.equal(s[0].toString(), 'verdict'); assert.equal(s[1].toString('hex'), f.source_contract); assert.equal(s[2].toString('hex'), f.transfer_id);
    const program = new PublicKey(SOLANA_VERDICT_PROGRAM_ID_DEVNET);
    const payer = PublicKey.unique(), extra = PublicKey.unique();
    const { ix, config, verdict } = buildInstruction(f, program, payer, [extra]);
    assert.equal(config.toBase58(), PublicKey.findProgramAddressSync([Buffer.from('config')], program)[0].toBase58());
    assert.equal(verdict.toBase58(), PublicKey.findProgramAddressSync(s, program)[0].toBase58());
    assert.deepEqual(ix.keys.map((k) => [k.pubkey.toBase58(), k.isSigner, k.isWritable]), [
      [payer.toBase58(), true, true], [config.toBase58(), false, true], [verdict.toBase58(), false, true],
      [SystemProgram.programId.toBase58(), false, false], [extra.toBase58(), true, false],
    ]);
    assert.equal(ix.programId.toBase58(), SOLANA_VERDICT_PROGRAM_ID_DEVNET);
    assert.equal(ix.data.length, SIZE);
  });

  it('code version comes from the deployment file when the gate is listed there', () => {
    const d = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'deployment-preview-v9.json'), 'utf8'));
    const v = by('pass-released-anchored').verdict;
    const cur = d.contracts.TravelRuleGate;
    assert.equal(codeVersionFromDeployments({ ...v, source_contract: cur.contractAddress }), cur.codeVersion);
    assert.equal(codeVersionFromDeployments(v), null);
  });
});
