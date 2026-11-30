/**
 * Midnight -> Solana relay, network-free part (scripts/lib/solana-verdict.ts): the cross-chain
 * vectors map to the program's fields and encode to fixed-size Anchor instruction data.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { verdictFields, encodeInstruction, anchorDiscriminator, verdictPdaSeeds, SOLANA_VERDICT_LAYOUT } from '../scripts/lib/solana-verdict.js';

const VEC = JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'vectors', 'verdict-v1-crosschain.json'), 'utf8')).vectors as any[];
const by = (n: string) => VEC.find((x) => x.name === n);
const SIZE = 8 + 32 * 8 + 1 + 1 + 1 + 8 + 8;   // discriminator, 8 hashes, verdict/released/reason, block_height, valid_until

describe('solana verdict relay: fields and instruction data', () => {
  it('an anchored verdict maps to the program fields, with the pinned digest', () => {
    const x = by('pass-released-anchored');
    const f = verdictFields(x.verdict);
    assert.equal(f.digest, x.digest);
    assert.equal(f.verdict, 1n); assert.equal(f.released, true); assert.equal(f.reason, 0n);
    assert.equal(f.source_tx, x.verdict.tx); assert.equal(f.block_height, BigInt(x.verdict.block.height));
    const hit = verdictFields(by('fail-4-sanctions-hit-anchored').verdict);
    assert.equal(hit.verdict, 2n); assert.equal(hit.reason, 4n); assert.equal(hit.released, false);
  });

  it('refuses an unanchored verdict, a broken one, and a non-Midnight source', () => {
    assert.throws(() => verdictFields(by('pass-released').verdict), /anchored/);
    const v = by('pass-released-anchored').verdict;
    assert.throws(() => verdictFields({ ...v, verdict: 'FAIL' }), /verdict invalid/);
    assert.throws(() => verdictFields({ ...v, source_chain: 'stellar:testnet' }), /midnight:/);
  });

  it('instruction data: discriminator + fixed-size borsh fields, digest last', () => {
    const x = by('pass-released-anchored');
    const data = encodeInstruction(verdictFields(x.verdict));
    assert.equal(data.length, SIZE);
    assert.deepEqual(data.subarray(0, 8), createHash('sha256').update('global:record_verdict').digest().subarray(0, 8));
    assert.deepEqual(data.subarray(0, 8), anchorDiscriminator(SOLANA_VERDICT_LAYOUT.instruction));
    assert.equal(data.subarray(8, 40).toString('hex'), x.verdict.transfer_id);
    assert.deepEqual([...data.subarray(40, 43)], [1, 1, 0]);
    assert.equal(data.subarray(SIZE - 32).toString('hex'), x.digest);
    // a field without its value, or out of range, is refused
    const f = verdictFields(x.verdict);
    assert.throws(() => encodeInstruction({ ...f, digest: undefined as any }), /digest missing/);
    assert.throws(() => encodeInstruction({ ...f, reason: 300n }), /u8 range/);
  });

  it('every anchored vector encodes; PDA seeds are gate + transfer', () => {
    for (const x of VEC.filter((v) => v.verdict.tx)) assert.equal(encodeInstruction(verdictFields(x.verdict)).length, SIZE, x.name);
    const f = verdictFields(by('pass-released-anchored').verdict);
    const s = verdictPdaSeeds(f);
    assert.equal(s[0].toString(), 'verdict');
    assert.equal(s[1].length, 32); assert.equal(s[2].toString('hex'), f.transfer_id);
  });
});
