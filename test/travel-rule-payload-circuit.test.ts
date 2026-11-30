/**
 * The TypeScript commitments in src/travel-rule/payload.ts must equal TravelRuleGate's pure circuits
 * (field_blinding, field_commit_blinded, root_of), or a receiving VASP would reject honest payloads.
 * Needs build/ (npm run compile).
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { pureCircuits } from '../build/TravelRuleGate/contract/index.js';
import { fieldBlinding, fieldCommitBlinded, rootOf, FIELD_LABELS } from '../src/travel-rule/payload.js';

const r = () => new Uint8Array(randomBytes(32));
const hex = (u: Uint8Array) => Buffer.from(u).toString('hex');

describe('travel rule payload commitments = TravelRuleGate pure circuits', () => {
  it('field_blinding, field_commit_blinded, root_of agree on random inputs', () => {
    for (let i = 0; i < 5; i++) {
      const salt = r(), v = r();
      for (const label of Object.values(FIELD_LABELS)) {
        const b = pureCircuits.field_blinding(salt, label);
        assert.equal(fieldBlinding(hex(salt), label), hex(b));
        assert.equal(fieldCommitBlinded(hex(v), hex(b)), hex(pureCircuits.field_commit_blinded(v, b)));
      }
      const cs = [r(), r(), r(), r()];
      assert.equal(rootOf(cs.map(hex)), hex(pureCircuits.root_of(cs[0], cs[1], cs[2], cs[3])));
    }
  });
});
