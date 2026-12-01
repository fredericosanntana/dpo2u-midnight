/**
 * The owner value is per contract: owner-v2 contracts hash ["dpo2u/owner/v1", <contract>, secret],
 * owner-v3 contracts keep a Jubjub key from a per-contract scalar. Either way the same
 * owner secret gives a different owner value in every contract; and scripts/owner.ts never derives
 * the owner secret from the wallet seed on mainnet.
 */
import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ownerSecret, ownerCommit, ownerScalar, ownerScheme } from '../scripts/owner.js';
import { b32 } from './helpers.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NAMES = fs.readdirSync(path.join(ROOT, 'compact')).filter((f) => f.endsWith('.compact')).map((f) => f.replace(/\.compact$/, '')).sort();
const hex = (u: Uint8Array) => Buffer.from(u).toString('hex');
/** Comparable form of an owner value: hex of a commitment, or the coordinates of a Jubjub key. */
const fp = (v: any): string => (v instanceof Uint8Array ? hex(v) : `${v.x}:${v.y}`);

describe('owner value: one per contract', () => {
  it('covers every contract in compact/, and the same secret gives a different owner value in each', async () => {
    assert.ok(NAMES.length >= 17, `only ${NAMES.length} contracts found in compact/`);
    const secret = b32('the-same-secret-everywhere');
    const values = new Map<string, string>();
    for (const n of NAMES) {
      const mod = await import(`../build/${n}/contract/index.js`);
      values.set(n, fp(ownerCommit(mod, secret, n)));
    }
    assert.equal(new Set(values.values()).size, NAMES.length, 'two contracts share an owner value');
  });

  it('two owner-v2 contracts with the same secret differ, and neither is the bare hash of the secret', async () => {
    const secret = b32('the-same-secret-everywhere');
    const a = await import('../build/IdentityCredentialRegistry/contract/index.js');
    const b = await import('../build/PsavPassport/contract/index.js');
    assert.notEqual(hex(a.pureCircuits.owner_commitment(secret)), hex(b.pureCircuits.owner_commitment(secret)));
    const p = await import('../build/PsavPassport/contract/index.js');
    // sponsor_commitment (bare-hash era) must not collide with the owner commit of the same secret
    assert.notEqual(hex(p.pureCircuits.sponsor_commitment(secret)), hex(p.pureCircuits.owner_commitment(secret)));
  });

  it('owner-v3 contracts keep a Jubjub key from a per-contract scalar; the scheme is read from compact/', async () => {
    assert.equal(ownerScheme('AgentRegistry'), 'owner-v3');
    assert.equal(ownerScheme('TravelRuleGate'), 'owner-v3');
    assert.equal(ownerScheme('PsavPassport'), 'owner-v2');
    const secret = b32('the-same-secret-everywhere');
    assert.notEqual(ownerScalar(secret, 'AgentRegistry'), ownerScalar(secret, 'ConsentRegistry'));
    assert.throws(() => ownerScalar(secret, ''), /contract name/);
    const mod = await import('../build/AgentRegistry/contract/index.js');
    const key = ownerCommit(mod, secret, 'AgentRegistry');
    assert.equal(typeof key.x, 'bigint');
    assert.throws(() => ownerCommit(mod, secret), /contract name/, 'an owner-v3 key needs the contract name');
  });
});

describe('scripts/owner.ts: owner secret source', () => {
  const SEED = 'ab'.repeat(32);
  const withEnv = <T>(env: Record<string, string | undefined>, f: () => T): T => {
    const old: Record<string, string | undefined> = {};
    for (const k of Object.keys(env)) { old[k] = process.env[k]; if (env[k] === undefined) delete process.env[k]; else process.env[k] = env[k]; }
    try { return f(); } finally { for (const k of Object.keys(old)) { if (old[k] === undefined) delete process.env[k]; else process.env[k] = old[k]; } }
  };

  it('mainnet refuses to derive the owner secret from the wallet seed', () => {
    withEnv({ DPO2U_OWNER_SECRET: undefined, MIDNIGHT_NETWORK: undefined }, () => {
      assert.throws(() => ownerSecret(SEED, 'mainnet'), /Mainnet needs DPO2U_OWNER_SECRET/);
    });
    withEnv({ DPO2U_OWNER_SECRET: undefined, MIDNIGHT_NETWORK: 'mainnet' }, () => {
      assert.throws(() => ownerSecret(SEED), /Mainnet needs DPO2U_OWNER_SECRET/, 'the default network comes from MIDNIGHT_NETWORK');
    });
  });

  it('mainnet takes DPO2U_OWNER_SECRET; testnets may derive from the seed', () => {
    const explicit = '11'.repeat(32);
    withEnv({ DPO2U_OWNER_SECRET: explicit }, () => assert.equal(hex(ownerSecret(SEED, 'mainnet')), explicit));
    withEnv({ DPO2U_OWNER_SECRET: undefined }, () => {
      const a = ownerSecret(SEED, 'preprod');
      assert.equal(a.length, 32);
      assert.deepEqual(ownerSecret(SEED, 'preview'), a);
    });
    withEnv({ DPO2U_OWNER_SECRET: 'xyz' }, () => assert.throws(() => ownerSecret(SEED, 'mainnet'), /32 bytes of hex/));
  });
});
