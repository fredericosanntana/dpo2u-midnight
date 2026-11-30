/**
 * LGPD/GDPR controller kit (src/controller-kit). No network, no transactions.
 *
 *   npx tsx scripts/controller-kit.ts generate --controller controller.json --contracts TravelRuleGate,PsavPassport \
 *       --network mainnet --out kits/<institution>-mainnet
 *   npx tsx scripts/controller-kit.ts dpo-keygen --out ~/dpo-kit.key        # on the DPO's machine; prints the public key
 *   npx tsx scripts/controller-kit.ts sign --kit DIR --key ~/dpo-kit.key       # DPO, after reviewing the kit
 *   npx tsx scripts/controller-kit.ts verify --kit DIR --dpo-pub HEX [--network N --contracts A,B]
 *   npx tsx scripts/controller-kit.ts shred --record FILE --transfer-id HEX --party originator --root HEX \
 *       --retain-until UNIX [--holds FILE] [--early-ground unlawful_processing] [--request-id HEX]
 *
 * deploy-v9.ts on mainnet reads DPO2U_CONTROLLER_KIT (kit directory) and DPO2U_DPO_PUBKEY (hex) and runs
 * the same check as `verify --network --contracts`. See docs/CONTROLLER-KIT.md and
 * docs/examples/controller.example.json.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { buildKit, writeKit, dpoKeygen, signKit, verifyKit, checkKitForDeploy, type ControllerConfig } from '../src/controller-kit/kit.js';
import { shredPartyRecord } from '../src/controller-kit/erasure.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { positionals, values: v } = parseArgs({
  allowPositionals: true,
  options: {
    controller: { type: 'string' }, contracts: { type: 'string' }, network: { type: 'string' }, out: { type: 'string' },
    kit: { type: 'string' }, key: { type: 'string' }, 'dpo-pub': { type: 'string' },
    record: { type: 'string' }, 'transfer-id': { type: 'string' }, party: { type: 'string' }, root: { type: 'string' },
    'retain-until': { type: 'string' }, holds: { type: 'string' }, 'early-ground': { type: 'string' }, 'request-id': { type: 'string' },
  },
});
const need = (k: keyof typeof v) => { const x = v[k]; if (typeof x !== 'string' || !x) throw new Error(`--${k} is required`); return x; };
const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
const now = () => Math.floor(Date.now() / 1000);
const commit = () => { try { return execSync('git rev-parse --short HEAD', { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); } catch { return undefined; } };

switch (positionals[0]) {
  case 'generate': {
    const cfg: ControllerConfig = JSON.parse(fs.readFileSync(need('controller'), 'utf8'));
    const k = buildKit(ROOT, cfg, { contracts: list(need('contracts')), network: need('network'), generatedAt: new Date().toISOString(), commit: commit() });
    const h = writeKit(need('out'), k);
    console.log(`kit written to ${v.out} (kit hash ${h}); the DPO reviews it and signs with: controller-kit.ts sign --kit ${v.out} --key <dpo key file>`);
    break;
  }
  case 'dpo-keygen': {
    const pub = dpoKeygen(need('out'));
    console.log(`DPO key written to ${v.out} (mode 600, keep it on the DPO's machine). Public key (DPO2U_DPO_PUBKEY): ${pub}`);
    break;
  }
  case 'sign': {
    const s = signKit(need('kit'), need('key'), new Date().toISOString());
    console.log(`signed kit ${s.kit_hash} with ${s.dpo_pub}`);
    break;
  }
  case 'verify': {
    const k = v.network || v.contracts
      ? checkKitForDeploy(ROOT, need('kit'), need('dpo-pub'), need('network'), list(need('contracts')))
      : verifyKit(need('kit'), need('dpo-pub'));
    console.log(`OK: kit for ${k.controller.name} on ${k.network}, contracts ${k.contracts.map((c) => c.contract).join(', ')}`);
    break;
  }
  case 'shred': {
    const party = need('party');
    if (party !== 'originator' && party !== 'beneficiary') throw new Error('--party must be originator or beneficiary');
    const holds = v.holds ? list(fs.readFileSync(v.holds, 'utf8').replace(/\s+/g, ',')) : [];
    const r = shredPartyRecord(need('record'), {
      transfer_id: need('transfer-id'), party, root: need('root'), now: now(), retain_until: Number(need('retain-until')),
      holds, early_ground: v['early-ground'] as any, request_id: v['request-id'],
    });
    console.log(JSON.stringify(r, null, 2));
    console.log('Record next: DataAuditLog.confirmDeletion and, for a subject request, DataSubjectRights.fulfillRequest (operator transaction).');
    break;
  }
  default:
    console.error('usage: controller-kit.ts generate | dpo-keygen | sign | verify | shred (see the header of this file)');
    process.exit(2);
}
