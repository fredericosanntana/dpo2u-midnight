/**
 * Prints the approver's PUBLIC keys for the four-eyes contracts, to run on the approver's own machine.
 *
 *   DPO2U_APPROVER_SECRET=<64 hex> npx tsx scripts/approver-keys.ts
 *   (or pipe the secret: ... | npx tsx scripts/approver-keys.ts --stdin)
 *
 * Output: one line, DPO2U_APPROVER_KEYS='{"TravelRuleGate":"<x>:<y>",...}'. Only that line goes to
 * the server; the secret never leaves this machine and is never printed. Each key is
 * owner_key_of(ownerScalar(secret, <contract>)), the same derivation the contracts check.
 * Needs build/<Contract> (bash scripts/compile.sh) for the four contracts.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ownerScalar, formatKey } from './owner.js';

export const APPROVER_CONTRACTS = ['TravelRuleGate', 'LegalOrderRegistry', 'MandateRegistry', 'IssuerControls'] as const;
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function main() {
  const raw = process.argv.includes('--stdin') ? fs.readFileSync(0, 'utf8') : (process.env.DPO2U_APPROVER_SECRET ?? '');
  const hex = raw.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error('Approver secret must be 32 bytes of hex (DPO2U_APPROVER_SECRET or --stdin)');
  const secret = new Uint8Array(Buffer.from(hex, 'hex'));
  const keys: Record<string, string> = {};
  for (const c of APPROVER_CONTRACTS) {
    const mod = await import(pathToFileURL(path.join(ROOT, 'build', c, 'contract', 'index.js')).href);
    keys[c] = formatKey(mod.pureCircuits.owner_key_of(ownerScalar(secret, c)));
  }
  console.log(`DPO2U_APPROVER_KEYS='${JSON.stringify(keys)}'`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) main().catch((e) => { console.error(e.message); process.exit(1); });
