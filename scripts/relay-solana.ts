/**
 * Relays one Midnight TravelRuleGate verdict to the DPO2U verdict program on Solana.
 *
 *   npx tsx scripts/export-verdict.ts --transfer <id> --tx <txId> > verdict.json
 *   npx tsx scripts/relay-solana.ts --verdict verdict.json --plan
 *
 * Input: the output of export-verdict.ts (or a file holding { verdict } / the verdict itself); it
 * must be anchored (--tx). --plan prints the fields, the instruction data (hex), its size and the
 * verdict account seeds, with no network. Sending (devnet) is added once the dpo2u-solana program
 * ID, instruction and accounts are fixed (scripts/lib/solana-verdict.ts holds the layout).
 */
import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { verdictFields, encodeInstruction, verdictPdaSeeds, SOLANA_VERDICT_LAYOUT } from './lib/solana-verdict.js';

const { values } = parseArgs({ options: { verdict: { type: 'string' }, plan: { type: 'boolean', default: false } } });
const readAll = () => new Promise<string>((r) => { let s = ''; process.stdin.on('data', (d) => (s += d)); process.stdin.on('end', () => r(s)); });

async function main() {
  if (!values.verdict) throw new Error('--verdict <file|-> is required (output of export-verdict.ts --tx)');
  const raw = values.verdict === '-' ? await readAll() : fs.readFileSync(values.verdict, 'utf8');
  const j = JSON.parse(raw);
  const v = j.verdict ?? j;
  const f = verdictFields(v);
  if (j.digest && j.digest !== f.digest) throw new Error(`digest in the file (${j.digest}) differs from the verdict's canonical digest (${f.digest})`);
  const data = encodeInstruction(f);
  const out = { instruction: SOLANA_VERDICT_LAYOUT.instruction, fields: Object.fromEntries(Object.entries(f).map(([k, x]) => [k, typeof x === 'bigint' ? x.toString() : x])),
    data_hex: data.toString('hex'), data_bytes: data.length, verdict_account_seeds: verdictPdaSeeds(f).map((s) => s.toString('hex')) };
  if (!values.plan) throw new Error('sending is not wired yet: waiting for the dpo2u-solana program ID and accounts; use --plan');
  console.log(JSON.stringify(out, null, 2));
}
main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
