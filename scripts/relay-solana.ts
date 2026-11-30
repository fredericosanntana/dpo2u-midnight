/**
 * Relays one Midnight TravelRuleGate verdict to the DPO2U verdict program on Solana (devnet).
 *
 *   MIDNIGHT_NETWORK=preview npx tsx scripts/export-verdict.ts --transfer <id> --tx <txId> > verdict.json
 *   npx tsx scripts/relay-solana.ts --verdict verdict.json --plan
 *   SOLANA_RELAYER_KEYPAIR=/path/relayer.json npx tsx scripts/relay-solana.ts --verdict verdict.json
 *
 * Input: the output of export-verdict.ts (or a file holding { verdict } / the verdict itself); it
 * must be anchored (--tx). The gate's code version (v12 or later) comes from --code-version, or
 * from deployment-<net>-v9.json when the verdict's gate is listed there.
 *
 * --plan prints the instruction (args, data hex, size, accounts) with no network and no key.
 * Without --plan it simulates, sends record_verdict, waits for confirmation and reads the verdict
 * account back. A transaction: the operator runs it, not CI.
 *
 * Env: SOLANA_RELAYER_KEYPAIR (keypair JSON, the payer and relayer), SOLANA_RELAYER_KEYPAIRS_EXTRA
 * (comma-separated, more relayers for a quorum above 1), SOLANA_RPC_URL (default devnet),
 * SOLANA_VERDICT_PROGRAM_ID (default the provisional devnet program).
 * Party roots never leave this process: they are not args, not printed, not logged.
 */
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { Connection, Keypair, PublicKey, SystemProgram, Transaction, TransactionInstruction, sendAndConfirmTransaction } from '@solana/web3.js';
import { verdictFields, encodeInstruction, verdictPdaSeeds, CONFIG_SEEDS, paymentRefOf, SOLANA_VERDICT_LAYOUT, SOLANA_VERDICT_PROGRAM_ID_DEVNET, type Fields } from './lib/solana-verdict.js';
import { verdictDigest, type Verdict } from './lib/verdict.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { values } = parseArgs({ options: {
  verdict: { type: 'string' }, 'code-version': { type: 'string' },
  'payment-ref': { type: 'string' }, 'payment-signature': { type: 'string' },
  plan: { type: 'boolean', default: false },
} });
const readAll = () => new Promise<string>((r) => { let s = ''; process.stdin.on('data', (d) => (s += d)); process.stdin.on('end', () => r(s)); });
const DEVNET = 'https://api.devnet.solana.com';

/** The gate's codeVersion from the deployment file of its network, current or previous entry. */
export function codeVersionFromDeployments(v: Verdict, root = ROOT): string | null {
  const net = v.source_chain.replace(/^midnight:/, '');
  const f = path.join(root, `deployment-${net}-v9.json`);
  if (!fs.existsSync(f)) return null;
  const d = JSON.parse(fs.readFileSync(f, 'utf8'));
  const addr = v.source_contract.toLowerCase().replace(/^0x/, '');
  for (const e of [d.contracts?.TravelRuleGate, d.previous?.TravelRuleGate]) if (e?.contractAddress?.toLowerCase() === addr) return e.codeVersion ?? null;
  return null;
}

const loadKeypair = (p: string) => Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));

export function buildInstruction(f: Fields, programId: PublicKey, payer: PublicKey, extra: PublicKey[] = []) {
  const [config] = PublicKey.findProgramAddressSync(CONFIG_SEEDS, programId);
  const [verdict] = PublicKey.findProgramAddressSync(verdictPdaSeeds(f), programId);
  const keys = [
    { pubkey: payer, isSigner: true, isWritable: true },
    { pubkey: config, isSigner: false, isWritable: true },
    { pubkey: verdict, isSigner: false, isWritable: true },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ...extra.map((pubkey) => ({ pubkey, isSigner: true, isWritable: false })),
  ];
  return { ix: new TransactionInstruction({ programId, keys, data: encodeInstruction(f) }), config, verdict };
}

async function main() {
  if (!values.verdict) throw new Error('--verdict <file|-> is required (output of export-verdict.ts --tx)');
  const raw = values.verdict === '-' ? await readAll() : fs.readFileSync(values.verdict, 'utf8');
  const j = JSON.parse(raw);
  const v: Verdict = j.verdict ?? j;
  if (j.digest && j.digest !== verdictDigest(v)) throw new Error(`digest in the file (${j.digest}) differs from the verdict's canonical digest`);
  const code_version = values['code-version'] ?? codeVersionFromDeployments(v);
  if (!code_version) throw new Error(`gate ${v.source_contract} is not in deployment-<net>-v9.json: pass --code-version v12`);
  if (values['payment-ref'] && values['payment-signature']) throw new Error('pass --payment-ref or --payment-signature, not both');
  const payment_ref = values['payment-ref'] ?? (values['payment-signature'] ? paymentRefOf(values['payment-signature']) : null);
  const f = verdictFields(v, { code_version, payment_ref });

  const programId = new PublicKey(process.env.SOLANA_VERDICT_PROGRAM_ID ?? SOLANA_VERDICT_PROGRAM_ID_DEVNET);
  const rpc = process.env.SOLANA_RPC_URL ?? DEVNET;
  if (/mainnet/i.test(rpc)) throw new Error('the verdict program is on devnet only for now; SOLANA_RPC_URL points at mainnet');
  const extra = (process.env.SOLANA_RELAYER_KEYPAIRS_EXTRA ?? '').split(',').filter(Boolean).map(loadKeypair);
  const payerKp = values.plan ? null : (process.env.SOLANA_RELAYER_KEYPAIR ? loadKeypair(process.env.SOLANA_RELAYER_KEYPAIR) : null);
  if (!values.plan && !payerKp) throw new Error('SOLANA_RELAYER_KEYPAIR is required to send (or use --plan)');
  const payer = payerKp?.publicKey ?? (process.env.SOLANA_RELAYER_PUBKEY ? new PublicKey(process.env.SOLANA_RELAYER_PUBKEY) : PublicKey.default);
  const { ix, config, verdict } = buildInstruction(f, programId, payer, extra.map((k) => k.publicKey));

  const plan = {
    instruction: SOLANA_VERDICT_LAYOUT.instruction, program: programId.toBase58(), rpc,
    args: Object.fromEntries(Object.entries(f).map(([k, x]) => [k, typeof x === 'bigint' ? x.toString() : x])),
    data_hex: ix.data.toString('hex'), data_bytes: ix.data.length,
    accounts: { payer: payer.toBase58(), config: config.toBase58(), verdict: verdict.toBase58(), system_program: SystemProgram.programId.toBase58(), extra_relayers: extra.map((k) => k.publicKey.toBase58()) },
  };
  if (values.plan) { console.log(JSON.stringify({ plan }, null, 2)); return; }

  const conn = new Connection(rpc, 'confirmed');
  const existing = await conn.getAccountInfo(verdict);
  if (existing) { console.log(JSON.stringify({ already_recorded: true, verdict_account: verdict.toBase58() }, null, 2)); return; }
  const tx = new Transaction().add(ix);
  const sim = await conn.simulateTransaction(tx, [payerKp!, ...extra]);
  if (sim.value.err) throw new Error(`simulation failed: ${JSON.stringify(sim.value.err)}\n${(sim.value.logs ?? []).join('\n')}`);
  const signature = await sendAndConfirmTransaction(conn, new Transaction().add(ix), [payerKp!, ...extra], { commitment: 'confirmed' });
  const acct = await conn.getAccountInfo(verdict);
  if (!acct) throw new Error(`sent ${signature} but the verdict account ${verdict.toBase58()} is missing`);
  console.log(JSON.stringify({ signature, verdict_account: verdict.toBase58(), account_bytes: acct.data.length, digest: f.digest }, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
