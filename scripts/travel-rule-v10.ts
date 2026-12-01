/**
 * Operate the TravelRuleGate v10 on a network (preview | preprod | mainnet), with its on-chain
 * calls to PsavPassport and ComplianceRegistry wired through midnight-js-contracts 5.
 *
 *   MIDNIGHT_NETWORK=preview npx tsx scripts/travel-rule-v10.ts <command> [options] [--plan]
 *
 * Commands (addresses from deployment-<net>-v9.json, gate must be codeVersion v13):
 *   attest-self     ComplianceRegistry.attestCompliance for TRAVEL_RULE_SELF_COMPANY_ID
 *                   --score N (private) --threshold N --context LABEL --evidence HEX|LABEL
 *   issue-passport  PsavPassport.issuePassport, tier 0 (machine-only), one machine rule PASS
 *                   --passport-id ID (= the counterparty vasp_id) [--pack LABEL --pack-version V]
 *                   or --from-queue FILE|- --passport-witness FILE(600): the gateway's queued passport plus its
 *                   private preimages; every derived field is recomputed and must match (scripts/lib/passport-queue.ts)
 *   register-provider  registerSanctionsProvider --provider-id ID --provider-key FILE ({x, y} decimal; re-registering rotates)
 *   revoke-provider    revokeSanctionsProvider --provider-id ID
 *   supersede-lists    setSanctionsMinIssuedAt --provider-id ID --min-issued-at UNIX (forward only: the provider's
 *                      snapshots issued before it are refused by evaluate and their PASS verdicts by release)
 *   evaluate        evaluateTransfer --transfer ID --policy HEX|LABEL --witness-file FILE(600) --sanctions-list FILE|-
 *                   --sanctions-entries FILE (the signed snapshot's keyed entries, one per line; must produce its list_root)
 *                   --sanctions-pepper FILE (the snapshot's secret pepper, hex; no access for "other"; must open pepper_commit)
 *                   (signed list payload, docs/TRAVEL-RULE-DISCLOSURE.md; '-' reads it from stdin)
 *   passport-ack-key   PsavPassport.setAckKey --passport-id ID --key-commit HEX (issuer records the VASP's
 *                      Travel Rule acknowledgement key commitment; scripts/travel-rule-payload.ts ack-keygen)
 *   attest-ack-key     setAttestedVaspAckKey --vasp-id ID --key-commit HEX (owner vouches for an attested VASP without passport)
 *   release         releaseTransfer --transfer ID --ack FILE (the beneficiary VASP's ACCEPTED receipt, or its
 *                   "ack" object, from scripts/travel-rule-payload.ts open --ack-key; public data)
 *   grant           grantDisclosure --grant ID --transfer ID --supervisor ID --scope N --ttl SEC --purpose HEX|LABEL
 *   approve         approveDisclosure --grant ID   (approver key: DPO2U_APPROVER_SECRET on testnets,
 *                   --approver-secret-stdin on mainnet; never the owner secret)
 *                   --as-owner tries with the OWNER secret, to show it is refused (never succeeds)
 *   revoke          revokeDisclosure --grant ID
 *   status          ledger read: transfer status / grant activity  [--transfer ID] [--grant ID]
 *
 * --institution ID selects that institution's own gate (deploy-v9.ts --institution); PsavPassport and
 *   ComplianceRegistry stay the shared ones.
 * --deployment FILE reads the addresses from FILE instead of deployment-<net>-v9.json.
 * --plan prints what would run (contract, circuit, key, cross-contract call, ZK sources, args) and
 * touches no wallet and no network. Output: one JSON line on stdout; a reverted circuit prints
 * { ok: false, error } and exits 2. The owner secret comes from scripts/owner.ts (DPO2U_OWNER_SECRET
 * or derived from the seed on testnets); mainnet keeps the guard of scripts/lib/midnight-v9.ts.
 * Witness files hold hashes and salts only (format: scripts/lib/travel-rule-v10.ts TransferWitness).
 */
import 'dotenv/config';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { parseArgs } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { WebSocket } from 'ws';
import { findDeployedContract } from '@midnight-ntwrk/midnight-js-contracts';
import { CompiledContract } from '@midnight-ntwrk/compact-js';
import { encodeContractAddress, ContractState } from '@midnight-ntwrk/compact-runtime';
import fs from 'node:fs';
import { fromPayload, readEntries, treeForSignedRoot } from './lib/sanctions-list.js';
import { readPepperFile } from './lib/transfer-queue.js';
import { ackWitness, type TransferAckWitness } from './lib/transfer-ack.js';
import { companyIdBytes } from './lib/institutions.js';
import { parseQueuePayload, readPreimages, issueFromQueue, payloadDigest } from './lib/passport-queue.js';
import { ZKConfigRegistry } from '@midnight-ntwrk/midnight-js-types';
import { NodeZkConfigProvider } from '@midnight-ntwrk/midnight-js-node-zk-config-provider';
import { httpClientProofProvider } from '@midnight-ntwrk/midnight-js-http-client-proof-provider';
import { networkConfig, openWallet, ensureDust, makeProviders, masterSeedHex, type V9Wallet } from './lib/midnight-v9.js';
import { ownerSecret, ownerScalar, scoreSalt, setScoreSalt, ownerWitnesses } from './owner.js';
import {
  GATE, COMMANDS, type Command, type CalleeName, readGateDeployment, moduleProviderFor, zkDirs, buildDir,
  b32, hashArg, idArg, hex, readTransferWitness, resolveApproverSecret, checkApproverAgainstLedger, grantStatus, plan, gateLedgerOf, parseProviderKey,
} from './lib/travel-rule-v10.js';

// @ts-expect-error WebSocket polyfill for graphql-ws in Node
globalThis.WebSocket = WebSocket;

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    plan: { type: 'boolean', default: false }, deployment: { type: 'string' }, institution: { type: 'string' },
    transfer: { type: 'string' }, policy: { type: 'string' }, 'witness-file': { type: 'string' },
    grant: { type: 'string' }, supervisor: { type: 'string' }, scope: { type: 'string' }, ttl: { type: 'string' }, purpose: { type: 'string' },
    'approver-secret-stdin': { type: 'boolean', default: false }, 'as-owner': { type: 'boolean', default: false },
    'sanctions-list': { type: 'string' }, 'sanctions-entries': { type: 'string' }, 'sanctions-pepper': { type: 'string' }, 'min-issued-at': { type: 'string' }, 'from-queue': { type: 'string' }, 'passport-witness': { type: 'string' }, 'provider-id': { type: 'string' }, 'provider-key': { type: 'string' },
    score: { type: 'string' }, threshold: { type: 'string' }, context: { type: 'string' }, evidence: { type: 'string' },
    'passport-id': { type: 'string' }, 'vasp-id': { type: 'string' }, 'key-commit': { type: 'string' }, ack: { type: 'string' }, pack: { type: 'string' }, 'pack-version': { type: 'string' },
  },
});

const cmd = positionals[0] as Command;
if (!COMMANDS.includes(cmd)) { console.error(`usage: travel-rule-v10.ts <${COMMANDS.join('|')}> [options] [--plan]`); process.exit(64); }
const need = (k: keyof typeof values): string => { const v = values[k]; if (typeof v !== 'string' || !v) throw new Error(`--${k} is required for ${cmd}`); return v; };
const selfCompany = () => { const s = (process.env.TRAVEL_RULE_SELF_COMPANY_ID ?? '').trim(); if (!s) throw new Error('TRAVEL_RULE_SELF_COMPANY_ID is required (same value the gate was deployed with)'); return s; };
const readStdin = async () => { let s = ''; for await (const c of process.stdin) s += c; return s; };

/** Arguments for the command, printable (hex) and as circuit values. */
/** Set by issue-passport --from-queue: witnesses from the private preimages and the verdict the circuit must return. */
let releaseAck: TransferAckWitness | undefined;
let queueIssue: { witnesses: Record<string, unknown>; expectedVerdict: number; payloadSha256: string } | undefined;

async function argsFor(c: Command): Promise<{ show: Record<string, unknown>; call: unknown[] }> {
  switch (c) {
    case 'attest-self': {
      const company = companyIdBytes(selfCompany()), ctx = hashArg(need('context')), ev = hashArg(need('evidence'));
      return { show: { company_id: hex(company), threshold: need('threshold'), context: hex(ctx), evidence_hash: hex(ev), score: '(private)' },
        call: [company, b32('did:dpo2u:agent:001'), b32('travel-rule-v10'), BigInt(need('threshold')), ctx, BigInt(need('score')), ev] };
    }
    case 'issue-passport': {
      if (values['from-queue']) {
        // Gateway queue payload (file or '-' for stdin) + the private preimages (mode 600): scripts/lib/passport-queue.ts.
        const raw = values['from-queue'] === '-' ? await readStdin() : fs.readFileSync(values['from-queue'], 'utf8');
        const q = parseQueuePayload(JSON.parse(raw));
        const Passport = await import(pathToFileURL(path.join(buildDir(ROOT, 'PsavPassport'), 'contract', 'index.js')).href);
        const r = issueFromQueue(Passport as any, q, readPreimages(need('passport-witness')));
        queueIssue = { witnesses: r.witnesses, expectedVerdict: r.expectedVerdict, payloadSha256: payloadDigest(raw) };
        return { show: { from_queue: values['from-queue'], payload_sha256: queueIssue.payloadSha256, passport_id: hex(q.passportId), tier: q.tier, issued_at: q.issuedAt, expires_at: q.expiresAt, expected_verdict: r.expectedVerdict, derived_fields: 'partnerCommit, evidenceCommit, reviewerCommit, ruleCounts, verdict match the preimages' },
          call: [...r.args] };
      }
      const id = idArg(need('passport-id')), issued = Math.floor(Date.now() / 1000) - 120;
      return { show: { passport_id: hex(id), tier: 0, issued_at: issued, expires_at: issued + 31_536_000 },
        call: [id, hashArg(values.pack ?? 'psav-pack-fictitious'), b32(values['pack-version'] ?? '1.0.0'), 0n, BigInt(issued), BigInt(issued + 31_536_000)] };
    }
    case 'evaluate': {
      const t = idArg(need('transfer')), p = hashArg(need('policy'));
      need('witness-file'); need('sanctions-list'); need('sanctions-entries'); need('sanctions-pepper');
      return { show: { transfer_id: hex(t), policy_hash: hex(p), witness_file: values['witness-file'], sanctions_list: values['sanctions-list'], sanctions_entries: values['sanctions-entries'], sanctions_pepper: values['sanctions-pepper'] }, call: [t, p] };
    }
    case 'release': {
      const t = idArg(need('transfer'));
      const j = JSON.parse(fs.readFileSync(need('ack'), 'utf8'));
      const ack = j.ack ?? j;
      if (j.result && j.result !== 'ACCEPTED') throw new Error(`the receipt says ${j.result} (${j.reason ?? ''}): no release`);
      if (ack.transfer_id !== hex(t)) throw new Error('the acknowledgement is for another transfer');
      releaseAck = ackWitness(ack);
      return { show: { transfer_id: hex(t), envelope_hash: ack.envelope_hash, ack_key: ack.key }, call: [t] };
    }
    case 'passport-ack-key': case 'attest-ack-key': {
      const id = idArg(need(cmd === 'passport-ack-key' ? 'passport-id' : 'vasp-id')), k = need('key-commit').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(k)) throw new Error('--key-commit must be 32 bytes of hex (ack_key_commitment)');
      return { show: { id: hex(id), key_commit: k }, call: [id, new Uint8Array(Buffer.from(k, 'hex'))] };
    }
    case 'grant': {
      const g = idArg(need('grant')), t = idArg(need('transfer')), s = idArg(need('supervisor')), p = hashArg(need('purpose'));
      const exp = Math.floor(Date.now() / 1000) + Number(values.ttl ?? 3600);
      return { show: { grant_id: hex(g), transfer_id: hex(t), supervisor_id: hex(s), scope: Number(need('scope')), expires_at: exp, purpose_hash: hex(p) },
        call: [g, t, s, BigInt(need('scope')), BigInt(exp), p] };
    }
    case 'approve': case 'revoke': { const g = idArg(need('grant')); return { show: { grant_id: hex(g) }, call: [g] }; }
    case 'register-provider': {
      const id = idArg(need('provider-id')), key = parseProviderKey(JSON.parse(fs.readFileSync(need('provider-key'), 'utf8')));
      return { show: { provider_id: hex(id), key: { x: key.x.toString(), y: key.y.toString() } }, call: [id, key] };
    }
    case 'revoke-provider': { const id = idArg(need('provider-id')); return { show: { provider_id: hex(id) }, call: [id] }; }
    case 'supersede-lists': {
      const id = idArg(need('provider-id')), m = need('min-issued-at');
      if (!/^\d+$/.test(m)) throw new Error('--min-issued-at must be unix seconds');
      return { show: { provider_id: hex(id), min_issued_at: Number(m) }, call: [id, BigInt(m)] };
    }
    case 'status': return { show: { transfer: values.transfer ?? null, grant: values.grant ?? null }, call: [] };
  }
}

/** Providers for a gate call: module provider for the callees + ZK registry over gate and callees. */
function crossProviders(w: V9Wallet, links: Record<CalleeName, string>) {
  const base = makeProviders(w, buildDir(ROOT, GATE), `${GATE}-v10`);
  const registry = new ZKConfigRegistry(zkDirs(ROOT).map((d) => new NodeZkConfigProvider(d)));
  return { ...base, contractModuleProvider: moduleProviderFor(ROOT, links), proofProvider: httpClientProofProvider({ url: w.net.proofServer, zkConfigProvider: registry } as any) };
}

async function join(providers: any, name: string, address: string, witnesses: Record<string, unknown>) {
  const zk = buildDir(ROOT, name);
  const mod = await import(pathToFileURL(path.join(zk, 'contract', 'index.js')).href);
  const compiled = (CompiledContract.make(name, mod.Contract) as any).pipe(
    (CompiledContract as any).withWitnesses(witnesses), (CompiledContract as any).withCompiledFileAssets(zk));
  const c = await (findDeployedContract as any)(providers, { contractAddress: address, compiledContract: compiled, privateStateId: `${name}PrivateState`, initialPrivateState: {} });
  return { c, mod };
}

const refuse = (n: string) => () => { throw new Error(`witness ${n} is not available to ${cmd}`); };

async function main() {
  const net = networkConfig();
  const d = readGateDeployment(ROOT, net.name, values.deployment, values.institution);
  const a = await argsFor(cmd);
  const p = plan(ROOT, d, cmd, a.show);
  if (values.plan) { console.log(JSON.stringify({ plan: p }, null, 2)); return; }

  const approverSecret = cmd !== 'approve' ? undefined
    : values['as-owner'] ? ownerSecret(masterSeedHex(), net.name)
    : resolveApproverSecret(net.name, { env: process.env.DPO2U_APPROVER_SECRET, stdin: values['approver-secret-stdin'] ? await readStdin() : undefined });
  const w = await openWallet(net);
  try {
    if (cmd !== 'status' && (await ensureDust(w)) === 0n) throw new Error('No DUST in the wallet');
    const Gate = await import(pathToFileURL(path.join(buildDir(ROOT, GATE), 'contract', 'index.js')).href);
    const providers = crossProviders(w, d.links);
    const readGate = async () => gateLedgerOf(Gate, await providers.publicDataProvider.queryContractState(d.gate), ContractState);

    // The gate's on-chain links must be the addresses we resolve modules for.
    const L0 = await readGate();
    for (const [field, name] of [['passport', 'PsavPassport'], ['registry', 'ComplianceRegistry']] as const) {
      const onchain = hex(L0[field].bytes), expected = hex(encodeContractAddress(d.links[name]));
      if (onchain !== expected) throw new Error(`gate.${field} on chain (${onchain.slice(0, 12)}…) differs from ${d.file} (${expected.slice(0, 12)}…)`);
    }

    if (cmd === 'status') {
      const now = Math.floor(Date.now() / 1000);
      const out: any = { gate: d.gate, totals: { pass: String(L0.total_pass), fail: String(L0.total_fail), released: String(L0.total_released), grants: String(L0.total_grants) } };
      if (values.transfer) {
        const t = idArg(values.transfer);
        out.transfer = L0.status.member(t)
          ? { status: Number(L0.status.lookup(t)), fail_reason: Number(L0.fail_reason.lookup(t)), policy_hash: hex(L0.verdict_policy.lookup(t)),
              sanctions: { list_root: hex(L0.verdict_sanctions_root.lookup(t)), provider_id: hex(L0.verdict_sanctions_provider.lookup(t)), valid_until: Number(L0.verdict_sanctions_valid_until.lookup(t)) } }
          : { status: 0 };
      }
      if (values.grant) out.grant = grantStatus(L0, idArg(values.grant), now);
      console.log(JSON.stringify({ ok: true, ...out }));
      return;
    }

    const owner = cmd === 'approve' ? undefined : ownerSecret(masterSeedHex(), net.name);
    if (approverSecret) {
      try { checkApproverAgainstLedger(Gate, approverSecret, L0); }
      catch (e: any) { console.log(JSON.stringify({ ok: false, command: cmd, circuit: p.circuit, error: e.message })); process.exitCode = 2; return; }
    }

    let target: any;
    if (cmd === 'attest-self' || cmd === 'issue-passport' || cmd === 'passport-ack-key') {
      const name = cmd === 'attest-self' ? 'ComplianceRegistry' : 'PsavPassport';
      const base = makeProviders(w, buildDir(ROOT, name), `${name}-v10`);
      const qw = queueIssue?.witnesses;
      const w8 = qw ? { ...ownerWitnesses(owner!, name), ...Object.fromEntries(Object.entries(qw).map(([k, v]) => [k, (x: any) => [x.privateState, v]])), sponsor_secret: refuse('sponsor_secret') } : { ...ownerWitnesses(owner!, name),
        rule_origins: (x: any) => [x.privateState, [1n, ...Array(15).fill(0n)]], rule_verdicts: (x: any) => [x.privateState, [1n, ...Array(15).fill(0n)]],
        partner_id: (x: any) => [x.privateState, b32('fictitious-partner')], commit_salt: (x: any) => [x.privateState, new Uint8Array(randomBytes(32))],
        reviewer_sig_hash: (x: any) => [x.privateState, new Uint8Array(32)], evidence_hash: (x: any) => [x.privateState, hashArg('fictitious-evidence')],
        sponsor_secret: refuse('sponsor_secret') };
      target = (await join(base, name, d.links[name as CalleeName], w8)).c;
      if (cmd === 'attest-self') setScoreSalt(scoreSalt(owner!, a.call[4] as Uint8Array));
    } else {
      const wit = cmd === 'evaluate' ? readTransferWitness(values['witness-file']!) : undefined;
      const list = cmd === 'evaluate' ? fromPayload(JSON.parse(values['sanctions-list'] === '-' ? await readStdin() : fs.readFileSync(values['sanctions-list']!, 'utf8'))) : undefined;
      const tree = list ? treeForSignedRoot(readEntries(fs.readFileSync(values['sanctions-entries']!, 'utf8')), list.list_root) : undefined;
      const pepper = list ? readPepperFile(values['sanctions-pepper']!, list.pepper_commit) : undefined;
      target = (await join(providers, GATE, d.gate, {
        owner_scalar: owner ? (x: any) => [x.privateState, ownerScalar(owner, GATE)] : refuse('owner_scalar'),
        approver_scalar: approverSecret ? (x: any) => [x.privateState, ownerScalar(approverSecret, GATE)] : refuse('approver_scalar'),
        originator_data: wit ? (x: any) => [x.privateState, wit.o] : refuse('originator_data'),
        beneficiary_data: wit ? (x: any) => [x.privateState, wit.b] : refuse('beneficiary_data'),
        transfer_amount: wit ? (x: any) => [x.privateState, wit.amount] : refuse('transfer_amount'),
        sanctions_path: tree ? (x: any, key: bigint) => [x.privateState, tree.path(key)] : refuse('sanctions_path'),
        sanctions_list: list ? (x: any) => [x.privateState, list] : refuse('sanctions_list'),
        sanctions_pepper: pepper ? (x: any) => [x.privateState, pepper] : refuse('sanctions_pepper'),
        transfer_ack: releaseAck ? (x: any) => [x.privateState, releaseAck] : refuse('transfer_ack'),
      })).c;
    }

    const circuit = p.circuit;
    let r: any;
    try {
      r = await target.callTx[circuit](...a.call);
    } catch (e: any) {
      console.log(JSON.stringify({ ok: false, command: cmd, circuit, error: String(e?.message ?? e).slice(0, 400) }));
      process.exitCode = 2;
      return;
    } finally { setScoreSalt(undefined); }

    if (queueIssue && r?.private?.result !== undefined && Number(r.private.result) !== queueIssue.expectedVerdict) {
      console.log(JSON.stringify({ ok: false, command: cmd, error: `issuePassport returned verdict ${r.private.result}, queue payload said ${queueIssue.expectedVerdict}`, txId: r?.public?.txId }));
      process.exitCode = 2; return;
    }
    const L = await readGate();
    const after: any = {};
    if (cmd === 'evaluate' || cmd === 'release') {
      const t = a.call[0] as Uint8Array;
      after.transfer = { status: Number(L.status.lookup(t)), fail_reason: Number(L.fail_reason.lookup(t)), policy_hash: hex(L.verdict_policy.lookup(t)),
        sanctions: { list_root: hex(L.verdict_sanctions_root.lookup(t)), provider_id: hex(L.verdict_sanctions_provider.lookup(t)), valid_until: Number(L.verdict_sanctions_valid_until.lookup(t)) },
        travel_rule_envelope: L.travel_rule_envelope.member(t) ? hex(L.travel_rule_envelope.lookup(t)) : null };
    }
    if (cmd === 'register-provider' || cmd === 'revoke-provider' || cmd === 'supersede-lists') {
      const id = a.call[0] as Uint8Array;
      after.provider = { registered: L.sanctions_provider_key.member(id), revoked: L.sanctions_provider_revoked.member(id),
        min_issued_at: L.sanctions_provider_min_issued_at.member(id) ? Number(L.sanctions_provider_min_issued_at.lookup(id)) : null };
    }
    if (cmd === 'grant' || cmd === 'approve' || cmd === 'revoke') after.grant = grantStatus(L, a.call[0] as Uint8Array, Math.floor(Date.now() / 1000));
    console.log(JSON.stringify({ ok: true, command: cmd, contract: p.contract, address: p.address, circuit, result: r?.private?.result === undefined ? null : String(r.private.result),
      txId: r?.public?.txId, blockHeight: r?.public?.blockHeight, ...after }));
  } finally {
    await (w.facade as any).stop?.();
  }
}

main().then(() => process.exit(process.exitCode ?? 0)).catch((e) => { console.error(e?.message ?? e); process.exit(1); });
