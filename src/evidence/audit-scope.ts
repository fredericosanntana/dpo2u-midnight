/**
 * Audit scope pack (C6: independent audit; also the yearly SOC 2 / independent auditor review).
 * Declares exactly what is audited (contracts by source and verifier-key hash, commit, compiler,
 * deployed addresses), the invariants the auditor tests, which circuits are owner- or
 * approver-gated (generated from the code), a reproducible sample of verdicts, how to reproduce
 * every result, and what is out of scope. Every file is hashed in the manifest.
 *
 * The sample is deterministic: seed = sha256(commit | period | sorted attestation ids), each
 * attestation ranked by sha256(seed | id), the first N taken. The sample lists the whole population
 * (every attestation id) and its root, so the auditor can recompute the sample and must check that
 * the population is complete against the chain (an indexer query of the period). Determinism stops
 * the operator from picking verdicts inside the population; only the completeness check stops it
 * from leaving verdicts out of the population.
 *
 * The pack describes the checkout it is generated from: the commit must be the checkout's HEAD and
 * the contract sources must have no uncommitted changes.
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { allContractSpecs } from './circuit-spec.js';
import { changeRecord } from './due-diligence.js';
import type { Attestation } from './pack.js';

export const AUDIT_SCOPE_FORMAT = 'dpo2u.audit-scope-pack/1';
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

/** Invariants the auditor tests; each names where it is enforced and the test that covers it. */
export const INVARIANTS: { id: string; contract: string; invariant: string; enforced_in: string; tests: string }[] = [
  { id: 'I1', contract: '*', invariant: 'Every state-changing circuit except public submissions is owner-gated: owner-v3 contracts check owner_key_of(owner_scalar) == owner_key (Jubjub key, scalar derived per contract); owner-v2 contracts check owner_commitment(owner_secret) == owner_commit (domain-tagged per contract)', enforced_in: 'assert_owner() in each contract', tests: 'test/owner-commit.test.ts and the per-contract tests' },
  { id: 'I2', contract: 'TravelRuleGate', invariant: 'Score, amount and party data never reach the ledger: only per-field salted commitments, a PASS/FAIL status and a public reason code', enforced_in: 'evaluateTransfer (disclose only of roots, status, reason)', tests: 'test/travel-rule-gate.test.ts' },
  { id: 'I3', contract: 'TravelRuleGate', invariant: 'Sanctions screening is proven in-circuit against a signed, unexpired, unrevoked, not superseded list with a keyed pepper', enforced_in: 'evaluateTransfer, releaseTransfer re-checks', tests: 'test/travel-rule-gate.test.ts, test/sanctions-tree.test.ts' },
  { id: 'I4', contract: 'TravelRuleGate', invariant: 'Disclosure needs four eyes: approver_key differs from owner_key (constructor) and the approving key must not be the owner key; grants expire and can be revoked', enforced_in: 'grantDisclosure, approveDisclosure', tests: 'test/travel-rule-gate.test.ts' },
  { id: 'I5', contract: 'TravelRuleGate', invariant: 'A transfer is released only after a PASS verdict and (v13) a beneficiary VASP acknowledgement signed by a registered key', enforced_in: 'releaseTransfer', tests: 'test/travel-rule-gate.test.ts' },
  { id: 'I6', contract: 'TravelRuleGate', invariant: 'Counterparty VASP must hold a valid passport or an owner attestation; the gate operator must hold a ComplianceRegistry attestation', enforced_in: 'evaluateTransfer cross-contract calls', tests: 'test/travel-rule-gate.test.ts' },
  { id: 'I7', contract: 'PsavPassport', invariant: 'A passport is valid only while ACTIVE and before expires_at; issuance binds the rule pack hash and the evidence commitment', enforced_in: 'issuePassport, isValid', tests: 'test/psav-passport.test.ts' },
  { id: 'I8', contract: 'ComplianceRegistry', invariant: 'The score stays private: only score >= threshold is proven, with a hiding commitment and a single-use context', enforced_in: 'attest circuits', tests: 'test/compliance-registry.test.ts' },
  { id: 'I9', contract: 'off-chain', invariant: 'Disclosure and legal-order logs are hash-chained; any edit, reordering or removal fails verification; legal-order entries are signed and four-eyes checked', enforced_in: 'src/disclosure/governance.ts, src/legal-orders/orders.ts', tests: 'test/disclosure-governance.test.ts, test/legal-orders.test.ts' },
  { id: 'I10', contract: 'off-chain', invariant: 'Queue items, webhook routes and HTTP responses accept and return public fields only; private witnesses are read from mode-600 files and deleted after use', enforced_in: 'webhook/server.cjs, scripts/lib/transfer-queue.ts', tests: 'test/webhook-enqueue.test.ts, test/journey-hooks.test.ts' },
  { id: 'I11', contract: 'off-chain', invariant: 'Mainnet deploy refuses without a DPO-signed controller kit covering the current sources', enforced_in: 'scripts/lib/controller-kit-gate.ts', tests: 'test/controller-kit.test.ts' },
];

export const OUT_OF_SCOPE = [
  'Midnight network, proof system, compactc compiler and wallet SDK (third-party; pinned versions listed in scope.json)',
  'Truthfulness of input data (KYC records, sanctions list contents) and adequacy of the rule pack',
  'Operational security of the VPS, key custody outside the repository, and the gateway (separate review)',
  'Legal sufficiency of the generated RIPD/DPIA and of order validation (counsel)',
];

export function sampleOf(attestations: Attestation[], o: { commit: string; period: { from: string; to: string }; size: number }) {
  const ids = attestations.map((a) => a.id).sort();
  const seed = sha(`${o.commit}|${o.period.from}|${o.period.to}|${ids.join(',')}`);
  const ranked = [...attestations].sort((a, b) => sha(`${seed}|${a.id}`).localeCompare(sha(`${seed}|${b.id}`)));
  return {
    seed, method: 'rank by sha256(seed|id), take the first N; seed = sha256(commit|from|to|sorted ids joined by commas)',
    size: Math.min(o.size, attestations.length), population: attestations.length,
    population_root: sha(ids.join('\n')), population_ids: ids,
    completeness: 'the auditor checks population_ids against every attestation the chain holds for the period; a missing id voids the sample',
    items: ranked.slice(0, o.size),
  };
}

/** The pack must describe the tree it reads: HEAD is the given commit and compact/ has no uncommitted change. */
export function checkCheckout(repoRoot: string, commit: string) {
  const git = (...a: string[]) => execFileSync('git', ['-C', repoRoot, ...a], { encoding: 'utf8' }).trim();
  let head: string;
  try { head = git('rev-parse', 'HEAD'); } catch { throw new Error(`${repoRoot} is not a git checkout: the audit scope pack must be generated from the audited commit`); }
  if (!head.startsWith(commit.toLowerCase())) throw new Error(`commit ${commit} does not match the checkout (HEAD ${head.slice(0, 12)}): check out the audited commit first`);
  if (git('status', '--porcelain', '--', 'compact')) throw new Error('compact/ has uncommitted changes: the pack would hash sources that are not in the audited commit');
}

export function buildAuditScopePack(o: {
  outDir: string; repoRoot: string; contracts: string[]; commit: string; period: { from: string; to: string };
  attestations: Attestation[]; sampleSize: number; deployment?: Record<string, { contractAddress?: string; codeVersion?: string }>; generatedAt: string;
  /** Tests only: skip the HEAD and clean-tree check. */
  skipCheckoutCheck?: boolean;
}) {
  if (!/^[0-9a-f]{7,40}$/.test(o.commit)) throw new Error('commit must be the audited git commit (hex)');
  if (!o.skipCheckoutCheck) checkCheckout(o.repoRoot, o.commit);
  const specs = allContractSpecs(o.repoRoot, o.contracts);
  const change = changeRecord(o.repoRoot, specs, o.attestations.map((a) => a.policy_hash).filter((x): x is string => !!x), o.generatedAt, o.commit);
  fs.mkdirSync(o.outDir, { recursive: true });
  const gated = specs.flatMap((s) => s.circuits.filter((c) => c.kind === 'exported').map((c) => ({ contract: s.contract, circuit: c.name, gate: c.gate, calls: c.calls })));
  const scope = {
    format: AUDIT_SCOPE_FORMAT, commit: o.commit, compiler: change.compiler, period: o.period,
    contracts: change.contracts.map((c) => ({ ...c, deployed: o.deployment?.[c.contract] ? { address: o.deployment[c.contract].contractAddress ?? null, codeVersion: o.deployment[c.contract].codeVersion ?? null } : null })),
    off_chain: ['src/disclosure', 'src/legal-orders', 'src/controller-kit', 'src/travel-rule', 'scripts/agent.ts', 'scripts/lib', 'webhook/server.cjs'],
    out_of_scope: OUT_OF_SCOPE,
  };
  const sample = sampleOf(o.attestations, { commit: o.commit, period: o.period, size: o.sampleSize });
  const files: Record<string, string> = {
    'scope.json': JSON.stringify(scope, null, 2) + '\n',
    'invariants.json': JSON.stringify(INVARIANTS, null, 2) + '\n',
    'circuit-gating.json': JSON.stringify(gated, null, 2) + '\n',
    'sample.json': JSON.stringify(sample, null, 2) + '\n',
    'README.md': readme(o, scope, sample),
  };
  for (const [n, c] of Object.entries(files)) fs.writeFileSync(path.join(o.outDir, n), c);
  const list = Object.keys(files).map((n) => ({ path: n, sha256: sha(fs.readFileSync(path.join(o.outDir, n))) }));
  const manifest = { format: AUDIT_SCOPE_FORMAT, generated_at: o.generatedAt, commit: o.commit, files: list, pack_root: sha(list.sort((a, b) => a.path.localeCompare(b.path)).map((f) => `${f.path}:${f.sha256}`).join('\n')) };
  fs.writeFileSync(path.join(o.outDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

function readme(o: { commit: string; period: { from: string; to: string } }, scope: any, sample: ReturnType<typeof sampleOf>): string {
  return `# Audit scope pack (${AUDIT_SCOPE_FORMAT})

Commit \`${o.commit}\`, ${scope.compiler}, period ${o.period.from} to ${o.period.to}.

| File | Content |
|---|---|
| \`scope.json\` | audited contracts: source sha256, verifier-key sha256 per circuit, deployed address and code version; off-chain components; out of scope |
| \`invariants.json\` | invariants to test, where each is enforced, which tests cover it |
| \`circuit-gating.json\` | every exported circuit with its gate (owner / approver / none) and cross-contract calls, generated from the code |
| \`sample.json\` | ${sample.size} of ${sample.population} verdicts, sampled deterministically (seed \`${sample.seed.slice(0, 16)}…\`), with every population id and its root |
| \`manifest.json\` | sha256 of every file and the pack root |

## Reproduce

\`\`\`bash
git checkout ${o.commit}
npm ci
npm run compile            # compactc version pinned in scripts/compile.sh
sha256sum build/*/keys/*.verifier   # compare with scope.json verifier_keys (the operator compiled build/ at this commit)
npm test
\`\`\`

For each deployed contract, compare the verifier keys on chain with \`scope.json\` (an indexer query by address). First check that \`population_ids\` in \`sample.json\` holds every attestation the chain has for the period (indexer query by contract address and block range): a missing id voids the sample. Then recompute \`sample.json\` with \`sampleOf\` (src/evidence/audit-scope.ts) or by hand from the method it states; then check each sampled verdict on chain and in the evidence pack (\`scripts/evidence-pack.ts verify\`).

## Out of scope
${OUT_OF_SCOPE.map((x) => `- ${x}`).join('\n')}

## Data protection
The pack holds no personal data: hashes, addresses, verdicts with salted roots. The auditor receives openings only under a disclosure grant or an order (docs/LEGAL-ORDERS.md).
`;
}
