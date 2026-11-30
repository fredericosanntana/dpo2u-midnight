/**
 * Legal orders and evidence production (src/legal-orders), and the C6 audit scope pack
 * (src/evidence/audit-scope.ts). No network, no transactions. See docs/LEGAL-ORDERS.md.
 *
 * Keys (mode 600, each on its holder's machine):
 *   legal-orders.ts actor-keygen --out FILE          # Ed25519, prints the public key for the roster
 *   legal-orders.ts authority-keygen --out FILE      # X25519, for tests and drills; a real authority sends its own key
 *   legal-orders.ts order-hash --order-key FILE --document FILE
 * Flow (every step signed by --actor with --key, against --roster roster.json = [{id, role, pub}]):
 *   receive  --order order.json        approve --order-id ID
 *   validate --order-id ID --checks authenticity,competence,proportionality,scope_minimal --note-hash H
 *   reject   --order-id ID --reason R --note-hash H                             close --order-id ID
 *   produce  --order-id ID --vault VAULT.json --roots ROOTS.json --authority-pub HEX --out DIR [--anchors FILE]
 *   execute  --order-id ID --action-type hold_set|freeze_tx|clawback_tx --ref REF
 *   respond  --order-id ID --delivery-hash H
 *   holds [--out FILE]   verify-log   (both need --log and --roster)
 * Third parties:
 *   verify-pack --pack DIR --operator-pub HEX       check-records --pack DIR --authority-key FILE
 * Audit:
 *   audit-scope --contracts A,B --commit SHA --from ISO --to ISO --attestations FILE --sample N --out DIR [--deployment FILE]
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { LegalOrderLog, VALIDATION_CHECKS, actorKeygen, orderHash, type Actor } from '../src/legal-orders/orders.js';
import { authorityKeygen, buildOrderPack, checkRecord, decryptPack, produceRecords, verifyOrderPack } from '../src/legal-orders/production.js';
import { buildAuditScopePack } from '../src/evidence/audit-scope.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { positionals, values: v } = parseArgs({
  allowPositionals: true,
  options: Object.fromEntries(['out', 'order-key', 'document', 'log', 'roster', 'actor', 'key', 'order', 'order-id', 'note-hash', 'reason', 'vault', 'roots',
    'authority-pub', 'anchors', 'action-type', 'ref', 'delivery-hash', 'pack', 'operator-pub', 'authority-key', 'contracts', 'commit', 'from', 'to',
    'attestations', 'sample', 'deployment', 'checks'].map((k) => [k, { type: 'string' as const }])),
});
const need = (k: string) => { const x = (v as Record<string, string | undefined>)[k]; if (!x) throw new Error(`--${k} is required`); return x; };
const json = (f: string) => JSON.parse(fs.readFileSync(f, 'utf8'));
const log = () => new LegalOrderLog(need('log'), json(need('roster')) as Actor[]);
const who = () => [need('actor'), need('key')] as const;
const privateFile = (f: string) => { if ((fs.statSync(f).mode & 0o077) !== 0) throw new Error(`${f} holds private data and must be mode 600`); return f; };

const cmd = positionals[0];
switch (cmd) {
  case 'actor-keygen': console.log(`public key: ${actorKeygen(need('out'))}`); break;
  case 'authority-keygen': console.log(`authority X25519 public key: ${authorityKeygen(need('out'))}`); break;
  case 'order-hash': console.log(orderHash(Buffer.from(fs.readFileSync(privateFile(need('order-key')), 'utf8').trim(), 'hex'), fs.readFileSync(need('document')))); break;
  case 'receive': { const o = log().receive(json(need('order')), ...who()); console.log(`received order ${o.order_id}`); break; }
  case 'validate': {
    // the reviewer affirms each check by name; a check left out is not passed (reject instead)
    const ok = new Set(need('checks').split(',').map((x) => x.trim()));
    log().validate(need('order-id'), Object.fromEntries(VALIDATION_CHECKS.map((c) => [c, ok.has(c)])) as any, need('note-hash'), ...who());
    console.log('validated');
    break;
  }
  case 'approve': log().approve(need('order-id'), ...who()); console.log('approved'); break;
  case 'reject': log().reject(need('order-id'), need('reason') as any, need('note-hash'), ...who()); console.log('rejected'); break;
  case 'execute': log().execute(need('order-id'), { type: need('action-type') as any, ref: need('ref') }, ...who()); console.log('executed'); break;
  case 'respond': log().respond(need('order-id'), need('delivery-hash'), ...who()); console.log('responded'); break;
  case 'close': log().close(need('order-id'), ...who()); console.log('closed'); break;
  case 'produce': {
    const l = log();
    const id = need('order-id');
    const order = l.order(id);
    if (!order) throw new Error('unknown order');
    if (l.state(id) !== 'APPROVED') throw new Error(`order must be APPROVED to produce (is ${l.state(id)})`);
    const vaultFile = privateFile(need('vault'));
    let m;
    try {
      const records = produceRecords(order, json(vaultFile), json(need('roots')));
      const [actor, key] = who();
      m = buildOrderPack({ outDir: need('out'), order, records, authorityPub: need('authority-pub'), operator: actor, operatorKeyFile: key,
        orderLogHead: l.head(), anchors: v.anchors ? json(v.anchors) : [], generatedAt: new Date().toISOString() });
      l.execute(id, { type: 'pack_produced', ref: m.pack_root }, actor, key);
    } finally {
      fs.rmSync(vaultFile, { force: true }); // the vault extract is a private witness: deleted after use, also when production fails
    }
    console.log(`pack ${m.pack_root} written to ${v.out} (${m.record_count} records); vault extract deleted`);
    break;
  }
  case 'holds': {
    const h = log().holds();
    if (v.out) fs.writeFileSync(v.out, h.join('\n') + (h.length ? '\n' : ''));
    console.log(`${h.length} transfer(s) on legal hold${v.out ? `, written to ${v.out} (controller-kit.ts shred --holds)` : ''}`);
    break;
  }
  case 'verify-log': { const r = LegalOrderLog.verifyLog(need('log'), json(need('roster'))); console.log(JSON.stringify(r)); if (!r.ok) process.exit(1); break; }
  case 'verify-pack': { const r = verifyOrderPack(need('pack'), need('operator-pub')); console.log(JSON.stringify(r)); if (!r.ok) process.exit(1); break; }
  case 'check-records': {
    const recs = decryptPack(need('pack'), privateFile(need('authority-key')));
    const bad = recs.filter((r) => !checkRecord(r));
    console.log(`${recs.length - bad.length}/${recs.length} records open their commitments and roots (compare each root with the chain)`);
    if (bad.length) process.exit(1);
    break;
  }
  case 'audit-scope': {
    const m = buildAuditScopePack({ outDir: need('out'), repoRoot: ROOT, contracts: need('contracts').split(','), commit: need('commit'),
      period: { from: need('from'), to: need('to') }, attestations: json(need('attestations')), sampleSize: Number(need('sample')),
      deployment: v.deployment ? json(v.deployment).contracts : undefined, generatedAt: new Date().toISOString() });
    console.log(`audit scope pack ${m.pack_root} written to ${v.out}`);
    break;
  }
  default:
    console.error('usage: see the header of scripts/legal-orders.ts');
    process.exit(2);
}
