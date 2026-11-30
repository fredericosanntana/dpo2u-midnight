/**
 * Travel Rule payload between VASPs (src/travel-rule/payload.ts). No network, no transaction:
 * transport is the gateway's job; this CLI makes and checks the files.
 *
 *   keygen  --vasp <hex64> --out keys.json [--days 365]   -> keys.json (mode 600) + directory entry on stdout
 *   seal    --raw raw.json --witness <gate witness> --transfer <hex64> --gate <hex64>
 *           --key keys.json --directory dir.json [--keep]  -> envelope on stdout
 *   open    --envelope env.json --key keys.json --directory dir.json
 *           --originator-root <hex64> --beneficiary-root <hex64> --out payload.json
 *           -> payload.json (mode 600), signed receipt on stdout (ACCEPTED, or REJECTED ROOT_MISMATCH)
 *   verify-receipt --receipt r.json --envelope env.json --directory dir.json
 *
 * raw.json = { originator: { name: { primary, secondary? }, account, document: { type, number, country? } | null },
 *              beneficiary: { ... } }: the plain values, private, mode 600, deleted after sealing (--keep
 * keeps it). The witness is the gate witness the agent already uses (hashes + party salts); the
 * values must hash to it, so the payload never disagrees with what the gate proved.
 * Nothing personal is printed: stdout carries only envelopes, receipts and directory entries.
 */
import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { readWitnessFile, dropWitness } from './lib/transfer-queue.js';
import {
  PAYLOAD_FORMAT, seal, open, makeReceipt, verifyReceipt, envelopeHash, generateVaspKeys, directoryEntry, loadVaspKeys,
  partyFromWitness, checkAgainstRoots, type DirectoryEntry, type Payload,
} from '../src/travel-rule/payload.js';

const { positionals, values: v } = parseArgs({ allowPositionals: true, options: {
  vasp: { type: 'string' }, out: { type: 'string' }, days: { type: 'string' }, raw: { type: 'string' }, witness: { type: 'string' },
  transfer: { type: 'string' }, gate: { type: 'string' }, key: { type: 'string' }, directory: { type: 'string' }, keep: { type: 'boolean', default: false },
  envelope: { type: 'string' }, receipt: { type: 'string' }, 'originator-root': { type: 'string' }, 'beneficiary-root': { type: 'string' },
} });
const now = () => Math.floor(Date.now() / 1000);
const need = (k: keyof typeof v) => { const x = v[k]; if (!x || typeof x !== 'string') throw new Error(`--${k} is required`); return x; };
const json = (f: string) => JSON.parse(fs.readFileSync(f, 'utf8'));
const dir = (): DirectoryEntry[] => json(need('directory'));
const hex = (u: Uint8Array) => Buffer.from(u).toString('hex');
const print = (x: unknown) => console.log(JSON.stringify(x, null, 2));
function privateFile(f: string) {
  const st = fs.lstatSync(f);
  if (!st.isFile() || (st.mode & 0o077) !== 0) throw new Error(`${f} holds personal data: regular file, mode 600`);
  return json(f);
}

async function main() {
  const cmd = positionals[0];
  if (cmd === 'keygen') {
    const out = need('out');
    if (fs.existsSync(out)) throw new Error(`${out} exists: refusing to overwrite a key`);
    const k = generateVaspKeys(need('vasp').toLowerCase());
    fs.writeFileSync(out, JSON.stringify(k), { mode: 0o600, flag: 'wx' });
    print(directoryEntry(k, now(), now() + 86400 * Number(v.days ?? 365)));
  } else if (cmd === 'seal') {
    const rawFile = need('raw');
    const raw = privateFile(rawFile);
    const w = readWitnessFile(need('witness'));
    const W = (p: typeof w.o) => ({ name_hash: hex(p.name_hash), account_hash: hex(p.account_hash), doc_hash: hex(p.doc_hash), vasp_id: hex(p.vasp_id), salt: hex(p.salt) });
    const p: Payload = {
      format: PAYLOAD_FORMAT, transfer_id: need('transfer').toLowerCase(), gate: need('gate').toLowerCase(),
      originating_vasp: hex(w.o.vasp_id), beneficiary_vasp: hex(w.b.vasp_id),
      originator: partyFromWitness(raw.originator, W(w.o)), beneficiary: partyFromWitness(raw.beneficiary, W(w.b)),
    };
    const e = seal(p, loadVaspKeys(need('key')), dir(), now());
    if (!v.keep) { const err = dropWitness(rawFile); if (err) console.error(`could not delete ${rawFile}: ${err}`); }
    print(e);
  } else if (cmd === 'open') {
    const out = need('out');
    const e = json(need('envelope'));
    const me = loadVaspKeys(need('key'));
    const d = dir();
    let p: Payload;
    try { p = open(e, me, d, now()); }
    catch (err: any) { print(makeReceipt(e, me, d, 'REJECTED', now(), 'INVALID_PAYLOAD')); console.error(err.message); process.exit(2); }
    const m = checkAgainstRoots(p, { originator_root: need('originator-root'), beneficiary_root: need('beneficiary-root') });
    if (!m.originator || !m.beneficiary) { print(makeReceipt(e, me, d, 'REJECTED', now(), 'ROOT_MISMATCH')); console.error(`does not open against the gate roots: ${JSON.stringify(m)}`); process.exit(2); }
    fs.writeFileSync(out, JSON.stringify(p), { mode: 0o600, flag: 'wx' });
    print(makeReceipt(e, me, d, 'ACCEPTED', now()));
  } else if (cmd === 'verify-receipt') {
    const e = json(need('envelope'));
    const r = json(need('receipt'));
    const ok = verifyReceipt(r, e, dir());
    print({ ok, result: r.result, reason: r.reason ?? null, envelope_hash: envelopeHash(e) });
    if (!ok) process.exit(2);
  } else throw new Error('command: keygen | seal | open | verify-receipt');
}
main().catch((e) => { console.error(e?.message ?? e); process.exit(1); });
