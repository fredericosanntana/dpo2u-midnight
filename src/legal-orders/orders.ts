/**
 * Legal orders (PRD item 4): receive, validate, approve, execute, respond and close a court or
 * administrative order, each step a signed entry in an append-only, hash-chained log.
 *
 * - The order document itself never enters the log: only order_hash = HMAC-SHA256(order key, document),
 *   keyed so a guessable document (a template order) cannot be confirmed from the log.
 * - Every entry is signed (Ed25519) by the actor that made it; the roster maps actors to keys and roles.
 * - Four eyes: the approver must differ from whoever received and validated the order.
 * - Validation records the legal checks (authenticity, competence of the authority, proportionality).
 * - Preservation and freeze orders put their transfers on legal hold while active (holds()); the
 *   controller kit's erasure refuses held transfers (src/controller-kit/erasure.ts).
 * - Secrecy: an order may forbid notifying the data subject until secrecy_until (noticeAllowed()).
 *
 * The on-chain registry (order_id, authority, order_hash, kind, window, status) that freeze and
 * clawback circuits will check is a separate contract change (compile cycle); this module produces
 * exactly the fields it needs.
 */
import { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { canonical } from '../disclosure/governance.js';

export const ORDER_KINDS = ['information', 'freeze', 'clawback', 'preservation'] as const;
export type OrderKind = (typeof ORDER_KINDS)[number];
export const ROLES = ['intake', 'legal', 'approver', 'operator'] as const;
export type Role = (typeof ROLES)[number];
export type Actor = { id: string; role: Role; pub: string };

export type OrderScope = { transfer_ids: string[]; parties: ('originator' | 'beneficiary')[]; fields: ('name' | 'account' | 'document' | 'vasp')[] };
export type Order = {
  order_id: string; authority_code: string; order_hash: string; kind: OrderKind; scope: OrderScope;
  valid_from: number; valid_until: number; secrecy_until: number; received_at: number;
};
export type OrderState = 'RECEIVED' | 'VALIDATED' | 'APPROVED' | 'REJECTED' | 'EXECUTED' | 'RESPONDED' | 'CLOSED';
type Event = 'RECEIVE' | 'VALIDATE' | 'APPROVE' | 'REJECT' | 'EXECUTE' | 'RESPOND' | 'CLOSE';
export type OrderLogEntry = { seq: number; ts: number; event: Event; order_id: string; actor: string; detail: Record<string, unknown>; prev_hash: string; hash: string; sig: string };

const GENESIS = '0'.repeat(64);
const sha = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
const isHex = (s: unknown, n: number) => typeof s === 'string' && new RegExp(`^[0-9a-f]{${n}}$`).test(s);
const NEXT: Record<Event, OrderState[]> = {
  RECEIVE: [], VALIDATE: ['RECEIVED'], APPROVE: ['VALIDATED'], REJECT: ['RECEIVED', 'VALIDATED'],
  EXECUTE: ['APPROVED', 'EXECUTED'], RESPOND: ['EXECUTED'], CLOSE: ['RESPONDED', 'REJECTED', 'APPROVED', 'EXECUTED'],
};
const STATE_AFTER: Record<Event, OrderState> = { RECEIVE: 'RECEIVED', VALIDATE: 'VALIDATED', APPROVE: 'APPROVED', REJECT: 'REJECTED', EXECUTE: 'EXECUTED', RESPOND: 'RESPONDED', CLOSE: 'CLOSED' };
const ROLE_FOR: Record<Event, Role[]> = { RECEIVE: ['intake', 'legal'], VALIDATE: ['legal'], APPROVE: ['approver'], REJECT: ['legal', 'approver'], EXECUTE: ['operator'], RESPOND: ['legal', 'operator'], CLOSE: ['legal', 'approver'] };

// ── keys ──
export function actorKeygen(file: string): string {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  fs.writeFileSync(file, Buffer.from((privateKey.export({ format: 'jwk' }) as any).d, 'base64url').toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  return Buffer.from((publicKey.export({ format: 'jwk' }) as any).x, 'base64url').toString('hex');
}
export function loadActorKey(file: string) {
  if ((fs.statSync(file).mode & 0o077) !== 0) throw new Error(`key file ${file} must be mode 600`);
  const d = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
  if (d.length !== 32) throw new Error('actor key must be 32 bytes hex');
  return createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), d]), format: 'der', type: 'pkcs8' });
}
const pubOf = (hex: string) => createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hex, 'hex').toString('base64url') }, format: 'jwk' });
const pubHexOf = (k: ReturnType<typeof createPrivateKey>) => Buffer.from((createPublicKey(k).export({ format: 'jwk' }) as any).x, 'base64url').toString('hex');

/** order_hash: keyed, so the log does not confirm a guessed document. The key is a 32-byte mode-600 file kept by the legal team. */
export const orderHash = (orderKey: Buffer, document: Buffer) => createHmac('sha256', orderKey).update(Buffer.from('dpo2u/legal-order/v1')).update(document).digest('hex');

export function checkOrder(o: Order): string[] {
  const e: string[] = [];
  if (!isHex(o.order_id, 32)) e.push('order_id must be 16 bytes hex');
  if (!/^[A-Z]{2}-[A-Z0-9][A-Z0-9-]{1,47}$/.test(o.authority_code ?? '')) e.push('authority_code must look like BR-COAF or BR-TJSP-1VC (country, then authority)');
  if (!isHex(o.order_hash, 64)) e.push('order_hash must be sha256 hex');
  if (!ORDER_KINDS.includes(o.kind)) e.push(`kind must be one of ${ORDER_KINDS.join(', ')}`);
  if (!o.scope || !Array.isArray(o.scope.transfer_ids) || !o.scope.transfer_ids.length || !o.scope.transfer_ids.every((t) => isHex(t, 64))) e.push('scope.transfer_ids must list transfer ids (32 bytes hex)');
  if (o.kind === 'information' && (!o.scope?.parties?.length || !o.scope?.fields?.length)) e.push('an information order must name the parties and fields it asks for');
  for (const p of o.scope?.parties ?? []) if (p !== 'originator' && p !== 'beneficiary') e.push(`unknown party ${p}`);
  for (const f of o.scope?.fields ?? []) if (!['name', 'account', 'document', 'vasp'].includes(f)) e.push(`unknown field ${f}`);
  if (!(Number.isInteger(o.valid_from) && Number.isInteger(o.valid_until) && o.valid_until > o.valid_from)) e.push('valid_until must be after valid_from (unix seconds)');
  if (!Number.isInteger(o.secrecy_until) || o.secrecy_until < 0) e.push('secrecy_until must be unix seconds (0 = no secrecy)');
  return e;
}

export const VALIDATION_CHECKS = ['authenticity', 'competence', 'proportionality', 'scope_minimal'] as const;

export class LegalOrderLog {
  private entries: OrderLogEntry[] = [];
  private roster: Map<string, Actor>;

  constructor(private logPath: string, roster: Actor[], private now: () => number = () => Math.floor(Date.now() / 1000)) {
    const bad = LegalOrderLog.checkRoster(roster);
    if (bad) throw new Error(bad);
    this.roster = new Map(roster.map((a) => [a.id, a]));
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
    if (fs.existsSync(logPath)) {
      const v = LegalOrderLog.verifyLog(logPath, roster);
      if (!v.ok) throw new Error(`legal order log failed verification: ${v.error}`);
      this.entries = LegalOrderLog.read(logPath);
    }
  }

  /** One key, one person, one role: with a key under two ids (or two roles) one person could receive and approve. */
  static checkRoster(roster: Actor[]): string | undefined {
    const ids = new Set<string>(), pubs = new Set<string>();
    for (const a of roster) {
      if (!a?.id || !ROLES.includes(a.role) || !isHex(a.pub, 64)) return `roster entry ${a?.id ?? '?'} needs id, a role in ${ROLES.join('/')} and a 32-byte hex key`;
      if (ids.has(a.id)) return `roster: actor ${a.id} listed twice`;
      if (pubs.has(a.pub.toLowerCase())) return `roster: the key of ${a.id} is also another actor's (one key per person and role)`;
      ids.add(a.id); pubs.add(a.pub.toLowerCase());
    }
    return undefined;
  }

  static read(logPath: string): OrderLogEntry[] {
    return fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
  }

  /** Chain, signatures, roles, state transitions and four eyes, recomputed from the file. */
  static verifyLog(logPath: string, roster: Actor[]): { ok: boolean; entries: number; head: string; error?: string } {
    const bad = LegalOrderLog.checkRoster(roster);
    if (bad) return { ok: false, entries: 0, head: GENESIS, error: bad };
    const byId = new Map(roster.map((a) => [a.id, a]));
    const es = LegalOrderLog.read(logPath);
    const st = new Map<string, { state: OrderState; actors: Record<string, string> }>();
    let prev = GENESIS;
    for (let i = 0; i < es.length; i++) {
      const { hash, sig, ...base } = es[i];
      const fail = (error: string) => ({ ok: false, entries: es.length, head: prev, error: `${error} at ${i}` });
      if (base.seq !== i) return fail('seq mismatch');
      if (base.prev_hash !== prev) return fail('broken link');
      if (sha(prev + canonical(base)) !== hash) return fail('hash mismatch');
      const a = byId.get(base.actor);
      if (!a) return fail(`unknown actor ${base.actor}`);
      if (!verify(null, Buffer.from(hash, 'hex'), pubOf(a.pub), Buffer.from(sig, 'hex'))) return fail('bad signature');
      const why = LegalOrderLog.transitionError(st.get(base.order_id), base.event, a);
      if (why) return fail(why);
      const cur = st.get(base.order_id) ?? { state: 'RECEIVED' as OrderState, actors: {} };
      st.set(base.order_id, { state: STATE_AFTER[base.event], actors: { ...cur.actors, [base.event]: a.id } });
      prev = hash;
    }
    return { ok: true, entries: es.length, head: prev };
  }

  private static transitionError(cur: { state: OrderState; actors: Record<string, string> } | undefined, ev: Event, a: Actor): string | undefined {
    if (!ROLE_FOR[ev].includes(a.role)) return `${a.id} (${a.role}) cannot ${ev}`;
    if (ev === 'RECEIVE') return cur ? 'order already received' : undefined;
    if (!cur) return 'unknown order';
    if (!NEXT[ev].includes(cur.state)) return `${ev} not allowed in state ${cur.state}`;
    if (ev === 'APPROVE' && (a.id === cur.actors.RECEIVE || a.id === cur.actors.VALIDATE)) return 'four eyes: the approver must differ from whoever received and validated the order';
    return undefined;
  }

  private append(event: Event, order_id: string, keyFile: string, actorId: string, detail: Record<string, unknown>): OrderLogEntry {
    const a = this.roster.get(actorId);
    if (!a) throw new Error(`unknown actor ${actorId}`);
    const key = loadActorKey(keyFile);
    if (pubHexOf(key) !== a.pub) throw new Error(`key file does not belong to ${actorId}`);
    const why = LegalOrderLog.transitionError(this.stateOf(order_id), event, a);
    if (why) throw new Error(why);
    const prev = this.entries.length ? this.entries[this.entries.length - 1].hash : GENESIS;
    const base = { seq: this.entries.length, ts: this.now(), event, order_id, actor: actorId, detail, prev_hash: prev };
    const hash = sha(prev + canonical(base));
    const entry: OrderLogEntry = { ...base, hash, sig: sign(null, Buffer.from(hash, 'hex'), key).toString('hex') };
    fs.appendFileSync(this.logPath, JSON.stringify(entry) + '\n', { mode: 0o600 });
    this.entries.push(entry);
    return entry;
  }

  private stateOf(order_id: string) {
    let s: { state: OrderState; actors: Record<string, string> } | undefined;
    for (const e of this.entries) if (e.order_id === order_id) s = { state: STATE_AFTER[e.event], actors: { ...(s?.actors ?? {}), [e.event]: e.actor } };
    return s;
  }
  state(order_id: string): OrderState | undefined { return this.stateOf(order_id)?.state; }
  order(order_id: string): Order | undefined {
    return this.entries.find((e) => e.order_id === order_id && e.event === 'RECEIVE')?.detail.order as Order | undefined;
  }
  head(): string { return this.entries.length ? this.entries[this.entries.length - 1].hash : GENESIS; }
  entriesOf(order_id: string): OrderLogEntry[] { return this.entries.filter((e) => e.order_id === order_id); }

  receive(o: Omit<Order, 'order_id' | 'received_at'> & { order_id?: string }, actor: string, keyFile: string): Order {
    const order: Order = { ...o, order_id: o.order_id ?? randomBytes(16).toString('hex'), received_at: this.now() };
    const bad = checkOrder(order);
    if (bad.length) throw new Error('order: ' + bad.join('; '));
    this.append('RECEIVE', order.order_id, keyFile, actor, { order });
    return order;
  }

  /** Legal review. Every check must be answered; a failed check means REJECT, not VALIDATE. note_hash: sha256 of the reviewer's written analysis (kept off the log). */
  validate(order_id: string, checks: Record<(typeof VALIDATION_CHECKS)[number], boolean>, note_hash: string, actor: string, keyFile: string) {
    for (const c of VALIDATION_CHECKS) if (checks[c] !== true) throw new Error(`validation check ${c} not passed: reject the order instead (reject())`);
    if (!isHex(note_hash, 64)) throw new Error('note_hash must be sha256 hex of the legal analysis');
    return this.append('VALIDATE', order_id, keyFile, actor, { checks, note_hash });
  }
  approve(order_id: string, actor: string, keyFile: string) { return this.append('APPROVE', order_id, keyFile, actor, {}); }
  reject(order_id: string, reason_code: 'NOT_AUTHENTIC' | 'NOT_COMPETENT' | 'DISPROPORTIONATE' | 'OTHER', note_hash: string, actor: string, keyFile: string) {
    if (!isHex(note_hash, 64)) throw new Error('note_hash must be sha256 hex');
    return this.append('REJECT', order_id, keyFile, actor, { reason_code, note_hash });
  }
  /** action: what was done (pack produced, hold set, freeze tx...), with a hash or tx reference and no personal data. */
  execute(order_id: string, action: { type: 'pack_produced' | 'hold_set' | 'freeze_tx' | 'clawback_tx'; ref: string }, actor: string, keyFile: string) {
    const o = this.order(order_id)!;
    const t = this.now();
    if (o && (t < o.valid_from || t > o.valid_until)) throw new Error('order is outside its validity window');
    if (o && action.type === 'pack_produced' && o.kind !== 'information') throw new Error('a production pack answers an information order only');
    return this.append('EXECUTE', order_id, keyFile, actor, { action });
  }
  /** delivery: hash of the delivery receipt or protocol number from the authority. */
  respond(order_id: string, delivery_hash: string, actor: string, keyFile: string) {
    if (!isHex(delivery_hash, 64)) throw new Error('delivery_hash must be sha256 hex');
    return this.append('RESPOND', order_id, keyFile, actor, { delivery_hash });
  }
  close(order_id: string, actor: string, keyFile: string) { return this.append('CLOSE', order_id, keyFile, actor, {}); }

  /** Transfers under a preservation or freeze order, from receipt (nothing is erased while the order is reviewed) until it is rejected, closed or expires. */
  holds(now = this.now()): string[] {
    const out = new Set<string>();
    for (const e of this.entries) {
      if (e.event !== 'RECEIVE') continue;
      const o = e.detail.order as Order;
      const s = this.state(o.order_id);
      if ((o.kind === 'preservation' || o.kind === 'freeze') && s && s !== 'REJECTED' && s !== 'CLOSED' && now >= o.valid_from && now <= o.valid_until)
        o.scope.transfer_ids.forEach((t) => out.add(t));
    }
    return [...out].sort();
  }

  /** Whether the data subject may be told about the order now (LGPD art. 18 / GDPR art. 15 vs. secrecy of the investigation). */
  noticeAllowed(order_id: string, now = this.now()): boolean {
    const o = this.order(order_id);
    if (!o) throw new Error('unknown order');
    return now >= o.secrecy_until;
  }
}
