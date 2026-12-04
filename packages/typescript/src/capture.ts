import { open, rename, writeFile } from "node:fs/promises";
import { canonicalBytes, canonicalize } from "./canonical.js";
import type { BodyVault, ErasureGovernor } from "./bodies.js";
import { commitBody, SPEC_VERSION, subjectTag, uuidv7, validateEvent } from "./event.js";
import { fromDigest, isDigest, sha256, toDigest, ZERO_DIGEST } from "./hash.js";
import type { LedgerClient } from "./ledger.js";
import { signObject, verifyObjectSignature, type Signer } from "./sign.js";
import { readJsonl } from "./store.js";
import type { Actor, AppendReceipt, Authorship, ModelRef, Risk, SignedStatement, Statement } from "./types.js";

/** The Ledger did not durably accept an event, and the action was not run (or its outcome could not be persisted). */
export class AuditUnavailableError extends Error {
  constructor(message: string, readonly cause?: unknown, readonly result?: unknown) {
    super(message);
    this.name = "AuditUnavailableError";
  }
}

/** Policy denied an action. The denial is recorded as action.blocked, with the reason in the (erasable) body. */
export class ActionBlockedError extends Error {
  constructor(readonly action: string, readonly reason: string) {
    super(`action "${action}" blocked: ${reason}`);
    this.name = "ActionBlockedError";
  }
}

// ---------------------------------------------------------------------------
// Write-ahead log
// ---------------------------------------------------------------------------

/** A Capture-Point-signed statement waiting for the Ledger, chained to the previous entry (or the last acknowledged ledger head). */
export interface WalEntry {
  statement: SignedStatement;
  prev: string;
  digest: string;
}

export function walDigest(prev: string, statement: SignedStatement): string {
  return toDigest(sha256(fromDigest(prev), canonicalBytes(statement)));
}

/**
 * Durable buffer for events the Ledger could not take. Lives in the Capture
 * Point's trust domain. Entries are signed and hash-chained, so a replay
 * cannot be silently edited, reordered or trimmed.
 */
export interface WriteAheadLog {
  load(): Promise<{ entries: WalEntry[]; lastCounter: number }>;
  append(e: WalEntry): Promise<void>;
  /** The first entry was accepted by the Ledger. */
  ack(digest: string, counter: number): Promise<void>;
}

/** Not durable: for tests and development only. */
export class MemoryWal implements WriteAheadLog {
  entries: WalEntry[] = [];
  private last = -1;
  async load() {
    return { entries: [...this.entries], lastCounter: this.last };
  }
  async append(e: WalEntry) {
    this.entries.push(structuredClone(e));
    this.last = Math.max(this.last, e.statement.cp_counter);
  }
  async ack(digest: string, counter: number) {
    if (this.entries[0]?.digest === digest) this.entries.shift();
    this.last = Math.max(this.last, counter);
  }
}

/** fsynced JSON Lines write-ahead log. Compacts itself when everything is acknowledged. */
export class FileWal implements WriteAheadLog {
  private pending = 0;
  constructor(private readonly path: string) {}

  async load() {
    const recs = await readJsonl<{ entry?: WalEntry; ack?: string; counter?: number }>(this.path, true);
    const entries: WalEntry[] = [];
    let lastCounter = -1;
    for (const r of recs) {
      if (r.entry) {
        entries.push(r.entry);
        lastCounter = Math.max(lastCounter, r.entry.statement.cp_counter);
      } else if (r.ack) {
        if (entries[0]?.digest === r.ack) entries.shift();
      }
      if (typeof r.counter === "number") lastCounter = Math.max(lastCounter, r.counter);
    }
    this.pending = entries.length;
    return { entries, lastCounter };
  }

  private async write(obj: unknown) {
    const fh = await open(this.path, "a");
    try {
      await fh.write(JSON.stringify(obj) + "\n");
      await fh.sync();
    } finally {
      await fh.close();
    }
  }

  async append(e: WalEntry) {
    await this.write({ entry: e });
    this.pending++;
  }

  async ack(digest: string, counter: number) {
    this.pending = Math.max(0, this.pending - 1);
    if (this.pending === 0) {
      // Everything is in the Ledger: compact to a single counter record.
      const tmp = this.path + ".tmp";
      await writeFile(tmp, JSON.stringify({ counter }) + "\n");
      const fh = await open(tmp, "r+");
      await fh.sync();
      await fh.close();
      await rename(tmp, this.path);
    } else await this.write({ ack: digest, counter });
  }
}

// ---------------------------------------------------------------------------
// Capture Point
// ---------------------------------------------------------------------------

export interface ActionRequest {
  /** Action class identifier, e.g. "tool.send_email". No free text. */
  name: string;
  risk: Risk;
  /** Arguments. Frozen and committed before the action runs; stored only if a vault is configured. */
  input?: unknown;
  /** Data subject this action concerns (never written in clear; becomes a blinded per-event tag). */
  subject?: string;
  correlation_id?: string;
  /** event_id of the inference that decided on this action. */
  caused_by?: string;
}

export type PolicyDecision = { allow: true } | { allow: false; reason: string };
/** Human-owned policy. The agent must not be able to read or change it. */
export type Policy = (a: Readonly<ActionRequest>) => PolicyDecision | Promise<PolicyDecision>;

export interface CapturePointOptions {
  /** Capture Point URI, e.g. "urn:aial:example.org:broker-eu-1". Must match its registered key. */
  id: string;
  /** The Capture Point's own key (role "capture"). Never the Ledger's key, never reachable by the agent. */
  signer: Signer;
  ledger: LedgerClient & { lastCounter?(capturePoint: string): Promise<number> };
  stream: string;
  actor: Actor;
  policy?: Policy;
  /** Where bodies are kept (encrypted per subject). Without one, bodies are committed by digest and dropped. */
  vault?: BodyVault;
  /** Durable buffer for Ledger outages. Default: in memory (development only). */
  wal?: WriteAheadLog;
  /** Max buffered events, all risk levels. Default 1000. */
  walLimit?: number;
  /** Receives every signed append receipt. Keep them outside the operator's log. */
  onReceipt?: (r: AppendReceipt) => void | Promise<void>;
  /** Called whenever an event had to be buffered. Wire this to alerting. */
  onAuditDegraded?: (err: unknown, pending: number) => void;
  clock?: () => number;
}

export interface EventInput {
  type: string;
  risk?: Risk;
  /** Who wrote the content. Default "environment"; use "agent" for the agent's own rationale, plans or goals, "human" for people. */
  authorship?: Authorship;
  actor?: Actor;
  body?: unknown;
  subject?: string;
  correlation_id?: string;
  caused_by?: string;
  model_ref?: ModelRef;
  state_root_before?: string;
  state_root_after?: string;
  ext?: Record<string, string | number | boolean>;
}

type FailMode = "block" | "buffer";

/**
 * A Capture Point (credential broker / safety gateway). It assigns event ids
 * and its own counter, signs every event with its own key, records each
 * action's request before running it and its outcome after, enforces policy,
 * and applies proportionate fail-closed:
 *
 * - high-risk requests block unless the Ledger acknowledges them;
 * - everything else is written to a durable, signed, capped write-ahead log
 *   during an outage and replayed in order;
 * - the outcome of an action inherits the action's risk and is persisted
 *   (Ledger or write-ahead log) before control returns to the agent.
 *
 * For an Independent Capture claim this must run outside the agent's trust
 * domain and hold the credentials the agent's tools need. In-process use
 * supports the Integrity claim only.
 */
export class CapturePoint {
  private queue: Promise<unknown> = Promise.resolve();
  private counter = -1;
  private entries: WalEntry[] = [];
  private lastAck = ZERO_DIGEST;
  private lastCreated = 0;
  private readonly clock: () => number;

  private constructor(private readonly o: CapturePointOptions) {
    this.clock = o.clock ?? Date.now;
  }

  /** Open a Capture Point, recovering its counter and any buffered events. Fails closed if the counter cannot be determined. */
  static async open(o: CapturePointOptions): Promise<CapturePoint> {
    const cp = new CapturePoint({ ...o, wal: o.wal ?? new MemoryWal() });
    const { entries, lastCounter } = await cp.o.wal!.load();
    let ledgerCounter = -1;
    if (cp.o.ledger.lastCounter) {
      try {
        ledgerCounter = await cp.o.ledger.lastCounter(o.id);
      } catch (err) {
        if (lastCounter < 0) throw new AuditUnavailableError("cannot determine cp_counter: Ledger unreachable and no local state", err);
      }
    }
    cp.counter = Math.max(lastCounter, ledgerCounter);
    cp.entries = entries;
    if (entries.length) {
      cp.lastAck = entries[0]!.prev;
      cp.lastCreated = entries[entries.length - 1]!.statement.created_at;
    }
    return cp;
  }

  get id(): string {
    return this.o.id;
  }
  /** Events waiting in the write-ahead log. */
  get pending(): number {
    return this.entries.length;
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  /** Run an action through policy, capture and fail-closed. */
  async run<T>(action: ActionRequest, execute: (input: unknown) => Promise<T> | T): Promise<T> {
    // Freeze what will run: the recorded input and the executed input are the same object.
    const input = action.input === undefined ? null : deepFreeze(JSON.parse(canonicalize(action.input, { allowFloats: true })));
    const common = {
      risk: action.risk, subject: action.subject, correlation_id: action.correlation_id, ext: { action: action.name },
    };
    const decision = this.o.policy ? await this.o.policy(Object.freeze({ ...action, input })) : ({ allow: true } as const);
    if (!decision.allow) {
      await this.capture({ ...common, type: "action.blocked", caused_by: action.caused_by, body: { input, reason: decision.reason } }, "buffer").catch(() => undefined);
      throw new ActionBlockedError(action.name, decision.reason);
    }
    const requested = await this.capture({ ...common, type: "action.requested", caused_by: action.caused_by, body: { input } }, action.risk === "high" ? "block" : "buffer");
    let result: T;
    try {
      result = await execute(input);
    } catch (err) {
      await this.capture({ ...common, type: "action.failed", caused_by: requested, body: { error: String(err) } }, "buffer");
      throw err;
    }
    try {
      await this.capture({ ...common, type: "action.executed", caused_by: requested, body: { output: result === undefined ? null : result } }, "buffer");
    } catch (err) {
      throw new AuditUnavailableError("action ran but its outcome could not be persisted", err, result);
    }
    return result;
  }

  /** Record a model call: what went in (context) and what came out. Returns the event_id for caused_by links. */
  recordInference(i: { model_ref: ModelRef; context: unknown; output: unknown; correlation_id?: string; caused_by?: string; subject?: string }): Promise<string> {
    return this.capture({ type: "inference.completed", risk: "low", model_ref: i.model_ref, body: { context: i.context, output: i.output }, correlation_id: i.correlation_id, caused_by: i.caused_by, subject: i.subject }, "buffer");
  }

  recordRetrieval(r: { source: string; query: unknown; results: unknown; correlation_id?: string; caused_by?: string }): Promise<string> {
    return this.capture({ type: "retrieval.performed", risk: "low", ext: { source: r.source }, body: { query: r.query, results: r.results }, correlation_id: r.correlation_id, caused_by: r.caused_by }, "buffer");
  }

  /** Record a memory write with the store's state root before and after (recomputable by an independent monitor). */
  recordMemoryChange(m: { op: "create" | "update" | "delete"; state_root_before: string; state_root_after: string; diff: unknown; subject?: string; caused_by?: string }): Promise<string> {
    if (!isDigest(m.state_root_before) || !isDigest(m.state_root_after)) throw new Error("state roots must be sha256 digests");
    return this.capture({ type: `memory.${m.op}`, risk: m.op === "delete" ? "high" : "medium", state_root_before: m.state_root_before, state_root_after: m.state_root_after, body: { diff: m.diff }, subject: m.subject, caused_by: m.caused_by }, m.op === "delete" ? "block" : "buffer");
  }

  /** Record a human approval, committing to exactly what the approver was shown. */
  recordApproval(a: { approver: Actor; shown: unknown; decision: "approved" | "rejected"; caused_by?: string }): Promise<string> {
    return this.capture({ type: "human.approval", risk: "high", actor: a.approver, ext: { decision: a.decision }, body: { shown: a.shown }, caused_by: a.caused_by }, "block");
  }

  /** Record any other event under the same rules. High risk blocks; everything else may buffer. */
  recordEvent(e: EventInput): Promise<string> {
    return this.capture(e, (e.risk ?? "low") === "high" ? "block" : "buffer");
  }

  /** Lawful erasure: governance checks, then a privacy.erasure event (blinded tag), then key destruction. */
  async eraseSubject(governor: ErasureGovernor, subject: string, approvals: string[], legalBasis: string): Promise<string> {
    await governor.check(subject, approvals);
    const id = await this.capture({ type: "privacy.erasure", risk: "high", subject, ext: { legal_basis: legalBasis }, body: { approvals: [...new Set(approvals)].sort() } }, "block");
    await governor.erase(subject, approvals);
    return id;
  }

  /** Replay buffered events into the Ledger, in order. */
  flush(): Promise<number> {
    return this.exclusive(() => this.flushLocked());
  }

  private async flushLocked(): Promise<number> {
    if (!this.entries.length) return 0;
    // Verify the buffer from its first entry: signatures and chain intact.
    let prev = this.entries[0]!.prev;
    for (const e of this.entries) {
      if (e.prev !== prev || e.digest !== walDigest(prev, e.statement) || !verifyObjectSignature(e.statement, this.o.signer.publicKey(), "cp_sig"))
        throw new Error("write-ahead log was modified");
      prev = e.digest;
    }
    let n = 0;
    while (this.entries.length) {
      const e = this.entries[0]!;
      const r = await this.o.ledger.submit(e.statement);
      await this.accepted(r, e.statement);
      await this.o.wal!.ack(e.digest, e.statement.cp_counter);
      this.entries.shift();
      n++;
    }
    return n;
  }

  private async accepted(r: AppendReceipt, s: SignedStatement): Promise<void> {
    if (r.event_id !== s.event_id) throw new Error("Ledger receipt is for a different event");
    this.lastAck = r.digest;
    await this.o.onReceipt?.(r);
  }

  private capture(e: EventInput, mode: FailMode): Promise<string> {
    return this.exclusive(async () => {
      const now = this.clock();
      const created = Math.max(now, this.lastCreated + 1);
      const event_id = uuidv7(created);
      const stmt: Statement = {
        aial: SPEC_VERSION, event_id, capture_point: this.o.id, cp_counter: this.counter + 1, stream: this.o.stream,
        type: e.type, authorship: e.authorship ?? (e.type.startsWith("self.") ? "agent" : e.actor?.kind === "human" ? "human" : "environment"),
        created_at: created, occurred_at: now, actor: e.actor ?? this.o.actor, risk: e.risk ?? "low",
        body_digest: null,
      };
      if (e.body !== undefined) {
        const c = commitBody(e.body);
        stmt.body_digest = c.body_digest;
        if (this.o.vault) await this.o.vault.put(c.body_digest, e.body, c.salt, e.subject);
      }
      if (e.subject !== undefined) {
        if (!this.o.vault) throw new Error("subject tags need a BodyVault (for per-subject link keys)");
        stmt.subject_tag = subjectTag(await this.o.vault.linkKey(e.subject), event_id);
      }
      for (const k of ["correlation_id", "caused_by", "model_ref", "state_root_before", "state_root_after", "ext"] as const)
        if (e[k] !== undefined) (stmt as unknown as Record<string, unknown>)[k] = e[k];

      let signed = await signObject(stmt as SignedStatement, this.o.signer, "cp_sig");
      const problems = validateEvent(signed, "statement");
      if (problems.length) throw new Error(`invalid event: ${problems.join("; ")}`);

      try {
        if (this.entries.length) await this.flushLocked();
        const r = await this.o.ledger.submit(signed);
        this.counter = stmt.cp_counter;
        this.lastCreated = created;
        await this.accepted(r, signed);
        return event_id;
      } catch (err) {
        if ((err as Error).name === "LedgerRejected" || (err as Error).message === "write-ahead log was modified") throw err;
        if (mode === "block") throw new AuditUnavailableError("Ledger did not acknowledge a high-risk event; action not executed", err);
        if (this.entries.length >= (this.o.walLimit ?? 1000)) throw new AuditUnavailableError("write-ahead log is full; event not recorded", err);
        signed = await signObject({ ...stmt, buffered: true } as SignedStatement, this.o.signer, "cp_sig");
        const prev = this.entries.length ? this.entries[this.entries.length - 1]!.digest : this.lastAck;
        const entry: WalEntry = { statement: signed, prev, digest: walDigest(prev, signed) };
        await this.o.wal!.append(entry);
        this.entries.push(entry);
        this.counter = stmt.cp_counter;
        this.lastCreated = created;
        this.o.onAuditDegraded?.(err, this.entries.length);
        return event_id;
      }
    });
  }
}

function deepFreeze<T>(v: T): T {
  if (v && typeof v === "object") {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

/**
 * Wrap a map of tool functions so every call goes through a Capture Point.
 * Works with plain async functions and with `{ execute }` tool objects.
 * Risk comes from this human-owned map, not from the agent. Unlisted tools
 * default to "medium" (outbound effects), as Draft 0.3 recommends.
 */
export function guardTools<T extends Record<string, unknown>>(
  cp: CapturePoint,
  tools: T,
  risk: Partial<Record<keyof T, Risk>> = {},
  defaultRisk: Risk = "medium",
): T {
  const out: Record<string, unknown> = {};
  for (const [name, tool] of Object.entries(tools)) {
    const r = risk[name as keyof T] ?? defaultRisk;
    const wrap = (fn: (...a: unknown[]) => unknown) => (...args: unknown[]) =>
      cp.run({ name: `tool.${name}`, risk: r, input: args.length === 1 ? args[0] : args }, (frozen) =>
        args.length === 1 ? fn(frozen) : fn(...(frozen as unknown[])));
    if (typeof tool === "function") out[name] = wrap(tool as (...a: unknown[]) => unknown);
    else if (tool && typeof tool === "object" && typeof (tool as { execute?: unknown }).execute === "function") {
      const t = tool as { execute: (...a: unknown[]) => unknown };
      out[name] = { ...t, execute: wrap(t.execute.bind(t)) };
    } else out[name] = tool;
  }
  return out as T;
}

