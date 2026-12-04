import { canonicalize } from "./canonical.js";
import { sha256, toDigest, ZERO_DIGEST } from "./hash.js";
import type { AppendInput, LedgerWriter } from "./ledger.js";
import type { Actor, Risk } from "./types.js";

/** Thrown when a high-risk action cannot be durably recorded, so it was not executed. */
export class AuditUnavailableError extends Error {
  constructor(message: string, readonly cause?: unknown) {
    super(message);
    this.name = "AuditUnavailableError";
  }
}

/** Thrown when policy denies an action. The denial is recorded as action.blocked. */
export class ActionBlockedError extends Error {
  constructor(readonly action: string, readonly reason: string) {
    super(`action "${action}" blocked: ${reason}`);
    this.name = "ActionBlockedError";
  }
}

export interface ActionRequest {
  /** Identifier of the action class, e.g. "tool.send_email". No free text. */
  name: string;
  risk: Risk;
  /** Arguments. Only recorded (as an erasable body) when captureBodies is on. */
  input?: unknown;
  subject_ref?: string;
  correlation_id?: string;
}

export type PolicyDecision = { allow: true } | { allow: false; reason: string };
export type Policy = (a: ActionRequest) => PolicyDecision | Promise<PolicyDecision>;

export interface CapturePointOptions {
  ledger: LedgerWriter;
  /** URI of this Capture Point, e.g. "urn:aial:example.org:gateway-eu-1". */
  id: string;
  stream: string;
  actor: Actor;
  /** Human-owned policy. The agent must not be able to change it. */
  policy?: Policy;
  /** Record action inputs and outputs as erasable bodies (needs a Ledger with a BodyStore). */
  captureBodies?: boolean;
  /** Max buffered events for medium-risk actions while the Ledger is down. Default 1000. */
  mediumRiskBufferLimit?: number;
  /** Called whenever a write had to be buffered. Wire this to your alerting. */
  onAuditDegraded?: (err: unknown, pending: number) => void;
}

interface Buffered {
  input: AppendInput;
  prev: string;
  digest: string;
}

/**
 * A Capture Point (safety gateway) wraps every action the agent can take:
 * it checks policy, records the request before running it, then records the
 * outcome. Implements proportionate fail-closed (Draft 0.2 Part 10):
 *
 * - high risk: if the Ledger does not acknowledge, the action does not run;
 * - medium risk: buffer locally up to a limit, then block;
 * - low risk: buffer and continue.
 *
 * The local buffer is hash-chained so a replay cannot be silently edited.
 */
export class CapturePoint {
  private buffer: Buffered[] = [];
  private bufferHead = ZERO_DIGEST;

  constructor(private readonly o: CapturePointOptions) {}

  get pending(): number {
    return this.buffer.length;
  }

  async run<T>(action: ActionRequest, execute: () => Promise<T> | T): Promise<T> {
    const base = {
      stream: this.o.stream,
      capture_point: this.o.id,
      actor: this.o.actor,
      risk: action.risk,
      ext: { action: action.name },
      ...(action.subject_ref !== undefined && { subject_ref: action.subject_ref }),
      ...(action.correlation_id !== undefined && { correlation_id: action.correlation_id }),
    };
    const body = (b: unknown) => (this.o.captureBodies && b !== undefined ? { body: b } : {});

    const decision = this.o.policy ? await this.o.policy(action) : ({ allow: true } as const);
    if (!decision.allow) {
      await this.record({ ...base, type: "action.blocked", ext: { action: action.name, reason: decision.reason } }, action.risk);
      throw new ActionBlockedError(action.name, decision.reason);
    }

    await this.record({ ...base, type: "action.requested", ...body(action.input) }, action.risk);
    let result: T;
    try {
      result = await execute();
    } catch (err) {
      await this.record({ ...base, type: "action.failed", ...body({ error: String(err) }) }, "low");
      throw err;
    }
    // The action already happened: never block now, buffer if needed.
    await this.record({ ...base, type: "action.executed", ...body(result === undefined ? undefined : { output: result }) }, "low");
    return result;
  }

  /** Record a non-action event (memory change, goal change, human override...) with the same fail-closed rules. */
  async recordEvent(input: Omit<AppendInput, "stream" | "capture_point" | "actor"> & { actor?: Actor }): Promise<void> {
    await this.record({ stream: this.o.stream, capture_point: this.o.id, actor: this.o.actor, ...input }, input.risk ?? "low");
  }

  /** Replay buffered events into the Ledger, in order. Returns how many were written. */
  async flush(): Promise<number> {
    let n = 0;
    let prev = ZERO_DIGEST;
    for (const b of this.buffer) {
      if (b.prev !== prev || b.digest !== chain(prev, b.input)) throw new Error("local audit buffer was modified");
      prev = b.digest;
    }
    while (this.buffer.length) {
      await this.o.ledger.append(this.buffer[0]!.input);
      this.buffer.shift();
      n++;
    }
    this.bufferHead = ZERO_DIGEST;
    return n;
  }

  private async record(input: AppendInput, risk: Risk): Promise<void> {
    if (this.buffer.length === 0) {
      try {
        await this.o.ledger.append(input);
        return;
      } catch (err) {
        return this.degrade(input, risk, err);
      }
    }
    // Keep order: once anything is buffered, try to drain first.
    try {
      await this.flush();
      await this.o.ledger.append(input);
    } catch (err) {
      this.degrade(input, risk, err);
    }
  }

  private degrade(input: AppendInput, risk: Risk, err: unknown): void {
    if (risk === "high") throw new AuditUnavailableError("Ledger did not acknowledge a high-risk event; action not executed", err);
    if (risk === "medium" && this.buffer.length >= (this.o.mediumRiskBufferLimit ?? 1000))
      throw new AuditUnavailableError("audit buffer full; medium-risk action not executed", err);
    const occurred = { ...input, occurred_at: input.occurred_at ?? new Date().toISOString() };
    const digest = chain(this.bufferHead, occurred);
    this.buffer.push({ input: occurred, prev: this.bufferHead, digest });
    this.bufferHead = digest;
    this.o.onAuditDegraded?.(err, this.buffer.length);
  }
}

function chain(prev: string, input: AppendInput): string {
  return toDigest(sha256(Buffer.from(prev), Buffer.from(canonicalize(input as unknown))));
}

/**
 * Wrap a map of tool functions so every call goes through a Capture Point.
 * Works with any framework whose tools are plain async functions (or objects
 * with an `execute` function, as in several agent SDKs).
 *
 *   const tools = guardTools(cp, { search, sendEmail }, { sendEmail: "high" });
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
      cp.run({ name: `tool.${name}`, risk: r, input: args.length === 1 ? args[0] : args }, () => fn(...args));
    if (typeof tool === "function") out[name] = wrap(tool as (...a: unknown[]) => unknown);
    else if (tool && typeof tool === "object" && typeof (tool as { execute?: unknown }).execute === "function") {
      const t = tool as { execute: (...a: unknown[]) => unknown };
      out[name] = { ...t, execute: wrap(t.execute.bind(t)) };
    } else out[name] = tool;
  }
  return out as T;
}
