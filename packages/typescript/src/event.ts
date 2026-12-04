import { randomBytes } from "node:crypto";
import { canonicalBytes } from "./canonical.js";
import { digestObject, isDigest, sha256, toDigest } from "./hash.js";
import type { EventHeader } from "./types.js";

export const SPEC_VERSION = "0.2" as const;

const REQUIRED = [
  "aial", "stream", "seq", "event_id", "type", "tier", "capture_point", "occurred_at",
  "received_at", "actor", "risk", "body_digest", "prev",
] as const;
const OPTIONAL = ["subject_ref", "correlation_id", "body_uri", "ext", "sig"] as const;
const ALLOWED = new Set<string>([...REQUIRED, ...OPTIONAL]);
const ACTOR_FIELDS = new Set(["kind", "id", "model_digest", "policy_digest"]);
/** Core types are `family.name`; vendor types use a reverse-DNS prefix, e.g. `com.example.widget.spun`. */
const TYPE_RE = /^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$/;
const TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

/** Returns a list of problems; empty means the header is well-formed. */
export function validateHeader(h: unknown): string[] {
  const errs: string[] = [];
  if (typeof h !== "object" || h === null || Array.isArray(h)) return ["header is not an object"];
  const o = h as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!ALLOWED.has(k)) errs.push(`unknown field "${k}" (use ext)`);
  for (const k of REQUIRED) if (!(k in o)) errs.push(`missing field "${k}"`);
  if (o.aial !== SPEC_VERSION) errs.push(`aial must be "${SPEC_VERSION}"`);
  for (const k of ["stream", "event_id", "capture_point", "subject_ref", "correlation_id", "body_uri"])
    if (k in o && (typeof o[k] !== "string" || (o[k] as string).length === 0)) errs.push(`${k} must be a non-empty string`);
  if (!Number.isSafeInteger(o.seq) || (o.seq as number) < 0) errs.push("seq must be an integer >= 0");
  if (typeof o.type !== "string" || !TYPE_RE.test(o.type)) errs.push("type must be dotted lowercase, e.g. action.executed");
  if (o.tier !== "A" && o.tier !== "B") errs.push('tier must be "A" or "B"');
  if (!["low", "medium", "high"].includes(o.risk as string)) errs.push("risk must be low, medium or high");
  for (const k of ["occurred_at", "received_at"])
    if (typeof o[k] !== "string" || !TS_RE.test(o[k] as string)) errs.push(`${k} must be an RFC 3339 UTC timestamp`);
  if (o.body_digest !== null && !isDigest(o.body_digest)) errs.push("body_digest must be a sha256 digest or null");
  if (!isDigest(o.prev)) errs.push("prev must be a sha256 digest");
  const a = o.actor as Record<string, unknown> | undefined;
  if (typeof a !== "object" || a === null || Array.isArray(a)) errs.push("actor must be an object");
  else {
    if (!["agent", "human", "system"].includes(a.kind as string)) errs.push("actor.kind must be agent, human or system");
    if (typeof a.id !== "string" || !a.id) errs.push("actor.id must be a non-empty string");
    for (const k of Object.keys(a)) if (!ACTOR_FIELDS.has(k)) errs.push(`unknown actor field "${k}"`);
    for (const k of ["model_digest", "policy_digest"])
      if (k in a && !isDigest(a[k])) errs.push(`actor.${k} must be a sha256 digest`);
  }
  if ("ext" in o && (typeof o.ext !== "object" || o.ext === null || Array.isArray(o.ext))) errs.push("ext must be an object");
  // Tier rule: agent-authored content is always Tier B.
  if (o.tier === "A" && a && (a as Record<string, unknown>).kind === "agent" && typeof o.type === "string" && o.type.startsWith("self."))
    errs.push("self.* events are agent self-reports and must be tier B");
  return errs;
}

/** d_n = SHA-256(JCS(header without sig)). */
export function eventDigest(header: EventHeader): string {
  return digestObject(header);
}

export interface BodyCommitment {
  body_digest: string;
  salt: Buffer;
}

/** body_digest = SHA-256(salt || JCS(body)), with a random 16-byte salt kept beside the body. */
export function commitBody(body: unknown, salt: Uint8Array = randomBytes(16)): BodyCommitment {
  if (salt.length !== 16) throw new Error("salt must be 16 bytes");
  return { body_digest: toDigest(sha256(salt, canonicalBytes(body))), salt: Buffer.from(salt) };
}

export function verifyBody(body: unknown, salt: Uint8Array, bodyDigest: string): boolean {
  return commitBody(body, salt).body_digest === bodyDigest;
}

/** UUIDv7 (RFC 9562): time-ordered unique ids. */
export function uuidv7(now: number = Date.now()): string {
  const b = randomBytes(16);
  b.writeUIntBE(now, 0, 6);
  b[6] = (b[6]! & 0x0f) | 0x70;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = b.toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
