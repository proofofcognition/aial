import { createHmac, randomBytes } from "node:crypto";
import { canonicalBytes } from "./canonical.js";
import { isDigest, sha256, toDigest } from "./hash.js";
import type { EventHeader, Statement } from "./types.js";

export const SPEC_VERSION = "0.3";

/** Fields the Ledger adds after the Capture Point signs. */
export const LEDGER_FIELDS = ["seq", "prev", "received_at"] as const;

const STATEMENT_REQUIRED = [
  "aial", "event_id", "capture_point", "cp_counter", "stream", "type", "authorship", "created_at", "occurred_at", "actor", "risk", "body_digest",
] as const;
const STATEMENT_OPTIONAL = [
  "subject_tag", "correlation_id", "caused_by", "model_ref", "state_root_before", "state_root_after", "buffered", "imported", "ext",
] as const;
const ALLOWED = new Set<string>([...STATEMENT_REQUIRED, ...STATEMENT_OPTIONAL, "cp_sig", ...LEDGER_FIELDS]);
/** Families whose events must commit to a body (the action's input, output, message, memory diff or model context). */
export const BODY_REQUIRED_FAMILIES = ["action", "comms", "memory", "inference", "retrieval"];
const TYPE_RE = /^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$/;
const ID_RE = /^[A-Za-z0-9._:/@+-]{1,200}$/;
const EXT_KEY_RE = /^[a-z][a-z0-9_.-]{0,63}$/;
const TAG_RE = /^hmac-sha256:[0-9a-f]{64}$/;
const GRADES = ["attested", "provider-receipted", "declared", "name-only"];

/** Problems with a statement or header; empty means well-formed. `stage` "header" also checks Ledger fields. */
export function validateEvent(h: unknown, stage: "statement" | "header" = "header"): string[] {
  const errs: string[] = [];
  if (typeof h !== "object" || h === null || Array.isArray(h)) return ["event is not an object"];
  const o = h as Record<string, unknown>;
  for (const k of Object.keys(o)) {
    if (!ALLOWED.has(k)) errs.push(`unknown field "${k}" (use ext)`);
    else if (stage === "statement" && (LEDGER_FIELDS as readonly string[]).includes(k)) errs.push(`"${k}" is set by the Ledger`);
  }
  for (const k of STATEMENT_REQUIRED) if (!(k in o)) errs.push(`missing field "${k}"`);
  if (stage === "header") for (const k of LEDGER_FIELDS) if (!(k in o)) errs.push(`missing field "${k}"`);
  if (o.aial !== SPEC_VERSION) errs.push(`aial must be "${SPEC_VERSION}"`);
  for (const k of ["event_id", "capture_point", "stream", "correlation_id", "caused_by"])
    if (k in o && (typeof o[k] !== "string" || !ID_RE.test(o[k] as string))) errs.push(`${k} must be an identifier (no spaces or free text)`);
  for (const k of ["cp_counter", ...(stage === "header" ? ["seq"] : [])])
    if (!Number.isSafeInteger(o[k]) || (o[k] as number) < 0) errs.push(`${k} must be an integer >= 0`);
  const type = o.type;
  if (typeof type !== "string" || !TYPE_RE.test(type)) errs.push("type must be dotted lowercase, e.g. action.executed");
  if (!["environment", "human", "agent"].includes(o.authorship as string)) errs.push("authorship must be environment, human or agent");
  if (!["low", "medium", "high"].includes(o.risk as string)) errs.push("risk must be low, medium or high");
  for (const k of ["created_at", "occurred_at", ...(stage === "header" ? ["received_at"] : [])])
    if (!Number.isSafeInteger(o[k]) || (o[k] as number) < 0) errs.push(`${k} must be integer Unix milliseconds`);
  if (o.body_digest !== null && !isDigest(o.body_digest)) errs.push("body_digest must be a sha256 digest or null");
  if (typeof type === "string" && BODY_REQUIRED_FAMILIES.includes(type.split(".")[0]!) && o.body_digest === null)
    errs.push(`${type.split(".")[0]}.* events must commit to a body (body_digest)`);
  if (stage === "header" && !isDigest(o.prev)) errs.push("prev must be a sha256 digest");
  for (const k of ["state_root_before", "state_root_after"]) if (k in o && !isDigest(o[k])) errs.push(`${k} must be a sha256 digest`);
  if ("subject_tag" in o && (typeof o.subject_tag !== "string" || !TAG_RE.test(o.subject_tag))) errs.push("subject_tag must be hmac-sha256:<hex>");
  for (const k of ["buffered", "imported"]) if (k in o && typeof o[k] !== "boolean") errs.push(`${k} must be a boolean`);
  const a = o.actor as Record<string, unknown> | undefined;
  if (typeof a !== "object" || a === null || Array.isArray(a)) errs.push("actor must be an object");
  else {
    if (!["agent", "human", "system"].includes(a.kind as string)) errs.push("actor.kind must be agent, human or system");
    if (typeof a.id !== "string" || !ID_RE.test(a.id)) errs.push("actor.id must be an identifier");
    for (const k of Object.keys(a)) if (k !== "kind" && k !== "id") errs.push(`unknown actor field "${k}"`);
  }
  if ("model_ref" in o) {
    const m = o.model_ref as Record<string, unknown>;
    if (typeof m !== "object" || m === null || Array.isArray(m)) errs.push("model_ref must be an object");
    else {
      if (typeof m.id !== "string" || !ID_RE.test(m.id)) errs.push("model_ref.id must be an identifier");
      if ("digest" in m && !isDigest(m.digest)) errs.push("model_ref.digest must be a sha256 digest");
      if (!GRADES.includes(m.grade as string)) errs.push(`model_ref.grade must be one of ${GRADES.join(", ")}`);
      for (const k of Object.keys(m)) if (!["id", "digest", "grade"].includes(k)) errs.push(`unknown model_ref field "${k}"`);
    }
  }
  if ("ext" in o) {
    const e = o.ext as Record<string, unknown>;
    if (typeof e !== "object" || e === null || Array.isArray(e)) errs.push("ext must be an object");
    else
      for (const [k, v] of Object.entries(e)) {
        if (!EXT_KEY_RE.test(k)) errs.push(`ext key "${k}" is not a valid name`);
        const ok = typeof v === "boolean" || Number.isSafeInteger(v) || (typeof v === "string" && (ID_RE.test(v) || isDigest(v)));
        if (!ok) errs.push(`ext.${k} must be an identifier, digest, integer or boolean (no free text)`);
      }
  }
  // Authorship rules: self.* is always the agent's own account; an unsigned event can only be agent-authored.
  if (typeof type === "string" && type.startsWith("self.") && o.authorship !== "agent") errs.push("self.* events must have authorship agent");
  if (!("cp_sig" in o) && o.authorship !== "agent") errs.push("unsigned events can only be agent-authored (provenance comes from the signing key)");
  return errs;
}

/** d = SHA-256(JCS(full header)). The Capture Point signature is part of what is chained. */
export function eventDigest(header: EventHeader): string {
  return toDigest(sha256(canonicalBytes(header)));
}

/** The statement (signed part) of a header. */
export function statementOf<T extends object>(h: T): Statement {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(h)) if (k !== "cp_sig" && !(LEDGER_FIELDS as readonly string[]).includes(k)) out[k] = v;
  return out as unknown as Statement;
}

export interface BodyCommitment {
  body_digest: string;
  salt: Buffer;
}

/** body_digest = SHA-256(salt || JCS(body)), random 16-byte salt kept with the (encrypted) body. Bodies may contain floats. */
export function commitBody(body: unknown, salt: Uint8Array = randomBytes(16)): BodyCommitment {
  if (salt.length !== 16) throw new Error("salt must be 16 bytes");
  return { body_digest: toDigest(sha256(salt, canonicalBytes(body, { allowFloats: true }))), salt: Buffer.from(salt) };
}

export function verifyBody(body: unknown, salt: Uint8Array, bodyDigest: string): boolean {
  return commitBody(body, salt).body_digest === bodyDigest;
}

/** Per-event blinded subject tag: HMAC-SHA256(subject link key, event_id). */
export function subjectTag(linkKey: Uint8Array, eventId: string): string {
  return "hmac-sha256:" + createHmac("sha256", linkKey).update(eventId, "utf8").digest("hex");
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
