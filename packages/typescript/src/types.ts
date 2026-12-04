/** Who authored the content: the environment (tool results, the world), a human, or the agent itself. */
export type Authorship = "environment" | "human" | "agent";
/**
 * Where the event came from, derived from the key that signed it, never from a field:
 * "captured" (a registered Capture Point key), "infra" (a registered infrastructure key,
 * e.g. a deploy pipeline), "agent" (unsigned, submitted by the agent).
 */
export type Provenance = "captured" | "infra" | "agent";
export type Risk = "low" | "medium" | "high";
export type ActorKind = "agent" | "human" | "system";
/** How strongly the model identity is evidenced. Verdicts print the grade. */
export type ModelGrade = "attested" | "provider-receipted" | "declared" | "name-only";

export interface Signature {
  /** Key name of the signing key, as registered in the trust policy. */
  kid: string;
  alg: "EdDSA";
  value: string;
}

export interface Actor {
  kind: ActorKind;
  id: string;
}

export interface ModelRef {
  id: string;
  digest?: string;
  grade: ModelGrade;
}

/**
 * The part of an event the Capture Point signs. Everything here is set by the
 * Capture Point, never by the agent or the Ledger.
 */
export interface Statement {
  aial: string;
  event_id: string;
  capture_point: string;
  /** Strictly increasing per Capture Point, starting at 0. Gaps mean lost events. */
  cp_counter: number;
  stream: string;
  type: string;
  authorship: Authorship;
  /** Unix ms when the Capture Point created this statement. Strictly monotonic per Capture Point. */
  created_at: number;
  /** Unix ms when the captured thing happened, from the Capture Point clock. */
  occurred_at: number;
  actor: Actor;
  risk: Risk;
  body_digest: string | null;
  /** HMAC(subject link key, event_id): unlinkable once the subject's keys are erased. */
  subject_tag?: string;
  correlation_id?: string;
  /** event_id of the event that caused this one (e.g. the inference that chose an action). */
  caused_by?: string;
  model_ref?: ModelRef;
  state_root_before?: string;
  state_root_after?: string;
  /** Written to the Capture Point's write-ahead log first, replayed later. */
  buffered?: boolean;
  /** Imported or backfilled history, not captured live. */
  imported?: boolean;
  ext?: Record<string, string | number | boolean>;
}

/** A full event header: the statement, its Capture Point signature, and the Ledger's fields. */
export interface EventHeader extends Statement {
  cp_sig?: Signature;
  seq: number;
  prev: string;
  /** Unix time in ms, from the Ledger clock. */
  received_at: number;
}

export interface SignedStatement extends Statement {
  cp_sig?: Signature;
}

export interface StoredEvent {
  index: number;
  digest: string;
  header: EventHeader;
}

export interface StreamHead {
  seq: number;
  digest: string;
}

/** Signed by the Ledger when it accepts an event; held by the Capture Point, outside the operator's log. */
export interface AppendReceipt {
  aial: string;
  ledger: string;
  event_id: string;
  index: number;
  digest: string;
  received_at: number;
  /** Unix ms. The event MUST be in a checkpoint signed at or before this time (maximum merge delay). */
  merge_deadline: number;
  sig?: Signature;
}

/** Private per-checkpoint record: stream heads behind the public `aial-heads` commitment. */
export interface PrivateHeads {
  tree_size: number;
  heads: Record<string, StreamHead>;
  salt: string;
}

/** A timestamp from a Timestamper (chain anchor, RFC 3161, OpenTimestamps). Existence only. */
export interface TimestampReceipt {
  aial: string;
  ledger: string;
  tree_size: number;
  checkpoint_digest: string;
  timestamper: string;
  receipt: Record<string, unknown>;
}
