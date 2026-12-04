export type Tier = "A" | "B";
export type Risk = "low" | "medium" | "high";
export type ActorKind = "agent" | "human" | "system";

export interface Signature {
  kid: string;
  alg: "EdDSA";
  value: string;
}

export interface Actor {
  kind: ActorKind;
  id: string;
  model_digest?: string;
  policy_digest?: string;
}

export interface EventHeader {
  aial: "0.2";
  stream: string;
  seq: number;
  event_id: string;
  type: string;
  tier: Tier;
  capture_point: string;
  occurred_at: string;
  received_at: string;
  actor: Actor;
  risk: Risk;
  body_digest: string | null;
  prev: string;
  subject_ref?: string;
  correlation_id?: string;
  body_uri?: string;
  ext?: Record<string, unknown>;
  sig?: Signature;
}

/** An event as stored in the ledger: its global log index, header and digest. */
export interface StoredEvent {
  index: number;
  digest: string;
  header: EventHeader;
}

export interface StreamHead {
  seq: number;
  digest: string;
}

/**
 * A signed tree head over the whole log: `root` is the RFC 9162 Merkle root of
 * event digests [0, tree_size). Successive checkpoints are linked by digest
 * and provably consistent (RFC 9162 consistency proofs).
 */
export interface Checkpoint {
  aial: "0.2";
  ledger: string;
  cp_seq: number;
  prev_checkpoint: string;
  tree_size: number;
  root: string;
  streams: Record<string, StreamHead>;
  created_at: string;
  sig?: Signature;
}

/** Evidence that a Witness saw a checkpoint digest (Draft 0.2 §6.3). */
export interface WitnessReceipt {
  aial: "0.2";
  ledger: string;
  cp_seq: number;
  checkpoint_digest: string;
  witness: string;
  receipt: Record<string, unknown>;
}
