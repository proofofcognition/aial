/**
 * C2SP signed notes and checkpoints (c2sp.org/signed-note, tlog-checkpoint,
 * tlog-cosignature). Checkpoints are the only tree-head format: any C2SP
 * witness or monitor can consume them.
 */
import { noteKeyId } from "./keys.js";
import { ed25519Verify, type Signer } from "./sign.js";

export const SIG_ED25519 = 0x01;
export const SIG_COSIG_ED25519 = 0x04;

export interface Checkpoint {
  origin: string;
  tree_size: number;
  /** Raw 32-byte root hash. */
  root: Buffer;
  /** Extension lines (this library writes `aial-time <unix seconds>` and `aial-heads <base64>`). */
  extensions: string[];
}

export interface NoteSignature {
  name: string;
  keyId: Buffer;
  /** Bytes after the 4-byte key ID. */
  sig: Buffer;
}

export interface ParsedNote {
  text: string;
  signatures: NoteSignature[];
}

const NAME_RE = /^[^\s+]+$/u;

export function checkpointText(cp: Checkpoint): string {
  for (const l of [cp.origin, ...cp.extensions]) if (!l || /[\u0000-\u001f]/.test(l)) throw new Error("invalid checkpoint line");
  return [cp.origin, String(cp.tree_size), cp.root.toString("base64"), ...cp.extensions].join("\n") + "\n";
}

export function parseCheckpointText(text: string): Checkpoint {
  if (!text.endsWith("\n")) throw new Error("checkpoint text must end in a newline");
  const lines = text.slice(0, -1).split("\n");
  if (lines.length < 3) throw new Error("checkpoint needs at least 3 lines");
  const [origin, size, root, ...extensions] = lines as [string, string, string, ...string[]];
  if (!/^(0|[1-9][0-9]*)$/.test(size)) throw new Error("bad tree size");
  const rootBuf = Buffer.from(root, "base64");
  if (rootBuf.length !== 32 || rootBuf.toString("base64") !== root) throw new Error("bad root hash");
  if (extensions.some((e) => e === "")) throw new Error("empty extension line");
  return { origin, tree_size: Number(size), root: rootBuf, extensions };
}

export function extension(cp: Checkpoint, key: string): string | undefined {
  const line = cp.extensions.find((e) => e.startsWith(key + " "));
  return line?.slice(key.length + 1);
}

export function parseNote(note: string): ParsedNote {
  const split = note.lastIndexOf("\n\n");
  if (split < 0) throw new Error("note has no signature block");
  const text = note.slice(0, split + 1);
  const sigLines = note.slice(split + 2);
  if (!sigLines.endsWith("\n")) throw new Error("note must end in a newline");
  const signatures: NoteSignature[] = [];
  for (const line of sigLines.slice(0, -1).split("\n")) {
    const m = /^— (\S+) (\S+)$/u.exec(line);
    if (!m || !NAME_RE.test(m[1]!)) throw new Error(`bad signature line: ${line}`);
    const raw = Buffer.from(m[2]!, "base64");
    if (raw.length < 5 || raw.toString("base64") !== m[2]) throw new Error("bad signature encoding");
    signatures.push({ name: m[1]!, keyId: raw.subarray(0, 4), sig: raw.subarray(4) });
  }
  return { text, signatures };
}

export function formatNote(text: string, sigLines: string[]): string {
  return text + "\n" + sigLines.join("");
}

/** Ed25519 log signature (type 0x01) over the note text. */
export async function signNoteLine(text: string, signer: Signer): Promise<string> {
  const id = noteKeyId(signer.name, SIG_ED25519, signer.publicKey());
  const sig = Buffer.from(await signer.sign(Buffer.from(text, "utf8")));
  return `— ${signer.name} ${Buffer.concat([id, sig]).toString("base64")}\n`;
}

export function verifyNoteSignature(text: string, s: NoteSignature, name: string, pub: Uint8Array): boolean {
  if (s.name !== name || !s.keyId.equals(noteKeyId(name, SIG_ED25519, pub))) return false;
  return ed25519Verify(Buffer.from(text, "utf8"), s.sig, pub);
}

function cosignMessage(text: string, timestamp: number): Buffer {
  return Buffer.from(`cosignature/v1\ntime ${timestamp}\n${text}`, "utf8");
}

/** Timestamped Ed25519 checkpoint cosignature (type 0x04). */
export async function cosignLine(text: string, signer: Signer, timestamp: number): Promise<string> {
  const id = noteKeyId(signer.name, SIG_COSIG_ED25519, signer.publicKey());
  const ts = Buffer.alloc(8);
  ts.writeBigUInt64BE(BigInt(timestamp));
  const sig = Buffer.from(await signer.sign(cosignMessage(text, timestamp)));
  return `— ${signer.name} ${Buffer.concat([id, ts, sig]).toString("base64")}\n`;
}

/** Returns the cosignature's timestamp if valid, else null. */
export function verifyCosignature(text: string, s: NoteSignature, name: string, pub: Uint8Array): number | null {
  if (s.name !== name || !s.keyId.equals(noteKeyId(name, SIG_COSIG_ED25519, pub)) || s.sig.length !== 72) return null;
  const ts = Number(s.sig.readBigUInt64BE(0));
  return ed25519Verify(cosignMessage(text, ts), s.sig.subarray(8), pub) ? ts : null;
}
