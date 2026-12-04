/** Merkle trees per RFC 9162 §2.1 (Certificate Transparency v2). */
import { sha256 } from "./hash.js";

const LEAF = Buffer.from([0x00]);
const NODE = Buffer.from([0x01]);

export const leafHash = (leaf: Uint8Array): Buffer => sha256(LEAF, leaf);
export const nodeHash = (l: Uint8Array, r: Uint8Array): Buffer => sha256(NODE, l, r);

/** Largest power of two strictly less than n (n >= 2). */
function split(n: number): number {
  let k = 1;
  while (k << 1 < n) k <<= 1;
  return k;
}

export function merkleRoot(leaves: Uint8Array[]): Buffer {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  if (leaves.length === 1) return leafHash(leaves[0]!);
  const k = split(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/** Audit path for leaf `index` (RFC 9162 §2.1.3.1), ordered from the leaf upward. */
export function inclusionProof(index: number, leaves: Uint8Array[]): Buffer[] {
  if (index < 0 || index >= leaves.length) throw new RangeError("leaf index out of range");
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  if (index < k) return [...inclusionProof(index, leaves.slice(0, k)), merkleRoot(leaves.slice(k))];
  return [...inclusionProof(index - k, leaves.slice(k)), merkleRoot(leaves.slice(0, k))];
}

/** Verify an inclusion proof (RFC 9162 §2.1.3.2). */
export function verifyInclusion(
  leaf: Uint8Array,
  index: number,
  treeSize: number,
  proof: Uint8Array[],
  root: Uint8Array,
): boolean {
  if (index < 0 || index >= treeSize) return false;
  let fn = index;
  let sn = treeSize - 1;
  let r: Buffer = leafHash(leaf);
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && Buffer.compare(r, Buffer.from(root)) === 0;
}

/** Consistency proof that the tree of size `m` is a prefix of the tree over `leaves` (RFC 9162 §2.1.4.1). */
export function consistencyProof(m: number, leaves: Uint8Array[]): Buffer[] {
  const n = leaves.length;
  if (m < 0 || m > n) throw new RangeError("old size out of range");
  if (m === 0 || m === n) return [];
  return subproof(m, leaves, true);
}

function subproof(m: number, d: Uint8Array[], b: boolean): Buffer[] {
  const n = d.length;
  if (m === n) return b ? [] : [merkleRoot(d)];
  const k = split(n);
  if (m <= k) return [...subproof(m, d.slice(0, k), b), merkleRoot(d.slice(k))];
  return [...subproof(m - k, d.slice(k), false), merkleRoot(d.slice(0, k))];
}

/** Verify a consistency proof between two tree heads (RFC 9162 §2.1.4.2). */
export function verifyConsistency(
  m: number,
  n: number,
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  proof: Uint8Array[],
): boolean {
  const eq = (a: Uint8Array, b: Uint8Array) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
  if (m < 0 || m > n) return false;
  if (m === n) return proof.length === 0 && eq(oldRoot, newRoot);
  if (m === 0) return proof.length === 0;
  let path = proof.map((p) => Buffer.from(p));
  if ((m & (m - 1)) === 0) path = [Buffer.from(oldRoot), ...path];
  if (path.length === 0) return false;
  let fn = m - 1;
  let sn = n - 1;
  while (fn % 2 === 1) {
    fn >>= 1;
    sn >>= 1;
  }
  let fr: Buffer = path[0]!;
  let sr: Buffer = path[0]!;
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (fn % 2 === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && eq(fr, oldRoot) && eq(sr, newRoot);
}

/**
 * Compact range over a growing log: O(log n) memory, O(log n) per append, and
 * the RFC 9162 root at any time without rereading old leaves.
 */
export class CompactRange {
  private nodes: { size: number; hash: Buffer }[] = [];
  private n = 0;

  get size(): number {
    return this.n;
  }

  append(leaf: Uint8Array): void {
    let node = { size: 1, hash: leafHash(leaf) };
    while (this.nodes.length && this.nodes[this.nodes.length - 1]!.size === node.size) {
      const left = this.nodes.pop()!;
      node = { size: left.size * 2, hash: nodeHash(left.hash, node.hash) };
    }
    this.nodes.push(node);
    this.n++;
  }

  root(): Buffer {
    if (this.n === 0) return sha256(new Uint8Array(0));
    let r = this.nodes[this.nodes.length - 1]!.hash;
    for (let i = this.nodes.length - 2; i >= 0; i--) r = nodeHash(this.nodes[i]!.hash, r);
    return r;
  }
}
