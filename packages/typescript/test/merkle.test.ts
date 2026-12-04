import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { CompactRange, consistencyProof, inclusionProof, merkleRoot, verifyConsistency, verifyInclusion } from "../src/index.js";

const leaf = (i: number) => createHash("sha256").update(`leaf-${i}`).digest();
const leaves = (n: number) => Array.from({ length: n }, (_, i) => leaf(i));

test("empty tree root is SHA-256 of the empty string", () => {
  assert.equal(merkleRoot([]).toString("hex"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("compact range matches the full root at every size up to 70", () => {
  const r = new CompactRange();
  assert.ok(r.root().equals(merkleRoot([])));
  const ls = leaves(70);
  for (let n = 1; n <= 70; n++) {
    r.append(ls[n - 1]!);
    assert.ok(r.root().equals(merkleRoot(ls.slice(0, n))), `n=${n}`);
  }
});

test("inclusion proofs verify for every leaf of trees 1..33, and fail when tampered", () => {
  for (let n = 1; n <= 33; n++) {
    const ls = leaves(n);
    const root = merkleRoot(ls);
    for (let i = 0; i < n; i++) {
      const p = inclusionProof(i, ls);
      assert.ok(verifyInclusion(ls[i]!, i, n, p, root), `n=${n} i=${i}`);
      assert.ok(!verifyInclusion(leaf(999), i, n, p, root));
    }
  }
});

test("consistency proofs verify for all 0 < m <= n <= 33, and fail for a rewritten prefix", () => {
  for (let n = 1; n <= 33; n++) {
    const ls = leaves(n);
    const newRoot = merkleRoot(ls);
    for (let m = 1; m <= n; m++) {
      const p = consistencyProof(m, ls);
      assert.ok(verifyConsistency(m, n, merkleRoot(ls.slice(0, m)), newRoot, p), `m=${m} n=${n}`);
      const forged = [...ls.slice(0, m)];
      forged[0] = leaf(999);
      assert.ok(!verifyConsistency(m, n, merkleRoot(forged), newRoot, p));
    }
  }
});
