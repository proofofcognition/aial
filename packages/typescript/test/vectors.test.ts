import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  canonicalize, commitBody, consistencyProof, digestObject, Ed25519Signer, eventDigest, fromDigest, inclusionProof,
  merkleRoot, toDigest, verifyConsistency, verifyInclusion, verifyLedger, verifyObjectSignature,
} from "../src/index.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const V: any = JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "..", "..", "spec", "test-vectors", "v0.2.json"), "utf8"));
const keys = (o: Record<string, string>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, Buffer.from(v, "base64url")]));

test("vectors: JCS", () => {
  for (const c of V.jcs) assert.equal(canonicalize(c.input), c.canonical);
  for (const c of V.jcs_must_reject) assert.throws(() => canonicalize(c));
});

test("vectors: body commitment", () => {
  const b = V.body_commitment;
  assert.equal(commitBody(b.body, Buffer.from(b.salt_hex, "hex")).body_digest, b.body_digest);
});

test("vectors: Merkle roots and proofs", () => {
  for (const t of V.merkle) {
    const leaves = t.leaves.map(fromDigest);
    assert.equal(toDigest(merkleRoot(leaves)), t.root);
    for (const p of t.inclusion) {
      assert.deepEqual(inclusionProof(p.index, leaves).map(toDigest), p.proof);
      assert.ok(verifyInclusion(leaves[p.index], p.index, leaves.length, p.proof.map(fromDigest), fromDigest(t.root)));
    }
    for (const c of t.consistency) {
      assert.deepEqual(consistencyProof(c.old_size, leaves).map(toDigest), c.proof);
      assert.ok(verifyConsistency(c.old_size, leaves.length, fromDigest(c.old_root), fromDigest(t.root), c.proof.map(fromDigest)));
    }
  }
});

test("vectors: signing key and event", () => {
  const s = Ed25519Signer.fromSeed(V.signing.kid, Buffer.from(V.signing.seed_hex, "hex"));
  assert.equal(s.publicKey().toString("base64url"), V.signing.public_key);
  assert.equal(eventDigest(V.event.header), V.event.digest);
  const { sig: _s, ...unsigned } = V.event.header;
  assert.equal(canonicalize(unsigned), V.event.canonical);
  assert.ok(verifyObjectSignature(V.event.header, { [V.signing.kid]: s.publicKey() }));
});

test("vectors: full ledger and tampered variants", async () => {
  const pk = keys(V.ledger.public_keys);
  const r = await verifyLedger({ events: V.ledger.events, checkpoints: V.ledger.checkpoints, publicKeys: pk });
  assert.equal(r.verdict, "valid", r.errors.join("\n"));
  assert.deepEqual(V.ledger.checkpoints.map(digestObject), V.ledger.checkpoint_digests);
  for (const v of V.ledger_variants) {
    const rv = await verifyLedger({ events: v.events, checkpoints: v.checkpoints, publicKeys: pk });
    assert.equal(rv.verdict, v.expected_verdict, v.name);
  }
});
