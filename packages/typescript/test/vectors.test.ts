import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  canonicalize, commitBody, consistencyProof, cosignLine, Ed25519Signer, eventDigest, inclusionProof, merkleRoot, noteKeyId, parseNote,
  signNoteLine, signObject, statementOf, subjectTag, toDigest, fromDigest, verifyLedger, type SignedStatement,
} from "../src/index.js";

const V = JSON.parse(readFileSync(join(import.meta.dirname, "..", "..", "..", "..", "spec", "test-vectors", "v0.3.json"), "utf8"));
const hex = (s: string) => Buffer.from(s, "hex");

test("vectors: canonical JSON", () => {
  for (const c of V.jcs) assert.equal(canonicalize(c.input), c.canonical);
  for (const c of V.jcs_floats) assert.equal(canonicalize(c.input, { allowFloats: true }), c.canonical);
  for (const c of V.jcs_header_must_reject) assert.throws(() => canonicalize(c));
});

test("vectors: body commitment and subject tag", () => {
  const b = V.body_commitment;
  assert.equal(commitBody(b.body, hex(b.salt_hex)).body_digest, b.body_digest);
  const s = V.subject_tag;
  assert.equal(subjectTag(hex(s.link_key_hex), s.event_id), s.subject_tag);
});

test("vectors: Merkle roots and proofs", () => {
  for (const t of V.merkle) {
    const leaves = t.leaves.map(fromDigest);
    assert.equal(toDigest(merkleRoot(leaves)), t.root);
    for (const p of t.inclusion) assert.deepEqual(inclusionProof(p.index, leaves).map(toDigest), p.proof);
    for (const c of t.consistency) assert.deepEqual(consistencyProof(c.old_size, leaves).map(toDigest), c.proof);
  }
});

test("vectors: keys, note signatures and cosignatures are byte-exact", async () => {
  const k = V.keys;
  const ledger = Ed25519Signer.fromSeed(k.ledger.name, hex(k.ledger.seed_hex));
  assert.equal(ledger.publicKey().toString("base64url"), k.ledger.public_key);
  assert.equal(noteKeyId(ledger.name, 1, ledger.publicKey()).toString("hex"), k.ledger.note_key_id_hex);
  const w = Ed25519Signer.fromSeed(k.witnesses[0].name, hex(k.witnesses[0].seed_hex));
  assert.equal(noteKeyId(w.name, 4, w.publicKey()).toString("hex"), k.witnesses[0].cosig_key_id_hex);
  assert.equal(await signNoteLine(V.note.text, ledger), V.note.log_signature_line);
  assert.equal(await cosignLine(V.note.text, w, V.note.cosignature_timestamp), V.note.cosignature_line);
  assert.equal(parseNote(V.note.note).text, V.note.text);
});

test("vectors: statement signature and event digest", async () => {
  const s = V.statement;
  assert.equal(canonicalize(statementOf(s.signed_statement)), s.signing_input);
  const cp = Ed25519Signer.fromSeed(V.keys.capture.name, hex(V.keys.capture.seed_hex));
  const resigned = await signObject(statementOf(s.signed_statement) as SignedStatement, cp, "cp_sig");
  assert.deepEqual(resigned.cp_sig, s.signed_statement.cp_sig);
  assert.equal(eventDigest(s.header), s.digest);
});

test("vectors: the ledger and every variant give the expected verdict", () => {
  const L = V.ledger;
  const base = { events: L.events, checkpoints: L.checkpoints, receipts: L.receipts, policy: L.policy, privateHeads: L.private_heads };
  const r = verifyLedger(base);
  assert.equal(r.verdict, L.expected.verdict);
  assert.deepEqual(r.claims, L.expected.claims);
  assert.equal(r.summary, L.expected.summary);
  for (const v of V.ledger_variants) {
    const got = verifyLedger({
      events: v.events ?? base.events, checkpoints: v.checkpoints ?? base.checkpoints, receipts: v.receipts ?? base.receipts,
      policy: v.policy ?? base.policy, privateHeads: v.private_heads ?? base.privateHeads,
    });
    assert.equal(got.verdict, v.expected_verdict, v.name);
  }
});
