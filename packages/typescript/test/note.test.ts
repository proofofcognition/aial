import { test } from "node:test";
import assert from "node:assert/strict";
import { checkpointText, cosignLine, Ed25519Signer, formatNote, noteKeyId, parseCheckpointText, parseNote, signNoteLine, verifyCosignature, verifyNoteSignature } from "../src/index.js";

const root = Buffer.alloc(32, 7);

test("checkpoint text round-trips and follows C2SP layout", () => {
  const text = checkpointText({ origin: "example.org/log", tree_size: 12, root, extensions: ["aial-time 1", "aial-heads x"] });
  assert.equal(text, `example.org/log\n12\n${root.toString("base64")}\naial-time 1\naial-heads x\n`);
  const cp = parseCheckpointText(text);
  assert.equal(cp.tree_size, 12);
  assert.ok(cp.root.equals(root));
  assert.throws(() => parseCheckpointText("o\n012\n" + root.toString("base64") + "\n"));
  assert.throws(() => parseCheckpointText("o\n1\nnotbase64\n"));
});

test("log signatures and cosignatures verify, and only under the right key name and type", async () => {
  const log = Ed25519Signer.generate("example.org/log");
  const w = Ed25519Signer.generate("witness.example");
  const text = checkpointText({ origin: "example.org/log", tree_size: 3, root, extensions: [] });
  const note = formatNote(text, [await signNoteLine(text, log), await cosignLine(text, w, 1700000000)]);
  const { signatures } = parseNote(note);
  assert.equal(signatures.length, 2);
  assert.ok(verifyNoteSignature(text, signatures[0]!, log.name, log.publicKey()));
  assert.equal(verifyCosignature(text, signatures[1]!, w.name, w.publicKey()), 1700000000);
  // A cosignature is not a log signature, and the other way round (key IDs differ by type byte).
  assert.ok(!verifyNoteSignature(text, signatures[1]!, w.name, w.publicKey()));
  assert.equal(verifyCosignature(text, signatures[0]!, log.name, log.publicKey()), null);
  assert.ok(!noteKeyId("a", 1, log.publicKey()).equals(noteKeyId("a", 4, log.publicKey())));
  // Changing the text breaks both.
  const other = text.replace("\n3\n", "\n4\n");
  assert.ok(!verifyNoteSignature(other, signatures[0]!, log.name, log.publicKey()));
});
