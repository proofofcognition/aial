import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalize, CanonicalizationError } from "../src/index.js";

test("sorts keys by UTF-16 code units (RFC 8785 §3.2.3 example)", () => {
  const input = { "€": "Euro Sign", "\r": "Carriage Return", "דּ": "Hebrew Letter Dalet With Dagesh", "1": "One", "😀": "Emoji: Grinning Face", "\u0080": "Control", "ö": "Latin Small Letter O With Diaeresis" };
  const keys = Object.keys(JSON.parse(canonicalize(input)));
  // Object.keys reorders integer-like keys, so compare the raw serialization order instead.
  const order = canonicalize(input).match(/"([^"]*)":/g)!.map((k) => JSON.parse(k.slice(0, -1)));
  assert.deepEqual(order, ["\r", "1", "\u0080", "ö", "€", "😀", "דּ"]);
  assert.equal(keys.length, 7);
});

test("string escaping and nesting", () => {
  assert.equal(canonicalize({ b: [1, true, null, "a\u000f\n\"\\/é"], a: {} }), '{"a":{},"b":[1,true,null,"a\\u000f\\n\\"\\\\/é"]}');
});

test("rejects floats and unsafe integers", () => {
  assert.throws(() => canonicalize({ x: 1.5 }), CanonicalizationError);
  assert.throws(() => canonicalize(2 ** 53), CanonicalizationError);
  assert.throws(() => canonicalize(NaN), CanonicalizationError);
  assert.equal(canonicalize(-0), "0");
});

test("bodies may carry floats, serialized as RFC 8785 requires", () => {
  assert.equal(canonicalize({ a: 1.5, b: 1e21, c: 0.000001, d: 1e-7, e: -0 }, { allowFloats: true }), '{"a":1.5,"b":1e+21,"c":0.000001,"d":1e-7,"e":0}');
  assert.throws(() => canonicalize(NaN, { allowFloats: true }), CanonicalizationError);
});

test("drops undefined object members, rejects non-plain objects", () => {
  assert.equal(canonicalize({ a: undefined, b: 1 }), '{"b":1}');
  assert.throws(() => canonicalize(new Date()), CanonicalizationError);
});
