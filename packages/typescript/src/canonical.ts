/**
 * JSON Canonicalization Scheme (RFC 8785), restricted to the AIAL profile:
 * numbers must be safe integers (no floats). See spec/SPEC.md §2.
 */

export class CanonicalizationError extends Error {}

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

function compareUtf16(a: string, b: string): number {
  // JS string comparison is by UTF-16 code units, which is what RFC 8785 requires.
  return a < b ? -1 : a > b ? 1 : 0;
}

function serializeString(s: string): string {
  // JSON.stringify escapes exactly as RFC 8785 §3.2.2.2 requires
  // (", \, \b \f \n \r \t, other C0 controls as \u00xx; lone surrogates as \udxxx).
  return JSON.stringify(s);
}

export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isSafeInteger(value)) {
        throw new CanonicalizationError(
          `AIAL canonical JSON allows only safe integers, got ${value}`,
        );
      }
      return Object.is(value, -0) ? "0" : String(value);
    case "string":
      return serializeString(value);
    case "object": {
      if (Array.isArray(value)) {
        return "[" + value.map((v) => canonicalize(v)).join(",") + "]";
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalizationError("Only plain objects can be canonicalized");
      }
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj)
        .filter((k) => obj[k] !== undefined)
        .sort(compareUtf16);
      return (
        "{" +
        keys.map((k) => serializeString(k) + ":" + canonicalize(obj[k])).join(",") +
        "}"
      );
    }
    default:
      throw new CanonicalizationError(`Cannot canonicalize value of type ${typeof value}`);
  }
}

export function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalize(value), "utf8");
}
