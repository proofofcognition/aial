/**
 * JSON Canonicalization Scheme (RFC 8785).
 *
 * Event headers use the AIAL integer profile (safe integers only), which is
 * the default here. Bodies may hold any finite number: pass
 * `{ allowFloats: true }` to serialize numbers exactly as RFC 8785 requires
 * (ECMAScript Number-to-String).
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

export interface CanonicalOptions {
  allowFloats?: boolean;
}

export function canonicalize(value: unknown, opts: CanonicalOptions = {}): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (opts.allowFloats && Number.isFinite(value)) return Object.is(value, -0) ? "0" : String(value);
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
        return "[" + value.map((v) => canonicalize(v, opts)).join(",") + "]";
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
        keys.map((k) => serializeString(k) + ":" + canonicalize(obj[k], opts)).join(",") +
        "}"
      );
    }
    default:
      throw new CanonicalizationError(`Cannot canonicalize value of type ${typeof value}`);
  }
}

export function canonicalBytes(value: unknown, opts: CanonicalOptions = {}): Buffer {
  return Buffer.from(canonicalize(value, opts), "utf8");
}
