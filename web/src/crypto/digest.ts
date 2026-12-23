/**
 * Client-side digest, lowercase hex:
 * `SHA-256("secrettrace/v2\0" || salt || utf8(normalize(value)))` with the installation salt
 * from `GET /api/v1/config` (16 bytes, sent as 32 hex characters), or the legacy
 * `SHA-256("secrettrace/v1\0" || utf8(normalize(value)))` when the salt is empty.
 * The plaintext never leaves the browser; only this digest is sent (over TLS). JavaScript
 * strings cannot be wiped from memory, so callers drop every reference to the value as soon
 * as the digest is computed (form fields are cleared after submission).
 */
import { type Hints, deriveHints } from "./hints";
import { normalize } from "./normalize";
import type { SecretType } from "./secretTypes";

const LEGACY_DOMAIN = new Uint8Array([...new TextEncoder().encode("secrettrace/v1"), 0]);
const SALTED_DOMAIN = new Uint8Array([...new TextEncoder().encode("secrettrace/v2"), 0]);

/** `SALTED_DOMAIN || salt`, or `LEGACY_DOMAIN` for an empty salt. Throws on a malformed salt. */
function prefix(saltHex: string): Uint8Array {
  if (saltHex === "") return LEGACY_DOMAIN;
  if (!/^[0-9a-f]{32}$/.test(saltHex)) throw new Error("invalid digest salt from the server");
  const salt = Uint8Array.from(saltHex.match(/../g) ?? [], (h) => parseInt(h, 16));
  const out = new Uint8Array(SALTED_DOMAIN.length + salt.length);
  out.set(SALTED_DOMAIN, 0);
  out.set(salt, SALTED_DOMAIN.length);
  return out;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function digestCanonical(saltHex: string, canonical: string): Promise<string> {
  const head = prefix(saltHex);
  const body = new TextEncoder().encode(canonical);
  const input = new Uint8Array(head.length + body.length);
  input.set(head, 0);
  input.set(body, head.length);
  const out = await crypto.subtle.digest("SHA-256", input);
  input.fill(0);
  body.fill(0);
  return toHex(out);
}

export interface Prepared {
  digest: string;
  hints: Hints;
}

/** Normalize, digest and derive hints. Throws `NormalizeFailure` on invalid input. */
export async function prepare(saltHex: string, type: SecretType, raw: string): Promise<Prepared> {
  const canonical = normalize(type, raw);
  return { digest: await digestCanonical(saltHex, canonical), hints: deriveHints(type, canonical) };
}
