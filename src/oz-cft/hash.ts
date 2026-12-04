/**
 * The Compact hashes OZ's contracts use, in plain SHA-256: `persistentHash` of `Bytes<32>` values is SHA-256 of
 * their concatenation, of a `JubjubPoint` SHA-256 of x‖y (32 bytes little-endian each), and `degradeToTransient`
 * keeps a hash's first 31 bytes as a little-endian field element. The tests check each against the ledger's.
 */

import { createHash } from "node:crypto";
import { fieldFromBytes, fieldToBytes, type Point, toAffine } from "./jubjub.ts";

export const sha256 = (...parts: readonly Uint8Array[]): Uint8Array => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};

/** `pad(32, text)`: the text's UTF-8, zero-padded to 32 bytes. */
export function pad32(text: string): Uint8Array {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > 32) throw new RangeError(`"${text}" is longer than 32 bytes`);
  const out = new Uint8Array(32);
  out.set(bytes);
  return out;
}

/** `persistentHash<JubjubPoint>(p)`. */
export function hashPoint(p: Point): Uint8Array {
  const { x, y } = toAffine(p);
  return sha256(fieldToBytes(x), fieldToBytes(y));
}

/** `degradeToTransient(hash)`. */
export const degradeToTransient = (hash: Uint8Array): bigint => fieldFromBytes(hash.subarray(0, 31));
