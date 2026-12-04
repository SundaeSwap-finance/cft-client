/**
 * Reading a holder's amounts with their ElGamal scalar, `ElGamal.secretToScalar(ek)`.
 *
 * - **Memos** (`EcdhMask`) decrypt directly: the value is the memo's field minus a mask derived from s·R.
 * - **Balances** are exponential ElGamal: decryption gives v·G, and v takes a discrete-log search. Candidate values
 *   (the caller's last known amount, sums of the memos) are tried first, then baby-step giant-step up to a bound.
 */

import { degradeToTransient, hashPoint, pad32, sha256 } from "./hash.ts";
import {
  type Affine,
  add,
  equals,
  fieldSub,
  GENERATOR,
  IDENTITY,
  multiply,
  negate,
  type Point,
  SUBGROUP_ORDER,
  subtract,
  toAffineAll,
} from "./jubjub.ts";
import type { Ciphertext, MemoCiphertext } from "./state.ts";

/** The memo domain of a credit (`_credit`). */
export const CREDIT_MEMO_DOMAIN = pad32("OZ_CFT_ecdh_memo_v1");
/** The memo domain of an escrow's remaining allowance, as its owner reads it. */
export const ESCROW_OWNER_MEMO_DOMAIN = pad32("OZ_CFT_escrow_owner_v1");

/** A memo's value is a `Uint<128>`: a larger result means the memo is not to this key. */
const MAX_MEMO_VALUE = 1n << 128n;

/** The bound a search runs to by default, 2^32. */
export const DEFAULT_SEARCH_BOUND = 1n << 32n;

/** The scalar as `secretToScalar` gives it: 32 bytes little-endian, below the subgroup order. */
export function scalarFromBytes(bytes: Uint8Array): bigint {
  if (bytes.length !== 32) throw new RangeError("a scalar is 32 bytes");
  let value = 0n;
  for (let i = 31; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i] as number);
  if (value === 0n || value >= SUBGROUP_ORDER) throw new RangeError("the scalar is 0 or not below the subgroup order");
  return value;
}

/** `ElGamal.secretToScalar(ek)`: a holder's scalar from their 32-byte encryption secret. */
export function secretToScalar(ek: Uint8Array): bigint {
  if (ek.length !== 32) throw new RangeError("an encryption secret is 32 bytes");
  return degradeToTransient(sha256(pad32("ElGamal:secretToScalar"), ek));
}

export const publicKeyOf = (scalar: bigint): Point => multiply(GENERATOR, scalar);

/** `EcdhMask.decrypt`: the memo's value, or null when it does not decrypt to a `Uint<128>` under this key. */
export function decryptMemo(memo: MemoCiphertext, scalar: bigint, domain: Uint8Array): bigint | null {
  const shared = multiply(memo.ephemeralPk, scalar);
  const mask = degradeToTransient(sha256(hashPoint(shared), domain));
  const value = fieldSub(memo.ct, mask);
  return value < MAX_MEMO_VALUE ? value : null;
}

/** v·G for the ciphertext of v: c2 − s·c1. */
export const decryptToPoint = (ct: Ciphertext, scalar: bigint): Point => subtract(ct.c2, multiply(ct.c1, scalar));

export interface SearchOptions {
  /** Values to try before searching. */
  readonly candidates?: Iterable<bigint>;
  /** The search covers [0, bound). */
  readonly bound?: bigint;
}

/** The v ≥ 0 with v·G = `target`, from the candidates or below the bound; null when none is found. */
export function discreteLog(target: Point, options: SearchOptions = {}): bigint | null {
  for (const candidate of options.candidates ?? []) {
    if (candidate >= 0n && equals(multiply(GENERATOR, candidate), target)) return candidate;
  }
  return babyStepGiantStep(target, options.bound ?? DEFAULT_SEARCH_BOUND);
}

/** j·G for j in [0, m), by y: P and −P share a y, so a hit is checked against x. */
interface BabySteps {
  readonly m: bigint;
  readonly byY: Map<bigint, number>;
  readonly points: readonly Affine[];
}

const CHUNK = 1024;
const babyStepTables = new Map<bigint, BabySteps>();

function babySteps(m: bigint): BabySteps {
  const cached = babyStepTables.get(m);
  if (cached !== undefined) return cached;
  const extended: Point[] = [];
  let p = IDENTITY;
  for (let j = 0n; j < m; j++) {
    extended.push(p);
    p = add(p, GENERATOR);
  }
  const points = toAffineAll(extended);
  const byY = new Map<bigint, number>();
  points.forEach((point, j) => {
    if (!byY.has(point.y)) byY.set(point.y, j);
  });
  const table = { m, byY, points };
  babyStepTables.set(m, table);
  return table;
}

function sqrtCeil(n: bigint): bigint {
  if (n <= 1n) return n;
  let x = BigInt(Math.ceil(Math.sqrt(Number(n))));
  while (x * x < n) x++;
  while ((x - 1n) * (x - 1n) >= n) x--;
  return x;
}

function babyStepGiantStep(target: Point, bound: bigint): bigint | null {
  if (bound <= 0n) return null;
  const { m, byY, points } = babySteps(sqrtCeil(bound));
  const stride = negate(multiply(GENERATOR, m));
  let current = target;
  const giants = (bound + m - 1n) / m;
  for (let i = 0n; i < giants; ) {
    const chunk: Point[] = [];
    for (let k = 0; k < CHUNK && i + BigInt(k) < giants; k++) {
      chunk.push(current);
      current = add(current, stride);
    }
    const affine = toAffineAll(chunk);
    for (let k = 0; k < affine.length; k++) {
      const q = affine[k] as Affine;
      const j = byY.get(q.y);
      if (j === undefined) continue;
      const base = (i + BigInt(k)) * m;
      // target − base·G = ±j·G
      const value = (points[j] as Affine).x === q.x ? base + BigInt(j) : base - BigInt(j);
      if (value >= 0n && value < bound) return value;
    }
    i += BigInt(affine.length);
  }
  return null;
}
