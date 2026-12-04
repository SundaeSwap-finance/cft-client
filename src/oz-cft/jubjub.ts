/**
 * Jubjub, the embedded curve of Midnight's `JubjubPoint`, in plain bigint arithmetic, so the library needs no ledger
 * package. A twisted Edwards curve -x² + y² = 1 + d·x²·y² over BLS12-381's scalar field; points are kept in extended
 * coordinates (X:Y:Z:T), whose addition is complete on this curve.
 */

/** The base field's modulus: BLS12-381's scalar field, Midnight's `Field`. */
export const FIELD_MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

/** The order of the prime subgroup `JubjubScalar` multiplies in. */
export const SUBGROUP_ORDER = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;

const q = FIELD_MODULUS;
const mod = (a: bigint): bigint => {
  const r = a % q;
  return r < 0n ? r + q : r;
};

function pow(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % q;
    b = (b * b) % q;
    e >>= 1n;
  }
  return result;
}

const inverse = (a: bigint): bigint => {
  if (mod(a) === 0n) throw new RangeError("0 has no inverse");
  return pow(a, q - 2n);
};

/** d = -(10240/10241). */
const D = mod(-10240n * inverse(10241n));
const D2 = mod(2n * D);

/** A point in extended coordinates: x = X/Z, y = Y/Z, x·y = T/Z. */
export interface Point {
  readonly X: bigint;
  readonly Y: bigint;
  readonly Z: bigint;
  readonly T: bigint;
}

/** A point's affine coordinates, each in [0, q). */
export interface Affine {
  readonly x: bigint;
  readonly y: bigint;
}

export const IDENTITY: Point = Object.freeze({ X: 0n, Y: 1n, Z: 1n, T: 0n });

/** The affine point (x, y); throws when it is not on the curve. */
export function pointOf({ x, y }: Affine): Point {
  const x2 = mod(x * x);
  const y2 = mod(y * y);
  if (mod(y2 - x2) !== mod(1n + D * x2 * y2)) throw new RangeError("the point is not on Jubjub");
  return { X: mod(x), Y: mod(y), Z: 1n, T: mod(x * y) };
}

/** Midnight's generator, as `ecMulGenerator(1)` gives it. */
export const GENERATOR: Point = pointOf({
  x: 0x3ea5c4673a121ca35ed37ee3b172f5ee04315c657fbe375f512dfea318d56fe5n,
  y: 0x57137b83ea6edb4f78f7d30d3f616cb3b9aa6e8e40808413c10cea38d50c55cbn,
});

export function add(a: Point, b: Point): Point {
  const A = mod((a.Y - a.X) * (b.Y - b.X));
  const B = mod((a.Y + a.X) * (b.Y + b.X));
  const C = mod(a.T * D2 * b.T);
  const Dz = mod(2n * a.Z * b.Z);
  const E = B - A;
  const F = Dz - C;
  const G = Dz + C;
  const H = B + A;
  return { X: mod(E * F), Y: mod(G * H), Z: mod(F * G), T: mod(E * H) };
}

export const negate = (p: Point): Point => ({ X: mod(-p.X), Y: p.Y, Z: p.Z, T: mod(-p.T) });

export const subtract = (a: Point, b: Point): Point => add(a, negate(b));

/** k·p for k ≥ 0, by double-and-add. */
export function multiply(p: Point, k: bigint): Point {
  if (k < 0n) throw new RangeError("a scalar is not negative");
  let result = IDENTITY;
  let addend = p;
  let e = k;
  while (e > 0n) {
    if (e & 1n) result = add(result, addend);
    addend = add(addend, addend);
    e >>= 1n;
  }
  return result;
}

export function toAffine(p: Point): Affine {
  const zInverse = inverse(p.Z);
  return { x: mod(p.X * zInverse), y: mod(p.Y * zInverse) };
}

/** Affine coordinates of every point, with one inversion for all (Montgomery's trick). */
export function toAffineAll(points: readonly Point[]): Affine[] {
  const prefix: bigint[] = new Array(points.length);
  let running = 1n;
  for (let i = 0; i < points.length; i++) {
    prefix[i] = running;
    running = mod(running * (points[i] as Point).Z);
  }
  let inv = inverse(running);
  const out: Affine[] = new Array(points.length);
  for (let i = points.length - 1; i >= 0; i--) {
    const p = points[i] as Point;
    const zInverse = mod(inv * (prefix[i] as bigint));
    inv = mod(inv * p.Z);
    out[i] = { x: mod(p.X * zInverse), y: mod(p.Y * zInverse) };
  }
  return out;
}

export function equals(a: Point, b: Point): boolean {
  return mod(a.X * b.Z - b.X * a.Z) === 0n && mod(a.Y * b.Z - b.Y * a.Z) === 0n;
}

/** A field element from Midnight's little-endian encoding, which may drop trailing zero bytes. */
export function fieldFromBytes(bytes: Uint8Array): bigint {
  if (bytes.length > 32) throw new RangeError(`a field element is at most 32 bytes, not ${bytes.length}`);
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i] as number);
  if (value >= q) throw new RangeError("the field element is not below the modulus");
  return value;
}

/** A field element as 32 bytes little-endian. */
export function fieldToBytes(value: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = mod(value);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export const fieldSub = (a: bigint, b: bigint): bigint => mod(a - b);
