/**
 * The ledger fields of OpenZeppelin's `ConfidentialFungibleToken` module (v0.4), read from a contract's state. A
 * contract composes the module with others, so its 11 fields sit at some offset among the contract's own fields: the
 * offset is given, or found by the fields' shape.
 *
 * The state is read through {@link StateValueLike}, which the ledger's `StateValue` (any ledger package, or
 * compact-runtime's) already is, so a caller passes `ContractState.deserialize(bytes).data.state` as it is.
 */

import { type Point, pointOf, fieldFromBytes } from "./jubjub.ts";

/** A cell's value: its atoms, each little-endian with trailing zero bytes dropped. */
export interface AlignedValueLike {
  readonly value: readonly Uint8Array[];
}

export interface StateMapLike {
  keys(): AlignedValueLike[];
  // biome-ignore lint/suspicious/noExplicitAny: the ledger's get takes its own AlignedValue, as keys() gives it
  get(key: any): StateValueLike | undefined;
}

/** The part of the ledger's `StateValue` read here. */
export interface StateValueLike {
  type(): string;
  asCell(): AlignedValueLike;
  asMap(): StateMapLike | undefined;
  asArray(): readonly StateValueLike[] | undefined;
}

/** `ElGamal.Ciphertext`: c1 = r·G, c2 = r·pk + v·G. */
export interface Ciphertext {
  readonly c1: Point;
  readonly c2: Point;
}

/** `EcdhMask.Ciphertext`: the value plus a mask only the recipient's key derives. */
export interface MemoCiphertext {
  readonly ephemeralPk: Point;
  readonly ct: bigint;
}

export interface EscrowEntry {
  readonly spenderCt: Ciphertext;
  readonly ownerCt: Ciphertext;
  /** The remaining allowance, readable by the owner. */
  readonly ownerMemo: MemoCiphertext;
}

/** The module's fields. Account ids are 32 bytes as lowercase hex, without `0x`. */
export interface CftState {
  readonly balances: ReadonlyMap<string, Ciphertext>;
  readonly pending: ReadonlyMap<string, Ciphertext>;
  readonly encryptionKeys: ReadonlyMap<string, Point>;
  /** Each account's credit memos, newest first. */
  readonly memos: ReadonlyMap<string, readonly MemoCiphertext[]>;
  /** Owner to spender to escrow. */
  readonly escrow: ReadonlyMap<string, ReadonlyMap<string, EscrowEntry>>;
  readonly escrowSpendEpochs: ReadonlyMap<string, ReadonlyMap<string, bigint>>;
  readonly creditEpochs: ReadonlyMap<string, bigint>;
  readonly initialized: boolean;
  readonly name: string;
  readonly symbol: string;
  readonly decimals: number;
}

/** The module's field count, from `_balances` to `_decimals`. */
export const CFT_FIELD_COUNT = 11;

/** The types of the module's fields, in order. */
const SHAPE = ["map", "map", "map", "map", "map", "map", "map", "cell", "cell", "cell", "cell"] as const;

export class CftStateError extends Error {
  override readonly name = "CftStateError";
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

function bytes32(atom: Uint8Array | undefined): string {
  if (atom === undefined || atom.length > 32) throw new CftStateError("a map key is not 32 bytes");
  const out = new Uint8Array(32);
  out.set(atom);
  return hex(out);
}

function uint(atom: Uint8Array | undefined): bigint {
  if (atom === undefined) throw new CftStateError("a cell has no value");
  let value = 0n;
  for (let i = atom.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(atom[i] as number);
  return value;
}

function atoms(value: StateValueLike, count: number, what: string): readonly Uint8Array[] {
  if (value.type() !== "cell") throw new CftStateError(`${what} is a ${value.type()}, not a cell`);
  const cell = value.asCell().value;
  if (cell.length !== count) throw new CftStateError(`${what} has ${cell.length} values, not ${count}`);
  return cell;
}

function point(atomsOf: readonly Uint8Array[], at: number): Point {
  return pointOf({ x: fieldFromBytes(atomsOf[at] as Uint8Array), y: fieldFromBytes(atomsOf[at + 1] as Uint8Array) });
}

const ciphertextAt = (a: readonly Uint8Array[], at: number): Ciphertext => ({ c1: point(a, at), c2: point(a, at + 2) });
const memoAt = (a: readonly Uint8Array[], at: number): MemoCiphertext => ({
  ephemeralPk: point(a, at),
  ct: fieldFromBytes(a[at + 2] as Uint8Array),
});

function mapOf<T>(value: StateValueLike, what: string, read: (entry: StateValueLike) => T): Map<string, T> {
  const map = value.asMap();
  if (map === undefined) throw new CftStateError(`${what} is not a map`);
  const out = new Map<string, T>();
  for (const key of map.keys()) {
    const entry = map.get(key);
    if (entry === undefined) throw new CftStateError(`${what} lists a key it has no value for`);
    out.set(bytes32(key.value[0]), read(entry));
  }
  return out;
}

/** A `List<T>`: nodes of [head, tail, length], empty at a null head. Newest first, as `pushFront` leaves them. */
function listOf<T>(value: StateValueLike, read: (entry: StateValueLike) => T): T[] {
  const out: T[] = [];
  let node: StateValueLike | undefined = value;
  while (node !== undefined && node.type() === "array") {
    const [head, tail]: readonly (StateValueLike | undefined)[] = node.asArray() ?? [];
    if (head === undefined || head.type() === "null") break;
    out.push(read(head));
    node = tail;
  }
  return out;
}

const text = (value: StateValueLike, what: string): string => new TextDecoder().decode(atoms(value, 1, what)[0]);

/** The offsets among `fields` at which the module's fields could start, by their types. */
export function cftOffsets(fields: readonly StateValueLike[]): number[] {
  const out: number[] = [];
  for (let offset = 0; offset + CFT_FIELD_COUNT <= fields.length; offset++) {
    if (SHAPE.every((type, i) => fields[offset + i]?.type() === type)) out.push(offset);
  }
  return out;
}

/**
 * The module's fields from a contract's state (`ContractState.data.state`). Without `offset`, the one place their
 * types fit; a state where they fit at none, or at more than one, is refused.
 */
export function readCftState(state: StateValueLike, offset?: number): CftState {
  const fields = state.asArray();
  if (fields === undefined) throw new CftStateError("the contract's state is not an array of fields");
  let at = offset;
  if (at === undefined) {
    const found = cftOffsets(fields);
    if (found.length !== 1) {
      throw new CftStateError(`the token's fields fit ${found.length === 0 ? "nowhere" : `at offsets ${found.join(", ")}`} in the contract's state: give their offset`);
    }
    at = found[0] as number;
  }
  if (!Number.isInteger(at) || at < 0 || at + CFT_FIELD_COUNT > fields.length) {
    throw new CftStateError(`offset ${at} leaves no room for the token's ${CFT_FIELD_COUNT} fields among ${fields.length}`);
  }
  const f = (i: number): StateValueLike => fields[(at as number) + i] as StateValueLike;
  return {
    balances: mapOf(f(0), "_balances", (v) => ciphertextAt(atoms(v, 4, "a balance"), 0)),
    pending: mapOf(f(1), "_pending", (v) => ciphertextAt(atoms(v, 4, "a pending balance"), 0)),
    encryptionKeys: mapOf(f(2), "_encryptionKeys", (v) => point(atoms(v, 2, "an encryption key"), 0)),
    memos: mapOf(f(3), "_memos", (v) => listOf(v, (memo) => memoAt(atoms(memo, 3, "a memo"), 0))),
    escrow: mapOf(f(4), "_escrow", (v) =>
      mapOf(v, "an escrow", (entry) => {
        const a = atoms(entry, 11, "an escrow entry");
        return { spenderCt: ciphertextAt(a, 0), ownerCt: ciphertextAt(a, 4), ownerMemo: memoAt(a, 8) };
      }),
    ),
    escrowSpendEpochs: mapOf(f(5), "_escrowSpendEpochs", (v) => mapOf(v, "an escrow epoch", (c) => uint(atoms(c, 1, "a counter")[0]))),
    creditEpochs: mapOf(f(6), "_creditEpochs", (v) => uint(atoms(v, 1, "a counter")[0])),
    initialized: uint(atoms(f(7), 1, "_isInitialized")[0]) === 1n,
    name: text(f(8), "_name"),
    symbol: text(f(9), "_symbol"),
    decimals: Number(uint(atoms(f(10), 1, "_decimals")[0])),
  };
}
