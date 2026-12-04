/**
 * The compiled CftToken contract, its witnesses, and reading a holder's amounts from its state.
 */

import { getRandomValues } from "node:crypto";
import { CompiledContract } from "@midnight-ntwrk/compact-js";
import {
  CompactTypeBytes,
  CompactTypeVector,
  ContractState,
  type JubjubPoint,
  persistentHash,
  type WitnessContext,
} from "@midnight-ntwrk/compact-runtime";
import type { PublicDataProvider } from "@midnight-ntwrk/midnight-js-types";
import { Contract, type Ledger, ledger } from "../contract/managed/contract/index.js";
import { MANAGED_DIR, type TokenSecrets } from "./config.ts";
import {
  type CftHoldings,
  type CftState,
  decryptToPoint,
  discreteLog,
  holdingsOf,
  readCftState,
  secretToScalar,
} from "./oz-cft/index.ts";
import { pointOf } from "./oz-cft/jubjub.ts";

/** The witnesses read the secrets from a closure, so the stored private state carries nothing. */
export type PrivateState = Record<string, never>;
export const PRIVATE_STATE_ID = "cft-client";

/** The CFT fields start the contract's state: the wrapper declares its own field after them. */
const CFT_FIELD_OFFSET = 0;

/**
 * Plaintexts the client already knows, by ciphertext, for `wit_PlaintextBalance`. A ciphertext it has not
 * seen is decrypted and solved by discrete log, up to 2^32.
 */
export class Plaintexts {
  private readonly known = new Map<string, bigint>();
  private readonly scalar: bigint;

  constructor(scalar: bigint) {
    this.scalar = scalar;
  }

  remember(ct: { c1: JubjubPoint; c2: JubjubPoint }, value: bigint): void {
    this.known.set(ctKey(ct), value);
  }

  lookup(ct: { c1: JubjubPoint; c2: JubjubPoint }): bigint {
    const cached = this.known.get(ctKey(ct));
    if (cached !== undefined) return cached;
    const point = decryptToPoint({ c1: pointOf(ct.c1), c2: pointOf(ct.c2) }, this.scalar);
    const value = discreteLog(point);
    if (value === null) throw new Error("wit_PlaintextBalance: a balance the client does not know is past the 2^32 search");
    this.known.set(ctKey(ct), value);
    return value;
  }
}

const ctKey = (ct: { c1: JubjubPoint; c2: JubjubPoint }): string =>
  [ct.c1.x, ct.c1.y, ct.c2.x, ct.c2.y].map((n) => n.toString(16)).join(":");

export function witnesses(secrets: TokenSecrets, plaintexts: Plaintexts) {
  type Ctx = WitnessContext<Ledger, PrivateState>;
  return {
    wit_ConfidentialTokenSK: ({ privateState }: Ctx): [PrivateState, Uint8Array] => [privateState, secrets.secretKey],
    wit_ConfidentialTokenEK: ({ privateState }: Ctx): [PrivateState, Uint8Array] => [privateState, secrets.encryptionKey],
    wit_MinterSK: ({ privateState }: Ctx): [PrivateState, Uint8Array] => [privateState, secrets.secretKey],
    wit_PlaintextBalance: ({ privateState }: Ctx, ct: { c1: JubjubPoint; c2: JubjubPoint }): [PrivateState, bigint] => [
      privateState,
      plaintexts.lookup(ct),
    ],
    // The seed must be fresh for every call: a reused seed leaks amounts (see the module's header).
    wit_RandomnessSeed: ({ privateState }: Ctx): [PrivateState, Uint8Array] => [privateState, getRandomValues(new Uint8Array(32))],
  };
}

export function compiledToken(secrets: TokenSecrets, plaintexts: Plaintexts) {
  return CompiledContract.make("CftToken", Contract<PrivateState>).pipe(
    CompiledContract.withWitnesses(witnesses(secrets, plaintexts)),
    CompiledContract.withCompiledFileAssets(MANAGED_DIR),
  );
}

/** `Utils.computeAccountId`: persistentHash<Vector<1, Bytes<32>>>([sk]), as lowercase hex. */
export const accountIdOf = (secretKey: Uint8Array): string =>
  Buffer.from(persistentHash(new CompactTypeVector(1, new CompactTypeBytes(32)), [secretKey])).toString("hex");

export const scalarOf = (secrets: TokenSecrets): bigint => secretToScalar(secrets.encryptionKey);

export interface TokenRead {
  readonly ledger: Ledger;
  readonly cft: CftState;
}

export async function readToken(publicData: PublicDataProvider, address: string): Promise<TokenRead> {
  const read = await publicData.queryContractState(address);
  if (read === null) throw new Error(`no contract at ${address} on this network`);
  const state = read.contractState.deserialize({ v9: ContractState });
  return { ledger: ledger(state.data), cft: readCftState(state.data.state, CFT_FIELD_OFFSET) };
}

export interface Known {
  spendable?: bigint;
  pending?: bigint;
}

/** The holder's amounts, trying the last known ones first. */
export function holdings(token: TokenRead, scalar: bigint, known: Known): CftHoldings | null {
  return holdingsOf(token.cft, scalar, {
    spendableHints: known.spendable === undefined ? [] : [known.spendable],
    pendingHints: known.pending === undefined ? [] : [known.pending],
  });
}
