/**
 * A holder's amounts in a confidential token, from the token's state and their scalar. The holder's account is the
 * one whose stored encryption key is s·G.
 */

import {
  CREDIT_MEMO_DOMAIN,
  DEFAULT_SEARCH_BOUND,
  decryptMemo,
  decryptToPoint,
  discreteLog,
  ESCROW_OWNER_MEMO_DOMAIN,
  publicKeyOf,
} from "./decrypt.ts";
import { equals, GENERATOR, multiply } from "./jubjub.ts";
import type { CftState, Ciphertext } from "./state.ts";

/** The most memo sums tried as candidates, so a list grown by spam cannot make a read slow. */
const MAX_MEMO_CANDIDATES = 256;

export interface HoldingsOptions {
  /** The discrete-log search covers [0, searchBound); 2^32 by default. */
  readonly searchBound?: bigint;
  /** Amounts the caller saw before, tried first: a balance often has not changed since. */
  readonly spendableHints?: Iterable<bigint>;
  readonly pendingHints?: Iterable<bigint>;
}

/** An amount, or null when it is past the search's bound. */
export type Amount = bigint | null;

export interface CftHoldings {
  /** The holder's account id, 32 bytes as lowercase hex. */
  readonly account: string;
  /** `_balances`: what the holder can spend. */
  readonly spendable: Amount;
  /** `_pending`: credits not yet swept into the balance. */
  readonly pending: Amount;
  /** The remaining allowances the holder escrowed for spenders, still theirs until spent. */
  readonly escrowed: Amount;
  /** The credit memos that decrypt under the key, newest first. */
  readonly credits: readonly bigint[];
  /** spendable + pending + escrowed, counting an unknown part as 0. */
  readonly total: bigint;
  /** Whether every part is known, so `total` is exact rather than a lower bound. */
  readonly exact: boolean;
}

/** The account whose encryption key is s·G, or null when none registered it. */
export function accountOf(state: CftState, scalar: bigint): string | null {
  const pk = publicKeyOf(scalar);
  for (const [account, key] of state.encryptionKeys) if (equals(key, pk)) return account;
  return null;
}

/** Sums of the newest k memos, for k = 0, 1, …: the pending amount when every credit since the last sweep has its memo. */
function newestSums(credits: readonly bigint[]): bigint[] {
  const sums = [0n];
  for (const credit of credits.slice(0, MAX_MEMO_CANDIDATES)) sums.push((sums.at(-1) as bigint) + credit);
  return sums;
}

/** Sums of the oldest memos: the spendable amount of an account that never spent, once swept. */
function oldestSums(credits: readonly bigint[]): bigint[] {
  const sums = [0n];
  for (const credit of [...credits].reverse().slice(0, MAX_MEMO_CANDIDATES)) sums.push((sums.at(-1) as bigint) + credit);
  return sums;
}

/** The holder's amounts, or null when the key is not registered with the token. */
export function holdingsOf(state: CftState, scalar: bigint, options: HoldingsOptions = {}): CftHoldings | null {
  const account = accountOf(state, scalar);
  if (account === null) return null;
  const bound = options.searchBound ?? DEFAULT_SEARCH_BOUND;
  const credits = (state.memos.get(account) ?? [])
    .map((memo) => decryptMemo(memo, scalar, CREDIT_MEMO_DOMAIN))
    .filter((value): value is bigint => value !== null);

  const read = (ct: Ciphertext | undefined, hints: Iterable<bigint>, sums: bigint[]): Amount =>
    ct === undefined ? 0n : discreteLog(decryptToPoint(ct, scalar), { candidates: [...hints, ...sums], bound });
  const pending = read(state.pending.get(account), options.pendingHints ?? [], newestSums(credits));
  const spendable = read(state.balances.get(account), options.spendableHints ?? [], oldestSums(credits));

  let escrowed: Amount = 0n;
  for (const entry of state.escrow.get(account)?.values() ?? []) {
    const remaining = decryptMemo(entry.ownerMemo, scalar, ESCROW_OWNER_MEMO_DOMAIN);
    // The memo is checked against the owner's ciphertext, which the contract proves.
    const proven = remaining !== null && equals(decryptToPoint(entry.ownerCt, scalar), multiply(GENERATOR, remaining));
    if (!proven) {
      escrowed = null;
      break;
    }
    escrowed += remaining;
  }

  const parts = [spendable, pending, escrowed];
  return {
    account,
    spendable,
    pending,
    escrowed,
    credits,
    total: parts.reduce<bigint>((sum, part) => sum + (part ?? 0n), 0n),
    exact: parts.every((part) => part !== null),
  };
}
