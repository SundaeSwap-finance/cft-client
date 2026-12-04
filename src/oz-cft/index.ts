/**
 * OpenZeppelin's ConfidentialFungibleToken (v0.4), read from a contract's state: the token's fields
 * ({@link readCftState}) and a holder's amounts with their key ({@link holdingsOf}). Plain TypeScript with no ledger
 * package and nothing of UmbraDB's, so a wallet can use it as it is.
 */

export { type Affine, type Point, GENERATOR, SUBGROUP_ORDER } from "./jubjub.ts";
export {
  CREDIT_MEMO_DOMAIN,
  DEFAULT_SEARCH_BOUND,
  decryptMemo,
  decryptToPoint,
  discreteLog,
  ESCROW_OWNER_MEMO_DOMAIN,
  publicKeyOf,
  type SearchOptions,
  scalarFromBytes,
  secretToScalar,
} from "./decrypt.ts";
export { accountOf, type Amount, type CftHoldings, holdingsOf, type HoldingsOptions } from "./holdings.ts";
export {
  type AlignedValueLike,
  CFT_FIELD_COUNT,
  type CftState,
  CftStateError,
  cftOffsets,
  type Ciphertext,
  type EscrowEntry,
  type MemoCiphertext,
  readCftState,
  type StateMapLike,
  type StateValueLike,
} from "./state.ts";
