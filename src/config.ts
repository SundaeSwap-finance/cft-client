/**
 * Settings from the environment, and every secret derived from the one mnemonic.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { networks, validatePassword } from "@midnight-ntwrk/midnight-js-utils";
import { NetworkId } from "@midnightntwrk/wallet-sdk";
import type { EnvironmentConfiguration } from "@midnight-ntwrk/testkit-js";

export const ROOT = path.resolve(import.meta.dirname, "..");
export const MANAGED_DIR = path.join(ROOT, "contract", "managed");
/** The network, from CFT_NETWORK: preview (the default) or preprod. */
export const NETWORK = parseNetwork(process.env.CFT_NETWORK ?? "preview");

function parseNetwork(value: string): "preview" | "preprod" {
  if (value === "preview" || value === "preprod") return value;
  throw new Error(`CFT_NETWORK must be preview or preprod, got ${JSON.stringify(value)}`);
}

/**
 * Each network keeps its own state (deployments, known amounts, wallet state), so a preprod run never picks up a
 * preview token. Preview keeps the original location.
 */
export const STATE_DIR = path.resolve(
  process.env.CFT_STATE_DIR ?? (NETWORK === "preview" ? path.join(ROOT, ".cft-client") : path.join(ROOT, ".cft-client", NETWORK)),
);

/**
 * The endpoints of NETWORK. Preprod is served only by Blockfrost, so it needs CFT_BLOCKFROST_PROJECT_ID: a project
 * token for a Midnight preprod project. The token ends up in the URLs; testkit redacts them before logging.
 */
export function networkEnvironment(): EnvironmentConfiguration {
  const network = NETWORK === "preview" ? networks.preview() : networks.preprod(blockfrostProjectId());
  return {
    walletNetworkId: NETWORK === "preview" ? NetworkId.NetworkId.Preview : NetworkId.NetworkId.PreProd,
    networkId: network.networkId,
    indexer: network.indexer.queryURL,
    indexerWS: network.indexer.subscriptionURL,
    node: network.nodeURL,
    nodeWS: network.nodeWsURL,
    proofServer: process.env.CFT_PROOF_SERVER ?? "http://127.0.0.1:6300",
    faucet: undefined,
  };
}

function blockfrostProjectId(): string {
  const id = process.env.CFT_BLOCKFROST_PROJECT_ID?.trim();
  if (!id) throw new Error(`set CFT_BLOCKFROST_PROJECT_ID to a Blockfrost project token for Midnight ${NETWORK}`);
  return id;
}

/** The mnemonic from CFT_MNEMONIC_FILE or CFT_MNEMONIC; a file keeps it out of shell history. */
export function readMnemonic(): string {
  const file = process.env.CFT_MNEMONIC_FILE;
  const raw = file !== undefined ? readFileSync(file, "utf8") : process.env.CFT_MNEMONIC;
  if (raw === undefined) throw new Error("set CFT_MNEMONIC_FILE (a file holding the wallet's BIP-39 mnemonic) or CFT_MNEMONIC");
  const mnemonic = raw.trim().split(/\s+/).join(" ");
  if (!validateMnemonic(mnemonic, wordlist)) throw new Error("the mnemonic is not a valid English BIP-39 mnemonic");
  return mnemonic;
}

export interface TokenSecrets {
  /** wit_ConfidentialTokenSK: the account id is persistentHash(sk). */
  readonly secretKey: Uint8Array;
  /** wit_ConfidentialTokenEK: the ElGamal key is derived from it. */
  readonly encryptionKey: Uint8Array;
  /** Encrypts the local private-state store. */
  readonly storagePassword: string;
}

const tagged = (seed: Uint8Array, tag: string, counter = 0): Buffer =>
  createHash("sha256").update(`cft-client:${tag}:v1:${counter}`).update(seed).digest();

/** Separate tags keep the token secrets independent of each other and of the wallet's own keys. */
export function tokenSecrets(mnemonic: string): TokenSecrets {
  const seed = mnemonicToSeedSync(mnemonic);
  return {
    secretKey: new Uint8Array(tagged(seed, "account-sk")),
    encryptionKey: new Uint8Array(tagged(seed, "encryption-ek")),
    storagePassword: process.env.CFT_STORAGE_PASSWORD ?? storagePassword(seed),
  };
}

// The store's policy refuses some strings (runs, sequences), so retry with a counter until one passes.
function storagePassword(seed: Uint8Array): string {
  for (let counter = 0; ; counter++) {
    const candidate = `Cft#${tagged(seed, "storage", counter).toString("base64url")}`;
    try {
      validatePassword(candidate);
      return candidate;
    } catch {}
  }
}
