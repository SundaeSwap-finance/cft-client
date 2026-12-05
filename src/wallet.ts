/**
 * The funded wallet from the mnemonic, and the Midnight.js providers built on it.
 */

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { httpClientProofProvider } from "@midnight-ntwrk/midnight-js-http-client-proof-provider";
import { indexerPublicDataProvider } from "@midnight-ntwrk/midnight-js-indexer-public-data-provider";
import { levelPrivateStateProvider } from "@midnight-ntwrk/midnight-js-level-private-state-provider";
import { NodeZkConfigProvider } from "@midnight-ntwrk/midnight-js-node-zk-config-provider";
import { unshieldedToken } from "@midnight-ntwrk/midnight-js-protocol/v9";
import { createMidnightProviders } from "@midnight-ntwrk/midnight-js-utils";
import { DEFAULT_DUST_OPTIONS, type EnvironmentConfiguration, MidnightWalletProvider, WalletSeeds } from "@midnight-ntwrk/testkit-js";
import {
  createKeystore,
  DefaultForkSchedule,
  DustWallet,
  InMemoryTransactionHistoryStorage,
  mergeWalletEntries,
  PublicKey,
  ShieldedWallet,
  UnshieldedWallet,
  WalletEntrySchema,
  WalletFacade,
} from "@midnightntwrk/wallet-sdk";
import pino from "pino";
import * as Rx from "rxjs";
import { MANAGED_DIR, STATE_DIR, type TokenSecrets } from "./config.ts";
import { PRIVATE_STATE_ID, type PrivateState } from "./token.ts";

export type CircuitId = "register" | "mint" | "transfer" | "sweep" | "clearMemos" | "publishMetadata";

mkdirSync(path.join(STATE_DIR, "logs"), { recursive: true });
/** Midnight.js and the wallet log here, not to the terminal. */
export const logger = pino({ level: "info" }, pino.destination({ dest: path.join(STATE_DIR, "logs", "cft-client.log"), sync: true }));

type WalletState = Rx.ObservedValueOf<ReturnType<WalletFacade["state"]>>;

/** The wallet's state once shielded, unshielded and dust have all caught up with the chain. */
function synced(wallet: WalletFacade): Promise<WalletState> {
  return Rx.firstValueFrom(
    wallet.state().pipe(
      Rx.filter(
        (s) =>
          s.shielded.progress.isStrictlyComplete() &&
          s.dust.progress.isStrictlyComplete() &&
          s.unshielded.progress.isStrictlyComplete() === true &&
          s.protocol._tag === "Settled",
      ),
    ),
  );
}

const percent = (applied: bigint, highest: bigint): string =>
  highest <= 0n ? "?" : `${Number((applied * 1000n) / highest) / 10}%`;

const part = (name: string, applied: bigint, highest: bigint): string => `${name} ${applied}/${highest} (${percent(applied, highest)})`;

/** Shielded and dust count up to the highest index relevant to the wallet; that is what their completion checks. */
const target = (p: { highestRelevantWalletIndex: bigint; highestIndex: bigint }): bigint =>
  p.highestRelevantWalletIndex > p.highestIndex ? p.highestRelevantWalletIndex : p.highestIndex;

/** One line describing how far each part of the wallet has synced. */
function progressLine(s: WalletState): string {
  const { shielded, dust, unshielded } = s;
  return [
    part("shielded", shielded.progress.appliedIndex, target(shielded.progress)),
    part("dust", dust.progress.appliedIndex, target(dust.progress)),
    part("unshielded", unshielded.progress.appliedId, unshielded.progress.highestTransactionId),
  ].join(", ");
}

/** Reports sync progress on stderr every ten seconds until the returned function is called. */
function reportProgress(wallet: WalletFacade): () => void {
  const subscription = wallet
    .state()
    .pipe(Rx.throttleTime(10_000, undefined, { leading: true, trailing: true }))
    .subscribe((s) => process.stderr.write(`  ${progressLine(s)}\n`));
  return () => subscription.unsubscribe();
}

/**
 * The wallet's synced state on disk, so a run resumes from where the last one stopped rather than from genesis. One
 * directory per network and seed; the name is a hash, so it does not reveal the seed.
 */
const WALLET_PARTS = ["shielded", "unshielded", "dust"] as const;
type WalletPart = (typeof WALLET_PARTS)[number];

function snapshotDir(env: EnvironmentConfiguration, seeds: WalletSeeds): string {
  const id = createHash("sha256").update(`cft-client:wallet-state:v1:${env.networkId}:`).update(seeds.masterSeed).digest("hex");
  return path.join(STATE_DIR, "wallet-state", id.slice(0, 16));
}

function readSnapshot(dir: string, part: WalletPart): string | undefined {
  try {
    return readFileSync(path.join(dir, `${part}.json`), "utf8");
  } catch {
    return undefined;
  }
}

/** Writes all three parts, each through a temporary file so an interrupted write never leaves half a snapshot. */
async function saveSnapshots(dir: string, wallet: WalletFacade): Promise<void> {
  const states = await Promise.all([wallet.shielded.serializeState(), wallet.unshielded.serializeState(), wallet.dust.serializeState()]);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  WALLET_PARTS.forEach((part, i) => {
    const file = path.join(dir, `${part}.json`);
    writeFileSync(`${file}.tmp`, states[i]!, { mode: 0o600 });
    renameSync(`${file}.tmp`, file);
  });
}

/**
 * Restores a part from its snapshot, or starts it fresh when there is none or it cannot be read (say, written by an
 * SDK version this one does not know).
 */
function restoreOr<T>(
  dir: string,
  part: WalletPart,
  tryRestore: (snapshot: string) => { _tag: "Left"; left: unknown } | { _tag: "Right"; right: T },
  fresh: () => Promise<T>,
): Promise<T> {
  const snapshot = readSnapshot(dir, part);
  if (snapshot === undefined) return fresh();
  const restored = tryRestore(snapshot);
  if (restored._tag === "Right") return Promise.resolve(restored.right);
  logger.warn({ part, error: String(restored.left) }, "could not restore the saved wallet state; syncing this part from genesis");
  return fresh();
}

/** What testkit's FluentWalletBuilder builds, but resuming each part from its snapshot when there is one. */
async function buildWallet(env: EnvironmentConfiguration, mnemonic: string, dir: string) {
  const seeds = WalletSeeds.fromMnemonic(mnemonic);
  const keystore = createKeystore({ kind: "schnorr", secret: seeds.unshielded }, env.walletNetworkId);
  const config = {
    forks: DefaultForkSchedule,
    indexerClientConnection: { indexerHttpUrl: env.indexer, indexerWsUrl: env.indexerWS },
    provingServerUrl: new URL(env.proofServer),
    networkId: env.walletNetworkId,
    relayURL: new URL(env.nodeWS),
    txHistoryStorage: new InMemoryTransactionHistoryStorage(WalletEntrySchema, mergeWalletEntries),
    costParameters: { feeBlocksMargin: 5 },
    // Sync is CPU-bound and pays a fixed cost per batch, so take far more than the SDK's default of 10 events at a
    // time, with no pause between batches. CFT_SYNC_BATCH overrides the size.
    batchUpdates: { size: Number(process.env.CFT_SYNC_BATCH ?? 1000), timeout: 100, spacing: 0 },
  };
  // Start dust at the ledger-v9 fork, where the chain re-emitted every dust holding, rather than replaying all of
  // ledger-v8's dust history: much faster, at the cost of the wallet's dust transaction history from before the fork.
  // It only affects a fresh dust sync; a restored one resumes from its snapshot.
  const dustConfig = { ...config, costParameters: DEFAULT_DUST_OPTIONS, skipLedgerV8DustHistory: true };
  const Shielded = ShieldedWallet(config);
  const Unshielded = UnshieldedWallet({ ...config, txHistoryStorage: new InMemoryTransactionHistoryStorage(WalletEntrySchema, mergeWalletEntries) });
  const Dust = DustWallet(dustConfig);
  const [shielded, unshielded, dust] = await Promise.all([
    restoreOr(dir, "shielded", (s) => Shielded.tryRestore(s), () => Shielded.startWithSeed(seeds.shielded)),
    restoreOr(dir, "unshielded", (s) => Unshielded.tryRestore(s), () => Unshielded.startWithPublicKey(PublicKey.fromKeyStore(keystore))),
    restoreOr(dir, "dust", (s) => Dust.tryRestore(s), () => Dust.startWithSeed(seeds.dust)),
  ]);
  const wallet = await WalletFacade.init({ configuration: config, shielded: () => shielded, unshielded: () => unshielded, dust: () => dust });
  return { wallet, seeds, keystore };
}

export interface Wallet {
  readonly provider: MidnightWalletProvider;
  readonly night: bigint;
  readonly dust: bigint;
  readonly unshieldedAddress: string;
  stop(): Promise<void>;
}

export async function openWallet(env: EnvironmentConfiguration, mnemonic: string): Promise<Wallet> {
  const dir = snapshotDir(env, WalletSeeds.fromMnemonic(mnemonic));
  const resuming = readSnapshot(dir, "shielded") !== undefined;
  const { wallet, seeds, keystore } = await buildWallet(env, mnemonic, dir);
  const provider = await MidnightWalletProvider.withWallet(logger, env, wallet, seeds, keystore);
  try {
    process.stderr.write(
      resuming
        ? `syncing the wallet with ${env.networkId} from its saved state…\n`
        : `syncing the wallet with ${env.networkId} from genesis (this can take a while; later runs resume from where it stops)…\n`,
    );
    await provider.start(false);
    const stopReporting = reportProgress(wallet);
    // Save as it goes, so an interrupted first sync keeps what it has done.
    const saving = Rx.interval(60_000)
      .pipe(Rx.exhaustMap(() => saveSnapshots(dir, wallet).catch((error) => logger.warn({ error: String(error) }, "could not save the wallet state"))))
      .subscribe();
    const state = await synced(wallet).finally(() => {
      stopReporting();
      saving.unsubscribe();
    });
    await saveSnapshots(dir, wallet);
    const night = state.unshielded.balances[unshieldedToken().raw] ?? 0n;
    const dust = state.dust.balance(new Date());

    // Balance against a synced wallet, or a second transaction can reuse a dust UTXO the first one spent.
    const balanceTx = provider.balanceTx.bind(provider);
    provider.balanceTx = (async (...args: Parameters<typeof balanceTx>) => {
      await synced(wallet);
      return balanceTx(...args);
    }) as typeof provider.balanceTx;

    return {
      provider,
      night,
      dust,
      unshieldedAddress: keystore.getBech32Address().asString(),
      stop: async () => {
        // Save what this run's own transactions changed too; a failed save only costs the next run some syncing.
        await saveSnapshots(dir, wallet).catch((error) => logger.warn({ error: String(error) }, "could not save the wallet state"));
        await provider.stop();
      },
    };
  } catch (error) {
    await provider.stop().catch(() => {});
    throw error;
  }
}

export function providers(env: EnvironmentConfiguration, wallet: Wallet, secrets: TokenSecrets) {
  const zkConfigProvider = new NodeZkConfigProvider<CircuitId>(MANAGED_DIR);
  return createMidnightProviders({
    privateStateProvider: levelPrivateStateProvider<typeof PRIVATE_STATE_ID, PrivateState>({
      midnightDbName: path.join(STATE_DIR, "private-state"),
      privateStateStoreName: "cft-private-state",
      signingKeyStoreName: "cft-signing-keys",
      privateStoragePasswordProvider: () => secrets.storagePassword,
      accountId: wallet.provider.getCoinPublicKey(),
    }),
    publicDataProvider: indexerPublicDataProvider({
      queryURL: env.indexer,
      subscriptionURL: env.indexerWS,
    }),
    zkConfigProvider,
    proofProvider: httpClientProofProvider({
      url: env.proofServer,
      zkConfigProvider,
    }),
    walletProvider: wallet.provider,
    midnightProvider: wallet.provider,
    config: { networkId: env.networkId, ttlSeconds: 3600 },
  });
}
