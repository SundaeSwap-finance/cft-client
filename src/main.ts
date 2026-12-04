/**
 * The commands. Run through cli.ts, which moves into the state directory first.
 */

import { parseArgs } from "node:util";
import { deployContract, findDeployedContract } from "@midnight-ntwrk/midnight-js-contracts";
import { getAllContractEvents, indexerPublicDataProvider } from "@midnight-ntwrk/midnight-js-indexer-public-data-provider";
import type { PublicDataProvider } from "@midnight-ntwrk/midnight-js-types";
import { networkEnvironment, readMnemonic, STATE_DIR, type TokenSecrets, tokenSecrets } from "./config.ts";
import type { CftHoldings } from "./oz-cft/index.ts";
import { fieldToBytes } from "./oz-cft/jubjub.ts";
import { classifyEvent, type CommonFields, commonFieldRecords, commonFields, type Decoded, encodePayload, KIND, TOKEN_DOMAIN } from "./mip0018.ts";
import { lastDeployment, readKnown, recordDeployment, writeKnown } from "./store.ts";
import {
  accountIdOf,
  compiledToken,
  holdings,
  type Known,
  PRIVATE_STATE_ID,
  Plaintexts,
  readToken,
  scalarOf,
  type TokenRead,
} from "./token.ts";
import { openWallet, providers, type Wallet } from "./wallet.ts";

const USAGE = `usage: npm run cft -- <command> [options]

  keys                          your token account id, and the credential UmbraDB's holdings API takes
  wallet                        sync the wallet and show its NIGHT and DUST
  deploy --name N --symbol S [--decimals D]
                                deploy a new token, with you as its only minter, and publish its MIP-0018 metadata
  metadata                      the token's MIP-0018 metadata, as a wallet or explorer reads it (no wallet needed)
  publish-metadata [--name N] [--symbol S] [--decimals D]
                                publish MIP-0018 metadata again (each defaults to the token's own); minter only
  balance                       your spendable and pending amounts (no wallet needed)
  register                      register your account with the token
  mint <amount> [--to <account>]
                                mint to an account (yours by default); minter only
  transfer <account> <amount>   send from your spendable balance to another registered account
  sweep                         move received (pending) amounts into your spendable balance
  clear-memos                   delete your received-credit memos (only once the client knows your amounts)

options: --contract <address>   the token; else CFT_CONTRACT, else the last one deployed from here
amounts are in the token's smallest unit.

environment:
  CFT_MNEMONIC_FILE  file holding the wallet's BIP-39 mnemonic (or CFT_MNEMONIC)
  CFT_PROOF_SERVER   proof server URL, default http://127.0.0.1:6300
  CFT_STATE_DIR      where deployments, known amounts, private state and logs go (${STATE_DIR})`;

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

function bytes32(text: string, what: string): Uint8Array {
  const clean = text.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new UsageError(`${what} must be 32 bytes of hex`);
  return Uint8Array.from(Buffer.from(clean, "hex"));
}

function amountOf(text: string | undefined): bigint {
  if (text === undefined || !/^[0-9]+$/.test(text)) throw new UsageError("an amount is a whole number of the token's smallest unit");
  const value = BigInt(text);
  if (value === 0n || value >= 1n << 128n) throw new UsageError("an amount is between 1 and 2^128 - 1");
  return value;
}

class UsageError extends Error {}

type Accepted = Extract<Decoded, { result: "accept" }>;

/** The MIP-0018 payload of the token's one identity (kind 3, TOKEN_DOMAIN); a UsageError if a field breaks the MIP. */
function metadataPayload(name: string, symbol: string, decimals: number): Uint8Array {
  try {
    return encodePayload(TOKEN_DOMAIN, KIND.contractToken, commonFieldRecords(name, symbol, decimals));
  } catch (error) {
    throw new UsageError(`MIP-0018 metadata: ${(error as Error).message}`);
  }
}

/**
 * The contract's MIP-0018 events in chain order, classified as a consumer does, with the identities they describe.
 * Events of other names are ignored and rejected ones are listed but never applied.
 */
async function readMetadata(publicData: PublicDataProvider, address: string, transactionHash?: string) {
  const events: { id: number; payload: Uint8Array; decoded: Decoded }[] = [];
  for await (const e of getAllContractEvents(publicData, { contractAddress: address, types: ["Misc"], ...(transactionHash ? { transactionHash } : {}) })) {
    if (e.eventType !== "Misc") continue;
    const payload = Uint8Array.from(Buffer.from(e.payload, "hex"));
    const decoded = classifyEvent(e.eventType, Buffer.from(e.name, "hex"), payload);
    if (decoded.result !== "ignore") events.push({ id: e.id, payload, decoded });
  }
  const byIdentity = new Map<string, Accepted[]>();
  for (const { decoded } of events) {
    if (decoded.result !== "accept") continue;
    const id = `${hex(decoded.domainSep)}:${decoded.kind}`;
    byIdentity.set(id, [...(byIdentity.get(id) ?? []), decoded]);
  }
  const identities: { domainSep: string; kind: number; fields: CommonFields }[] = [];
  for (const [id, payloads] of byIdentity) {
    const fields = commonFields(payloads);
    const [domainSep, kind] = id.split(":");
    if (fields !== null) identities.push({ domainSep: domainSep!, kind: Number(kind), fields });
  }
  return { events, identities };
}

const KIND_NAMES: Record<number, string> = { 1: "shielded UTXO", 2: "unshielded UTXO", 3: "contract token" };

function showIdentity(i: { domainSep: string; kind: number; fields: CommonFields }): void {
  const text = Buffer.from(i.domainSep, "hex").toString("utf8").replace(/\0+$/, "");
  const printable = /^[\x20-\x7e]+$/.test(text) ? `  ("${text}")` : "";
  console.log(`identity   domainSep ${i.domainSep}${printable}, kind ${i.kind} (${KIND_NAMES[i.kind]})`);
  const f = i.fields;
  if (f.name !== undefined) console.log(`  name          ${f.name}`);
  if (f.symbol !== undefined) console.log(`  symbol        ${f.symbol}`);
  if (f.decimals !== undefined) console.log(`  decimals      ${f.decimals}`);
  if (f.standards !== undefined) console.log(`  standards     ${f.standards.join(" ") || "(none)"}`);
  if (f.image !== undefined) console.log(`  image         ${f.image}`);
  if (f.image_sha256 !== undefined) console.log(`  image_sha256  ${f.image_sha256}`);
  if (f.unusable.length > 0) console.log(`  unusable      ${f.unusable.join(", ")}`);
}

/** Waits for the indexer to serve the event of `txHash`, and checks it is exactly the payload that was sent. */
async function confirmMetadata(publicData: PublicDataProvider, address: string, txHash: string, sent: Uint8Array): Promise<void> {
  for (let attempt = 0; attempt < 10; attempt++) {
    const { events } = await readMetadata(publicData, address, txHash);
    if (events.length > 0) {
      const [{ payload, decoded: d }] = events as [(typeof events)[number]];
      if (events.length !== 1 || d.result !== "accept") throw new Error(`the indexer serves an unexpected MIP-0018 event for ${txHash}: ${JSON.stringify(d)}`);
      // The indexer may drop trailing zero bytes; the MIP reads them as zero.
      const full = new Uint8Array(sent.length);
      full.set(payload);
      if (payload.length > sent.length || Buffer.compare(full, sent) !== 0) throw new Error(`the MIP-0018 event of ${txHash} differs from the payload sent`);
      console.log(`MIP-0018 event confirmed in tx ${txHash}:`);
      showIdentity({ domainSep: hex(d.domainSep), kind: d.kind, fields: commonFields([d])! });
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 3000));
  }
  throw new Error(`the indexer has not served the MIP-0018 event of ${txHash} yet: check later with \`metadata\``);
}

function show(read: TokenRead, h: CftHoldings | null, account: string): void {
  const { name, symbol, decimals } = read.cft;
  const fmt = (v: bigint | null) => {
    if (v === null) return "unknown (past the 2^32 search)";
    const unit = 10n ** BigInt(decimals);
    const whole = `${v / unit}${decimals > 0 ? `.${(v % unit).toString().padStart(decimals, "0")}` : ""}`;
    return `${v} (${whole} ${symbol})`;
  };
  console.log(`token      ${name} (${symbol}), ${decimals} decimals`);
  console.log(`account    ${account}`);
  if (h === null) {
    console.log("registered no: run `register` first");
    return;
  }
  console.log(`spendable  ${fmt(h.spendable)}`);
  console.log(`pending    ${fmt(h.pending)}${h.pending !== null && h.pending > 0n ? "  (run `sweep` to make it spendable)" : ""}`);
  if (h.escrowed !== 0n) console.log(`escrowed   ${fmt(h.escrowed)}`);
  console.log(`memos      ${h.credits.length} credit${h.credits.length === 1 ? "" : "s"} received`);
}

const knownOf = (h: CftHoldings | null): Known => ({
  ...(h?.spendable == null ? {} : { spendable: h.spendable }),
  ...(h?.pending == null ? {} : { pending: h.pending }),
});

/** A wallet and the token's providers, for the commands that submit transactions. */
async function session(secrets: TokenSecrets, mnemonic: string) {
  const env = networkEnvironment();
  const wallet: Wallet = await openWallet(env, mnemonic);
  if (wallet.dust === 0n) {
    await wallet.stop();
    throw new UsageError(
      `the wallet has no DUST to pay fees (NIGHT ${wallet.night}). Designate its NIGHT for DUST generation in your wallet, then wait for DUST to accrue.`,
    );
  }
  const plaintexts = new Plaintexts(scalarOf(secrets));
  const p = providers(env, wallet, secrets);
  const compiledContract = compiledToken(secrets, plaintexts);
  return {
    wallet,
    plaintexts,
    providers: p,
    compiledContract,
    find: (contractAddress: string) =>
      findDeployedContract(p, { compiledContract, contractAddress, privateStateId: PRIVATE_STATE_ID, initialPrivateState: {} }),
  };
}

type Session = Awaited<ReturnType<typeof session>>;

function report(label: string, tx: { public: { txHash: string; blockHeight: number } }): void {
  console.log(`${label}: tx ${tx.public.txHash} in block ${tx.public.blockHeight}`);
}

export async function main(argv: string[]): Promise<void> {
  const { positionals, values } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      contract: { type: "string" },
      name: { type: "string" },
      symbol: { type: "string" },
      decimals: { type: "string" },
      to: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });
  const [command, ...rest] = positionals;
  if (command === undefined || values.help) {
    console.log(USAGE);
    return;
  }

  const mnemonic = readMnemonic();
  const secrets = tokenSecrets(mnemonic);
  const scalar = scalarOf(secrets);
  const me = accountIdOf(secrets.secretKey);

  const contract = (): string => {
    const address = values.contract ?? process.env.CFT_CONTRACT ?? lastDeployment()?.address;
    if (address === undefined) throw new UsageError("no token: pass --contract, set CFT_CONTRACT, or deploy one");
    return hex(bytes32(address, "the contract address"));
  };

  /** Runs `work` in a session, then stops the wallet whatever happens. */
  const withSession = async (work: (s: Session) => Promise<void>) => {
    const s = await session(secrets, mnemonic);
    try {
      await work(s);
    } finally {
      await s.wallet.stop();
    }
  };

  /** Reads the token and the caller's amounts, checked against the amounts last recorded. */
  const current = async (s: Session | undefined, address: string) => {
    const publicData = s?.providers.publicDataProvider ?? indexerPublicDataProvider({
      queryURL: networkEnvironment().indexer,
      subscriptionURL: networkEnvironment().indexerWS,
    });
    const read = await readToken(publicData, address);
    const h = holdings(read, scalar, readKnown(address));
    if (h !== null && h.account !== me) throw new Error(`your key is registered to account ${h.account}, not ${me}`);
    return { read, h };
  };

  /** Records the amounts after a transaction that should leave `expected`, and shows them. */
  const settle = async (s: Session, address: string, expected: Known) => {
    writeKnown(address, expected);
    const { read, h } = await current(s, address);
    if (h !== null) writeKnown(address, knownOf(h));
    show(read, h, me);
  };

  switch (command) {
    case "keys": {
      const key = `0x${hex(fieldToBytes(scalar))}`;
      console.log(`account id   ${me}   (give it to senders)`);
      console.log(`umbradb key  ${key}   (secret: it decrypts your amounts)`);
      const address = values.contract ?? process.env.CFT_CONTRACT ?? lastDeployment()?.address;
      if (address !== undefined) console.log(`credential   ${JSON.stringify({ contract: `0x${contract()}`, key })}`);
      return;
    }

    case "wallet": {
      const wallet = await openWallet(networkEnvironment(), mnemonic);
      try {
        console.log(`unshielded address  ${wallet.unshieldedAddress}`);
        console.log(`NIGHT               ${wallet.night}`);
        console.log(`DUST                ${wallet.dust}`);
      } finally {
        await wallet.stop();
      }
      return;
    }

    case "deploy": {
      const name = values.name;
      const symbol = values.symbol;
      const decimals = Number(values.decimals ?? "0");
      if (name === undefined || symbol === undefined) throw new UsageError("deploy needs --name and --symbol");
      if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) throw new UsageError("--decimals is 0 to 18");
      // Checked before anything is spent: a token whose name the MIP refuses could not describe itself.
      const payload = metadataPayload(name, symbol, decimals);
      await withSession(async (s) => {
        process.stderr.write("proving and submitting the deployment…\n");
        const deployed = await deployContract(s.providers, {
          compiledContract: s.compiledContract,
          args: [name, symbol, BigInt(decimals), bytes32(me, "the minter")],
          privateStateId: PRIVATE_STATE_ID,
          initialPrivateState: {},
        });
        const pub = deployed.deployTxData.public;
        recordDeployment({ address: deployed.contractAddress, name, symbol, decimals, txHash: pub.txHash, blockHeight: pub.blockHeight });
        console.log(`deployed ${name} (${symbol}) at ${deployed.contractAddress}`);
        console.log(`tx ${pub.txHash} in block ${pub.blockHeight}; minter ${me}`);
        console.log(`its maintenance key is in ${STATE_DIR}/private-state: keep it to upgrade the contract`);
        // A constructor cannot emit, so the metadata goes out in a second transaction (MIP-0018 "Publishing").
        process.stderr.write("proving and submitting publishMetadata…\n");
        try {
          const published = await deployed.callTx.publishMetadata(payload);
          report("published MIP-0018 metadata", published);
          await confirmMetadata(s.providers.publicDataProvider, deployed.contractAddress, published.public.txHash, payload);
        } catch (error) {
          throw new Error(`the token is deployed, but its metadata was not published: run \`publish-metadata\`\n${(error as Error).message}`);
        }
      });
      return;
    }

    case "metadata": {
      const address = contract();
      const publicData = indexerPublicDataProvider({ queryURL: networkEnvironment().indexer, subscriptionURL: networkEnvironment().indexerWS });
      const { events, identities } = await readMetadata(publicData, address);
      const rejected = events.filter((e) => e.decoded.result === "reject");
      console.log(`contract   ${address}`);
      console.log(`events     ${events.length} MIP-0018 event${events.length === 1 ? "" : "s"}${rejected.length ? `, ${rejected.length} rejected` : ""}`);
      for (const e of rejected) if (e.decoded.result === "reject") console.log(`  rejected event ${e.id}: ${e.decoded.reason} at byte ${e.decoded.offset}`);
      if (identities.length === 0) console.log("no token metadata: run `publish-metadata`");
      for (const i of identities) showIdentity(i);
      return;
    }

    case "publish-metadata": {
      const address = contract();
      await withSession(async (s) => {
        const { read } = await current(s, address);
        if (hex(read.ledger.minter) !== me) throw new UsageError(`only the minter ${hex(read.ledger.minter)} may publish metadata`);
        const decimals = values.decimals === undefined ? read.cft.decimals : Number(values.decimals);
        const payload = metadataPayload(values.name ?? read.cft.name, values.symbol ?? read.cft.symbol, decimals);
        const found = await s.find(address);
        process.stderr.write("proving and submitting publishMetadata…\n");
        const published = await found.callTx.publishMetadata(payload);
        report("published MIP-0018 metadata", published);
        await confirmMetadata(s.providers.publicDataProvider, address, published.public.txHash, payload);
      });
      return;
    }

    case "balance": {
      const address = contract();
      const { read, h } = await current(undefined, address);
      if (h !== null) writeKnown(address, { ...readKnown(address), ...knownOf(h) });
      show(read, h, me);
      return;
    }

    case "register": {
      const address = contract();
      await withSession(async (s) => {
        const { h } = await current(s, address);
        if (h !== null) throw new UsageError(`account ${me} is already registered`);
        const found = await s.find(address);
        process.stderr.write("proving and submitting register…\n");
        report("registered", await found.callTx.register());
        await settle(s, address, { spendable: 0n, pending: 0n });
      });
      return;
    }

    case "mint": {
      const address = contract();
      const value = amountOf(rest[0]);
      const to = values.to === undefined ? me : hex(bytes32(values.to, "--to"));
      await withSession(async (s) => {
        const { read, h } = await current(s, address);
        if (hex(read.ledger.minter) !== me) throw new UsageError(`only the minter ${hex(read.ledger.minter)} may mint`);
        if (!read.cft.encryptionKeys.has(to)) throw new UsageError(`account ${to} is not registered`);
        const found = await s.find(address);
        process.stderr.write("proving and submitting mint…\n");
        report(`minted ${value} to ${to}`, await found.callTx.mint(bytes32(to, "--to"), value));
        const known = knownOf(h);
        await settle(s, address, to === me && known.pending !== undefined ? { ...known, pending: known.pending + value } : known);
      });
      return;
    }

    case "transfer": {
      const address = contract();
      const to = hex(bytes32(rest[0] ?? "", "the recipient"));
      const value = amountOf(rest[1]);
      await withSession(async (s) => {
        const { read, h } = await current(s, address);
        if (h === null) throw new UsageError("register first");
        if (to === me) throw new UsageError("send to another account");
        if (!read.cft.encryptionKeys.has(to)) throw new UsageError(`account ${to} is not registered`);
        if (h.spendable === null) throw new UsageError("your spendable amount is unknown: it is past the 2^32 search");
        if (h.spendable < value) {
          throw new UsageError(`spendable is ${h.spendable}${h.pending ? `; ${h.pending} is pending: run \`sweep\` first` : ""}`);
        }
        s.plaintexts.remember(read.ledger.CFT__balances.lookup(bytes32(me, "account")), h.spendable);
        const found = await s.find(address);
        process.stderr.write("proving and submitting transfer…\n");
        report(`sent ${value} to ${to}`, await found.callTx.transfer(bytes32(to, "the recipient"), value));
        await settle(s, address, { ...knownOf(h), spendable: h.spendable - value });
      });
      return;
    }

    case "sweep": {
      const address = contract();
      await withSession(async (s) => {
        const { h } = await current(s, address);
        if (h === null) throw new UsageError("register first");
        if (h.pending === 0n) throw new UsageError("nothing is pending");
        const found = await s.find(address);
        process.stderr.write("proving and submitting sweep…\n");
        report("swept", await found.callTx.sweep());
        const known = h.spendable !== null && h.pending !== null ? { spendable: h.spendable + h.pending, pending: 0n } : { pending: 0n };
        await settle(s, address, known);
      });
      return;
    }

    case "clear-memos": {
      const address = contract();
      await withSession(async (s) => {
        const { read, h } = await current(s, address);
        if (h === null) throw new UsageError("register first");
        // Without memos the amounts can only be recovered from the client's record, so it must hold both.
        if (h.spendable === null || h.pending === null) throw new UsageError("your amounts are not all known: clearing could lock them");
        if (h.credits.length === 0) throw new UsageError("there are no memos");
        writeKnown(address, knownOf(h));
        const epoch = read.ledger.CFT__creditEpochs.lookup(bytes32(me, "account")).read();
        const found = await s.find(address);
        process.stderr.write("proving and submitting clearMemos…\n");
        report("cleared memos", await found.callTx.clearMemos(epoch));
        await settle(s, address, knownOf(h));
      });
      return;
    }

    default:
      throw new UsageError(`unknown command ${command}\n\n${USAGE}`);
  }
}

export { UsageError };
