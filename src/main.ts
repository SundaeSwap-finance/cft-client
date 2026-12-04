/**
 * The commands. Run through cli.ts, which moves into the state directory first.
 */

import { parseArgs } from "node:util";
import { deployContract, findDeployedContract } from "@midnight-ntwrk/midnight-js-contracts";
import { indexerPublicDataProvider } from "@midnight-ntwrk/midnight-js-indexer-public-data-provider";
import { previewEnvironment, readMnemonic, STATE_DIR, type TokenSecrets, tokenSecrets } from "./config.ts";
import type { CftHoldings } from "./oz-cft/index.ts";
import { fieldToBytes } from "./oz-cft/jubjub.ts";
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
                                deploy a new token, with you as its only minter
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
  const env = previewEnvironment();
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
      queryURL: previewEnvironment().indexer,
      subscriptionURL: previewEnvironment().indexerWS,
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
      const wallet = await openWallet(previewEnvironment(), mnemonic);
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
