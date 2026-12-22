# cft-client

A command-line client for a confidential token on Midnight preview. The token is OpenZeppelin's
`ConfidentialFungibleToken` (v0.4.0-alpha.5), wrapped by [`contract/CftToken.compact`](contract/CftToken.compact).
The client deploys the token, then registers accounts, mints, transfers, sweeps and reads balances, from a funded
preview wallet's mnemonic.

The wrapper exports only `register`, `mint`, `transfer`, `sweep`, `clearMemos` and `publishMetadata`. A deploy carries every circuit, and
OpenZeppelin warns that the full surface may not fit one transaction. `mint` is limited to one minter account, fixed
when the token is deployed: the deployer's.

It cannot drive the existing preview token `aa546c28…0985`. That contract is a different wrapper (it has
`transferWithMessage` and `clearDeposit`), and proofs only verify against the exact build that was deployed.

## Setup

You need Node 24 or later, Compact compiler 0.36.1 and Docker (for the proof server).

```sh
compact update --no-set-default 0.36.1
npm install
npm run compile        # contract/managed/: the JS contract, ZK IR and proving keys (about 8 min, 350 MB)
docker run -d --name proof-server -p 6300:6300 midnightntwrk/proof-server:9.0.2 midnight-proof-server -v
```

Most of the compile time and size is `publishMetadata`'s proving key. Its 256-byte payload is a runtime argument, and
a fully runtime event needs a large circuit (see [Token metadata](#token-metadata-mip-0018)).

The versions are pinned together. Compiler 0.36.1 emits code for compact-runtime 0.21.0, which is what Midnight.js
5.0.1 and ledger-v9 1.0.2 use. Proof server 9.0.2 belongs to the same ledger.

Put your wallet's 24 words in a file only you can read, and point the client at it:

```sh
export CFT_MNEMONIC_FILE=~/secrets/preview.mnemonic
```

The wallet pays fees in DUST, so its NIGHT must already be designated for DUST generation. Run `wallet` first, and
check that the unshielded address and balances match your wallet: the client derives keys from the mnemonic as
Midnight's wallet SDK does.

## Use

```sh
npm run cft -- wallet                                   # sync, show NIGHT and DUST
npm run cft -- deploy --name "Test Dollar" --symbol TUSD --decimals 2   # also publishes its MIP-0018 metadata
npm run cft -- metadata                                 # the token's metadata, as wallets read it
npm run cft -- register
npm run cft -- mint 100000                              # to yourself; or --to <account id>
npm run cft -- sweep                                    # credits land as pending; this makes them spendable
npm run cft -- balance
npm run cft -- transfer <recipient account id> 2500
npm run cft -- keys                                     # your account id, and an UmbraDB holdings credential
```

Commands work on the token you deployed last, unless you pass `--contract <address>` or set `CFT_CONTRACT`.
Amounts are in the token's smallest unit. A recipient must register before you can send to them, and gives you
their account id from `keys`.

Each command that submits a transaction syncs the wallet first. A first sync of a preview wallet can take minutes.

## Preprod

Preview is the default. For preprod, set `CFT_NETWORK=preprod`. Midnight no longer hosts preprod endpoints; they
are served by Blockfrost, so you also need a project token for a Midnight preprod project:

```sh
export CFT_NETWORK=preprod
export CFT_BLOCKFROST_PROJECT_ID=...   # testkit redacts it from the logs
npm run cft -- wallet
```

Each network has its own state: preprod's is in `.cft-client/preprod/` unless you set `CFT_STATE_DIR`, so
`deploy` and the commands that use the last deployed token never mix up networks.

## Token metadata (MIP-0018)

The token describes itself with [MIP-0018](https://github.com/midnight-experiments/mip-0018) on-chain token
metadata: one `Misc` event named `mip-0018:token-metadata[v1]`. It's a contract token (kind 3), and its `domainSep`
is `pad(32, "cft-client:token")`. `deploy` publishes `name`, `symbol` and `decimals` straight after the deployment,
since a constructor cannot emit. Mints and transfers never emit metadata.

`publishMetadata(payload)` is minter only, and emits the 256-byte payload it is given. The circuit cannot check the
payload, so the client builds it ([`src/mip0018.ts`](src/mip0018.ts)) and refuses any payload a consumer would
reject. Name and symbol must be 1–64 and 1–12 characters. `npm test` checks the codec against the MIP's 41 normative
payload vectors ([`test/vectors/mip-0018/`](test/vectors/mip-0018/README.md)).

`publish-metadata` publishes again, for example after a failed publish or to rename: `--name`, `--symbol` and
`--decimals` default to the token's own values. Anyone holding the minter key can rename the token this way.
`metadata` reads the events back as a consumer does, needs no wallet, and lists any rejected event.

## Keys and what is kept

Everything is derived from the mnemonic, each with its own domain tag:

- **The wallet's keys:** BIP-39 seed, then the HD wallet, as Midnight's wallet SDK does.
- **The token's account secret (`sk`):** your account id is `persistentHash([sk])`.
- **The token's encryption secret (`ek`):** your amounts are encrypted to the key derived from it.
- **The private-state store's password:** unless you set `CFT_STORAGE_PASSWORD`.

The same mnemonic therefore gives the same token account on every token. Account ids are public, so your accounts on
two tokens can be linked.

`.cft-client/` (or `CFT_STATE_DIR`) holds:

- **`deployments.json`:** the tokens deployed from here.
- **`known/<address>.json`:** your last known amounts.
- **`private-state/`:** the contract maintenance key of each token you deployed. Keep it if you want to upgrade the
  contract.
- **`wallet-state/<id>/`:** the wallet's synced state, so a run resumes from where the last one stopped instead of
  syncing preview from genesis. It is saved every minute while syncing and when a command finishes. It holds your
  wallet's coins and history but not its keys. Delete it to force a full resync.
- **`logs/`:** logs.

## How amounts are known

A balance on chain is an exponential ElGamal ciphertext. Decrypting one gives `v·G`, and `v` takes a discrete-log
search. Every credit also leaves a memo that decrypts directly. The client reads amounts with the code in
`src/oz-cft/`, copied from UmbraDB's `src/standards/oz-cft/`. It tries the amounts it last recorded, then sums of
memos, then a search up to 2^32.

Spending proves your balance's plaintext (`wit_PlaintextBalance`), so the client must know it. Keep balances under
2^32 base units, or keep `known/`.

`clear-memos` deletes the memos. It refuses unless the client knows every amount, and it records them first. Without
that record, a balance past the search could no longer be spent.

## Reading with UmbraDB

`keys` prints a credential for UmbraDB's `holdings-oz-cft` source. Add the token to that module's `contracts` and
open a session with the credential. `fieldOffset` is 0 for this wrapper.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

`contract/vendor/Mip0018.compact` and `test/vectors/mip-0018/` are copied from
[midnight-experiments/mip-0018](https://github.com/midnight-experiments/mip-0018) and stay under Apache-2.0 only.
