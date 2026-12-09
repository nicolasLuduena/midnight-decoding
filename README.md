# midnight-decoding

A standalone Rust library crate for inspecting and decoding Midnight transactions across ledger versions.

## Why midnight-decoding

A Midnight network keeps transactions from every ledger version it has run, and each version serializes its own Rust types under its own tag. Reading a chain from genesis means compiling Ledger 8 and Ledger 9 side by side, which pulls in 19 upstream crates pinned to exact versions that build together. This crate holds those pins in one place and dispatches by serialization tag into one set of plain Rust types. When you still need the raw upstream types, `midnight_decoding::typed` decodes into them and re-exports the pinned crates so your project never manages duplicate versions.

Transaction bytes often come from untrusted peers. Because Midnight's format stores shared nodes in a DAG, a small payload can describe millions of items, cause deep recursion, or make upstream crates panic. `midnight-decoding` runs decoding on a pooled 64 MiB-stack decoder thread, turns upstream panics into errors, and enforces limits on byte size, storage node counts, child references, system-transaction list lengths, hashing work, and contract logs before doing unbounded work. Library code denies `unwrap`, `expect`, slice indexing, and `panic!` at compile time.

Dependencies stay opt-in. `inspect` builds with `--no-default-features` and pulls in zero upstream ledger crates. Single-version builds compile only the ledger version a network uses. SCALE block and runtime-event decoding sit behind the `block` feature, and async WebSocket RPC lives in the companion `midnight-node` crate.

Differential tests compare real network fixtures field by field against upstream typed decoders, and property tests (`proptest`) mutate those fixtures on every run. Hostile-input tests wrap the global allocator to assert heap and wall-time ceilings on forged list lengths, DAG-amplification payloads, and oversized or forged-length blocks, runtime metadata, and runtime events. Manifest and compile-time tests check exact `=x.y.z` upstream pins and cross-version file symmetry. CI checks `Cargo.lock` against the RustSec advisory database and fails on any drift from the `cargo-public-api` snapshot. An extended verification suite adds `cargo-hack` feature-powerset runs, `cargo-mutants` mutation tests, and `libFuzzer` targets for transactions, typed decoding, blocks, runtime metadata, runtime events, and transaction outcomes, seeded from real network fixtures.

## Features

- `ledger-8` (enabled by default): decodes Ledger 8 transactions using the pinned upstream Ledger 8 crates.
- `ledger-9` (enabled by default): decodes Ledger 9 transactions using the pinned upstream Ledger 9 crates.
- `block` (opt-in): decodes SCALE Midnight blocks, Substrate V14/V15/V16 runtime metadata, runtime events (`System.Events`), and transaction execution outcomes (`midnight_decoding::block`). It stays off by default so transaction-only tools build without SCALE or metadata dependencies.
- `bech32` (opt-in): network-aware Midnight Bech32m encoding and decoding for unshielded addresses, shielded addresses, and (with a ledger feature) viewing keys. Without it, no Bech32 dependency is built.
- `serde` (opt-in): derives `serde::Serialize` and `serde::Deserialize` on the version-neutral models (`Transaction`, `SystemTransaction`, `ContractEvents`, `Inspection`, `LedgerVersion`, `PayloadKind`, `Limits`, `DecryptedCoin`, `ShieldedCoinKind`, everything they contain, and the `block` module's blocks, headers, extrinsics, events, and outcomes) using plain derived representations, so a `Transaction` round-trips through `serde_json`. `ViewingKey` never implements either trait, so secret key material cannot be serialized by accident. Deserializing does not repeat the checks that decoding runs (tag and entry-point character filtering, block framing, limit bounds), so deserialize only data you produced or trust, and load `Limits` only from trusted configuration.
- Single-version builds (`--no-default-features --features ledger-8` or `--no-default-features --features ledger-9`): compile in only the ledger version you need. Passing a transaction for a known version whose feature is off returns `Error::VersionNotCompiledIn(version)`.
- `--no-default-features`: builds with no upstream Midnight ledger crates for tag inspection only.

To connect to a Midnight node over JSON-RPC WebSocket (`ws://` or `wss://`), use the companion [`midnight-node`](crates/midnight-node) workspace crate. Keeping it separate leaves async runtime and WebSocket dependencies out of `midnight-decoding`.

## Inspect

`inspect` reads the `midnight:<tag>:` prefix from raw serialized bytes to tell whether the payload is a user transaction or a system transaction and which ledger version wrote it. It also returns the SHA-256 hash of the bytes as given, and it builds with no upstream ledger crates.

```rust
use midnight_decoding::{Error, LedgerVersion, PayloadKind, inspect};

fn main() -> Result<(), Error> {
    let bytes = b"midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):...";
    let info = inspect(bytes)?;

    println!("tag: {}", info.tag);
    println!("hash: {:02x?}", info.hash);

    match info.kind {
        PayloadKind::Transaction(LedgerVersion::V8) => println!("Ledger 8 transaction"),
        PayloadKind::Transaction(LedgerVersion::V9) => println!("Ledger 9 transaction"),
        PayloadKind::SystemTransaction(version) => println!("{version} system transaction"),
        PayloadKind::Unknown => println!("unknown Midnight tag: {}", info.tag),
        _ => {}
    }

    Ok(())
}
```

`info.hash` is the SHA-256 of the raw input bytes. For canonical ledger serializations this matches the hash Midnight nodes report; non-canonical encodings or trailing bytes hash differently.

## Read

`read_transaction` decodes untrusted transaction bytes of any compiled-in ledger version (Ledger 8 or Ledger 9) into one plain, version-neutral `Transaction` description with enough detail to index without applying ledger state:

- transaction hash as computed by the ledger, ledger version, kind and reward-claim details, earliest time to live, and wallet-facing transaction `identifiers`;
- every intent (`intents`) with its segment, ledger-computed intent hash, and time to live;
- every contract action (`contract_actions`), including call entry points, deployed contract addresses and tagged serialized initial state, and maintenance update changes in ledger order (authority replacements, inserted/removed verifier keys and IR, and unrecognized updates);
- every unshielded input and created unshielded output (`unshielded_inputs`, `unshielded_outputs`), each carrying the `intent_hash` and `output_no` the ledger knows the coin by;
- every shielded offer (`shielded_offers`) with its inputs (nullifiers, contract if any), outputs (commitments, contract if any, tagged ciphertexts if any), transients, declared value deltas per token type, and counts;
- every Dust spend and Dust registration (`dust_actions.spends`, `dust_actions.registrations`) with all non-proof, non-signature fields alongside the fee totals;
- contract events (`contract_events`): Ledger 9 reports typed contract events as `ContractEvents::Read(_)`; Ledger 8 keeps logs untyped and reports `ContractEvents::Untyped`.

Decoding runs on a bounded pool of reusable 64 MiB-stack decoder threads (at most `available_parallelism()`, capped at 8; extra callers wait their turn) and checks limits on input size, storage node counts and child references, item counts, deployment hashing and initial-state serialization, intent hashing, Ledger 8 written-out storage nodes, transcript operations, and logged bytes. Passing the size limit returns `Error::TooLarge`, passing a structural or resource limit returns `Error::LimitExceeded` (distinct from `Error::Malformed` for corrupt bytes; node-count and child-reference limits are checked on the raw node list before full validation), and passing event limits still returns the transaction with `ContractEvents::Refused`. Use `read_transaction_with_limits` to pass custom `Limits`.

Memory and time grow with input size, so `max_transaction_size` is the main bound. In release-build measurements on constructed inputs (measured behavior, not a proven upper bound), a valid contract deployment with a dense state map takes about 1 GiB and 7 seconds to read at 4 MiB, and about 250 MiB and 1.3 seconds at 1 MiB. Lower `max_transaction_size` on a public endpoint. The node and child-reference limits change little at the default size, and matter mainly when you raise the size limit. Catching upstream panics as `Error::LedgerFailed` requires stack unwinding, so a binary built with `panic = "abort"` exits on an upstream panic.

```rust
use midnight_decoding::{
    ContractEvents, Error, Limits, read_transaction, read_transaction_with_limits,
};

fn show_transaction(bytes: &[u8]) -> Result<(), Error> {
    let tx = read_transaction(bytes)?;
    println!("ledger: {}", tx.ledger_version);
    println!("hash: {:02x?}", tx.hash);
    println!(
        "intents: {}, identifiers: {}",
        tx.intents.len(),
        tx.identifiers.len()
    );
    println!("contract actions: {}", tx.contract_actions.len());
    println!(
        "Dust spends: {}, fee offered: {}",
        tx.dust_actions.spend_count(),
        tx.dust_actions.fee_offered_by_spends
    );

    match &tx.contract_events {
        ContractEvents::Read(events) => {
            for event in events {
                println!(
                    "event type={} name={:?}",
                    event.event_type.name(),
                    event.name()
                );
            }
        }
        ContractEvents::Untyped => println!("contract logs are untyped in {}", tx.ledger_version),
        ContractEvents::Refused(reason) => println!("contract events not read: {reason}"),
        _ => {}
    }

    // Or supply tighter limits for an untrusted public endpoint:
    let mut strict = Limits::default();
    strict.max_transaction_size = 1 << 20;
    strict.max_items = 1_000;
    let _tx = read_transaction_with_limits(bytes, strict)?;

    Ok(())
}
```

### System transactions

`read_system_transaction` and `read_system_transaction_with_limits` decode chain-generated system transactions for any compiled-in ledger version into one version-neutral `SystemTransaction` (ledger hash, ledger version, and `SystemTransactionKind`). They use the same error types, byte size limit, pre-decode list item limit, and pooled 64 MiB-stack decoder threads as `read_transaction`.

```rust
use midnight_decoding::{Error, SystemTransactionKind, read_system_transaction};

fn show_system_transaction(bytes: &[u8]) -> Result<(), Error> {
    let tx = read_system_transaction(bytes)?;
    println!("ledger: {}, hash: {:02x?}", tx.ledger_version, tx.hash);

    match &tx.kind {
        SystemTransactionKind::OverwriteParameters { parameters } => {
            println!("updated ledger parameters ({} bytes)", parameters.len());
        }
        SystemTransactionKind::DistributeNight {
            claim_kind,
            outputs,
        } => {
            println!(
                "distributed Night ({claim_kind:?}) to {} outputs",
                outputs.len()
            );
        }
        SystemTransactionKind::PayBlockRewardsToTreasury { amount } => {
            println!("paid {amount} Night in block rewards to treasury");
        }
        SystemTransactionKind::PayFromTreasuryShielded {
            token_type,
            outputs,
            ..
        } => {
            println!(
                "paid token {:02x?} to {} shielded outputs",
                token_type,
                outputs.len()
            );
        }
        SystemTransactionKind::PayFromTreasuryUnshielded {
            token_type,
            outputs,
        } => {
            println!(
                "paid token {:02x?} to {} unshielded outputs",
                token_type,
                outputs.len()
            );
        }
        SystemTransactionKind::DistributeReserve { amount } => {
            println!("distributed {amount} Night from reserve");
        }
        SystemTransactionKind::CNightGeneratesDustUpdate { events } => {
            println!("recorded {} cNight Dust generation events", events.len());
        }
        SystemTransactionKind::UnlockToTreasury { amount } => {
            println!("unlocked {amount} Night to treasury");
        }
        SystemTransactionKind::UnlockToReserve { amount } => {
            println!("unlocked {amount} Night to reserve");
        }
        other => println!("system transaction kind: {}", other.name()),
    }

    Ok(())
}
```

### Viewing keys

On top of Read, `ViewingKey` (available when at least one ledger feature is enabled) finds the shielded outputs and transients of a read `Transaction` that a 32-byte Zswap encryption secret key can decrypt. `ViewingKey::from_bytes` validates the key against the upstream representation so an invalid key is refused with `Error::InvalidViewingKey`. `ViewingKey::from_hex` takes the same 32 bytes as 64 hex digits (either case, with an optional single `0x`), decoding them into a buffer that is wiped on drop, and refuses anything else (`0X…`, `0x0x…`, whitespace, wrong length) with `Error::InvalidViewingKey`. Dropping the key wipes its bytes, and `Debug` output redacts them.

Both matching methods dispatch to the upstream crates of `tx.ledger_version` and return a `DecryptedCoin` for each matched shielded output or transient, reporting its `offer` index, `position`, `kind` (`ShieldedCoinKind::Output` or `ShieldedCoinKind::Transient`), `value`, `token_type`, and `nonce`. Decryption runs inline on the caller's thread with each coin guarded separately against upstream panics. Coins without a ciphertext and ciphertexts that do not deserialize are skipped; an upstream panic stops matching and returns `Error::LedgerFailed`.

- `ViewingKey::match_transaction_for_owner(&tx, coin_public_key)` decrypts each ciphertext and recomputes the coin's commitment for `coin_public_key`, keeping a coin only when it matches the output's or transient's on-chain `commitment`. Lying ciphertexts, coins belonging to another owner, and contract-owned outputs are skipped. Use this method (or the wallet) before crediting any balance. The coin public key is a separate wallet key (upstream `SecretKeys::coin_public_key()`) and cannot be derived from the viewing key. A transient is created and spent inside the same offer, so credit only outputs, and only from offers the chain applied (a fallible offer takes effect only when its segment succeeded).
- `ViewingKey::match_transaction_unchecked(&tx)` decrypts without a coin public key. The returned `value`, `token_type`, and `nonce` are what the sender encrypted and are not checked against the coin on chain: a sender can encrypt a fake value for a real output. Use `match_transaction_unchecked` only to decide whether a transaction is relevant when you hold only a viewing key, and use `match_transaction_for_owner` (or the wallet) before crediting any balance. Anyone who knows the matching public encryption key can make a transaction match, so an unchecked match does not prove a payment.

```rust
use midnight_decoding::{Error, ShieldedCoinKind, ViewingKey, read_transaction};

fn scan_shielded(
    bytes: &[u8],
    key_bytes: [u8; 32],
    coin_public_key: [u8; 32],
) -> Result<(), Error> {
    let key = ViewingKey::from_bytes(key_bytes)?;
    let tx = read_transaction(bytes)?;

    for coin in key.match_transaction_for_owner(&tx, coin_public_key)? {
        let offer = &tx.shielded_offers[coin.offer];
        let label = match coin.kind {
            ShieldedCoinKind::Output => "output",
            ShieldedCoinKind::Transient => "transient",
        };
        println!(
            "segment {} ({:?}) {label}[{}]: value={} token={:02x?} nonce={:02x?}",
            offer.segment, offer.part, coin.position, coin.value, coin.token_type, coin.nonce,
        );
    }

    Ok(())
}
```

### Bech32m addresses and viewing keys (`bech32` feature)

The opt-in `bech32` feature encodes and decodes the Bech32m strings Midnight wallets, explorers, and indexers exchange. The human-readable part is `mn_<type>` on Mainnet and `mn_<type>_<network>` on any other network, chosen with `Network::Mainnet`, `Network::Preprod`, `Network::Preview`, or `Network::Custom("devnet".into())` (lowercase letters, digits, and hyphens).

- `UnshieldedAddress` (`mn_addr`, 32 bytes) and `ShieldedAddress` (`mn_shield-addr`, coin public key followed by encryption public key, 64 bytes) provide `to_bech32m(&network)` and `from_bech32m(&str, &network)`. Failures return `Error::InvalidBech32`.
- With a ledger feature, `ViewingKey::to_bech32m(&network)` and `ViewingKey::from_bech32m(&str, &network)` handle `mn_shield-esk` viewing keys, whose payload is the ledger's SCALE compact big-integer encoding of the key. The encoded string comes back as an `EncodedViewingKey`, which is wiped on drop and redacted in `Debug`. Every decoding failure returns `Error::InvalidViewingKey` without echoing the input.

Decoders take all-lowercase or all-uppercase strings, reject mixed case, Bech32 (non-m) checksums, a different network or credential type, and payloads of the wrong length, and check the encoding against the official Midnight wallet test vectors.

```rust,ignore
use midnight_decoding::{Network, UnshieldedAddress, ViewingKey};

let address = UnshieldedAddress::from_bech32m("mn_addr_preprod1…", &Network::Preprod)?;
let key = ViewingKey::from_bech32m("mn_shield-esk_preprod1…", &Network::Preprod)?;
let encoded = key.to_bech32m(&Network::Preprod)?; // EncodedViewingKey, wiped on drop
send_to_indexer(encoded.as_str());
```

## Typed

When a tool needs something the neutral model leaves out, such as applying transactions to ledger state or inspecting proofs, `midnight_decoding::typed` decodes bytes into each version's own upstream types and re-exports the pinned crates so callers do not pin them separately.

- Shared upstream crates (`midnight_base_crypto`, `midnight_serialize`, `midnight_storage_core`) are re-exported once at `midnight_decoding::typed`.
- Each compiled-in ledger version has its own module (`typed::v8` behind `ledger-8`, `typed::v9` behind `ledger-9`) with its fully instantiated `Transaction` and `SystemTransaction` types, `decode_transaction`, `decode_transaction_with_max_size`, `decode_transaction_with_limits`, `decode_system_transaction`, `decode_system_transaction_with_max_size`, `decode_system_transaction_with_limits`, and re-exports of every upstream crate for that version.
- Typed user-transaction decoders enforce `max_transaction_size` (`Error::TooLarge`), plus `max_nodes`, `max_child_refs`, and Ledger 8's `max_written_out_nodes` (`Error::LimitExceeded`), all configurable via `decode_transaction_with_limits`, and run on the same pooled 64 MiB-stack decoder thread as Read. System-transaction decoders enforce `max_transaction_size` (`Error::TooLarge`) and check each list-length prefix against `max_items` (`Error::LimitExceeded`) before upstream deserialization, both configurable via `decode_system_transaction_with_limits`. The hashing, transcript, and logged-byte limits in `Limits` (and `max_items` for user transactions) apply only to Read; walking upstream types is the caller's responsibility.

```rust
use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
use midnight_decoding::typed::{v8, v9};
use midnight_decoding::{Error, LedgerVersion, PayloadKind, inspect};

fn upstream_hash(bytes: &[u8]) -> Result<(), Error> {
    let info = inspect(bytes)?;
    let hash: HashOutput = match info.kind {
        PayloadKind::Transaction(LedgerVersion::V8) => {
            let tx: v8::Transaction = v8::decode_transaction(bytes)?;
            tx.transaction_hash().0
        }
        PayloadKind::Transaction(LedgerVersion::V9) => {
            let tx: v9::Transaction = v9::decode_transaction(bytes)?;
            tx.transaction_hash().0
        }
        other => panic!("unexpected payload kind: {other:?}"),
    };
    println!("upstream hash: {:02x?}", hash.0);

    Ok(())
}
```

## Supported ledger versions

Dispatch matches the full serialization tag between `midnight:` and the closing `:`.

| Ledger version | Transaction tag | System transaction tag | Feature |
| --- | --- | --- | --- |
| Ledger 8 | `transaction[v9](signature[v1],proof,pedersen-schnorr[v1])` | `system-transaction[v6]` | `ledger-8` (default) |
| Ledger 9 | `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])` | `system-transaction[v9]` | `ledger-9` (default) |

### Pinned upstream versions

Every upstream crate that defines a serialized ledger type is pinned to an exact version.

The Ledger 8 and Ledger 9 pins are the versions in the `Cargo.lock` of [`midnight-node` tag `node-2.1.101`](https://github.com/midnightntwrk/midnight-node/releases/tag/node-2.1.101) (commit `86774edf8cc7`). According to Midnight's support matrix, that is the node release Mainnet and Preprod run. `midnight-ledger-v9` 1.0.2 serializes the same bytes as 1.0.1: its changes are in client-side transaction construction. It is not used because only the `node-2.1.200` pre-releases build it, and it would move `midnight-storage` and `midnight-transient-crypto` to 3.1.0, away from the node's versions. See [the pin audit](docs/audits/ledger-v9-pin.md).

#### Shared crates (used by both `ledger-8` and `ledger-9`)

| Crate | Version |
| --- | --- |
| `midnight-base-crypto` | `=1.1.1` |
| `midnight-serialize` | `=1.2.1` |
| `midnight-storage-core` | `=1.2.3` |

#### Ledger 8 (`ledger-8`)

| Dependency name | Package | Version |
| --- | --- | --- |
| `midnight-coin-structure-v8` | `midnight-coin-structure` | `=2.0.2` |
| `midnight-ledger-v8` | `midnight-ledger` | `=8.1.3` |
| `midnight-onchain-runtime-v8` | `midnight-onchain-runtime` | `=3.1.2` |
| `midnight-onchain-state-v8` | `midnight-onchain-state` | `=3.0.2` |
| `midnight-onchain-vm-v8` | `midnight-onchain-vm` | `=3.1.2` |
| `midnight-storage-v8` | `midnight-storage` | `=2.0.5` |
| `midnight-transient-crypto-v8` | `midnight-transient-crypto` | `=2.2.0` |
| `midnight-zswap-v8` | `midnight-zswap` | `=8.1.3` |

#### Ledger 9 (`ledger-9`)

| Crate | Version |
| --- | --- |
| `midnight-coin-structure` | `=3.0.1` |
| `midnight-ledger-v9` | `=1.0.1` |
| `midnight-onchain-runtime` | `=4.0.1` |
| `midnight-onchain-state` | `=4.0.1` |
| `midnight-onchain-vm` | `=4.0.1` |
| `midnight-storage` | `=3.0.0` |
| `midnight-transient-crypto` | `=3.0.1` |
| `midnight-zswap` | `=9.0.1` |

## Blocks, runtime events, and outcomes (`block` feature)

Enable the opt-in `block` feature to decode raw SCALE Midnight blocks and `System.Events` against V14/V15/V16 runtime metadata, pick out Midnight user and system transactions, and settle each transaction's on-chain outcome (`Applied`, `PartlyApplied`, `Failed`, or `Unknown`, with which fallible segments the runtime events prove took effect or failed) and each system transaction's (`Applied`, `Failed`, or `Unknown`):

```rust,ignore
use midnight_decoding::block::{Metadata, events_for_extrinsic, outcome, read_block};

fn decode_block(block_bytes: &[u8], metadata_bytes: &[u8], events_bytes: &[u8]) {
    let metadata = Metadata::decode(metadata_bytes).unwrap();
    let block = read_block(block_bytes, &metadata).unwrap();
    let events = metadata.events(events_bytes).unwrap();

    for (ext_idx, tx_bytes) in block.transactions() {
        let tx = midnight_decoding::read_transaction(tx_bytes).ok();
        let ext_events = events_for_extrinsic(&events, ext_idx);
        let settled = outcome::settle(tx.as_ref(), Ok(&ext_events));
        println!("extrinsic {ext_idx}: {:?}", settled.status);
    }

    for (ext_idx, _system_tx_bytes) in block.system_transactions() {
        let ext_events = events_for_extrinsic(&events, ext_idx);
        let status = outcome::settle_system(Ok(&ext_events));
        println!("system extrinsic {ext_idx}: {status:?}");
    }
}
```

## Following a Midnight node (`midnight-node` crate)

The companion `midnight-node` crate (`crates/midnight-node`) has an async JSON-RPC over WebSocket `Client` and a stateful `Follower`. The follower checks the chain's genesis hash (`Mainnet`, `Preprod`, `Preview`, or `Custom`), starts from tip, origin, a height, or a saved cursor, handles fork resets (or stays on finalized blocks with `FollowMode::Finalized`), caches runtime metadata, and reconnects with jittered exponential backoff.

Each `FollowedBlock` carries its runtime metadata and runtime events. `decode_block()` and `decode_events()` read them with the runtime's parsed metadata, which the follower parses at most once per cached runtime version (`parsed_metadata()` returns the shared `Arc<Metadata>`). Use `Follower::next` in a loop, or `Follower::into_stream` for a `futures_util::Stream` of the same events. For an authenticated hosted RPC endpoint, set `FollowerConfig::headers` (or call `Client::connect_with_headers`) to send headers such as `Authorization: Bearer ...` in the WebSocket handshake.

## Requirements

- Minimum Rust version: 1.95
- License: Apache-2.0
