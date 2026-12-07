# midnight-decoding

A standalone Rust library crate for inspecting and decoding Midnight transactions across ledger versions.

## Features

- `ledger-8` (enabled by default): decodes Ledger 8 transactions using the pinned upstream Ledger 8 crates.
- `ledger-9` (enabled by default): decodes Ledger 9 transactions using the pinned upstream Ledger 9 crates.
- Single-version builds (`--no-default-features --features ledger-8` or `--no-default-features --features ledger-9`): compile in only the ledger version you need. Passing a transaction for a known version whose feature is off returns `Error::VersionNotCompiledIn(version)`.
- `--no-default-features`: builds with no upstream Midnight ledger crates for tag inspection only.

## Inspect

`inspect` reads the `midnight:<tag>:` prefix from raw serialized bytes, identifies whether the payload is a transaction or a system transaction and which ledger version wrote it, and computes the SHA-256 hash of the bytes as given. It builds with no upstream Midnight ledger crates.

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

Note that `info.hash` is the SHA-256 of the input bytes as given. For canonical ledger serializations this matches the transaction hash reported by Midnight nodes; non-canonical or trailing bytes will hash differently.

## Read

`read_transaction` decodes untrusted transaction bytes of any compiled-in ledger version (Ledger 8 or Ledger 9) into one plain, version-neutral `Transaction` description with enough detail to index without applying ledger state:

- transaction hash as computed by the ledger, ledger version, kind and reward-claim details, earliest time to live, and wallet-facing transaction `identifiers`;
- every intent (`intents`) with its segment, ledger-computed intent hash, and time to live;
- every contract action (`contract_actions`), including call entry points, deployed contract addresses and tagged serialized initial state, and maintenance update changes in ledger order (authority replacements, inserted/removed verifier keys and IR, and unrecognized updates);
- every unshielded input and created unshielded output (`unshielded_inputs`, `unshielded_outputs`), each carrying the `intent_hash` and `output_no` the ledger knows the coin by;
- every shielded offer (`shielded_offers`) with its inputs (nullifiers, contract if any), outputs (commitments, contract if any, tagged ciphertexts if any), transients, declared value deltas per token type, and counts;
- every Dust spend and Dust registration (`dust_actions.spends`, `dust_actions.registrations`) with all non-proof, non-signature fields alongside the fee totals;
- contract events (`contract_events`): Ledger 9 reports typed contract events as `ContractEvents::Read(_)`; Ledger 8 keeps logs untyped and reports `ContractEvents::Untyped`.

Decoding runs on a dedicated thread with a 64 MiB stack and enforces limits on input size, storage node counts and child references, item counts, deployment hashing and initial-state serialization, intent hashing, Ledger 8 written-out storage nodes, transcript operations, and logged bytes. Exceeding the size limit returns `Error::TooLarge`, exceeding a structural or resource limit returns `Error::LimitExceeded` (distinct from `Error::Malformed` for corrupt bytes; node-count and child-reference limits are decided from the raw node list before full validation), and exceeding event limits returns the transaction with `ContractEvents::Refused`. Memory and time grow with input size, and the size limit is what bounds them. Measured in release builds on constructed inputs (a measurement, not a proven bound): a valid contract deployment with a dense state map costs about 1 GiB and about 7 seconds to read at 4 MiB, and about 250 MiB and about 1.3 seconds at 1 MiB. For a public endpoint, lower `max_transaction_size`. The node and child-reference limits change little at the default size; they matter when the size limit is raised. Catching upstream panics as `Error::LedgerFailed` requires stack unwinding, so a binary built with `panic = "abort"` exits on an upstream panic instead. Use `read_transaction_with_limits` to pass custom `Limits`.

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

`read_system_transaction` and `read_system_transaction_with_limits` read chain-generated system transactions of any compiled-in ledger version into one version-neutral `SystemTransaction` (hash as computed by the ledger, ledger version, and `SystemTransactionKind`), using the same errors, size limit, item limit on lists, and 64 MiB reader thread containment.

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

On top of Read, `ViewingKey` (available when at least one ledger feature is enabled) finds the shielded outputs and transients of a read `Transaction` that a 32-byte Zswap encryption secret key can decrypt. `ViewingKey::from_bytes` validates the key against the upstream representation so an invalid key is refused with `Error::InvalidViewingKey`. The key's bytes are wiped when it is dropped and redacted in `Debug` output.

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

## Typed

When a tool needs capabilities the neutral model leaves out (such as applying transactions to ledger state or inspecting proofs), `midnight_decoding::typed` decodes bytes into each ledger version's own upstream types and re-exports the pinned upstream crates so callers do not pin any upstream crate themselves.

- Shared upstream crates (`midnight_base_crypto`, `midnight_serialize`, `midnight_storage_core`) are re-exported once at `midnight_decoding::typed`.
- Each compiled-in ledger version has its own module (`typed::v8` behind `ledger-8`, `typed::v9` behind `ledger-9`) with its fully instantiated `Transaction` and `SystemTransaction` types, `decode_transaction`, `decode_transaction_with_max_size`, `decode_transaction_with_limits`, `decode_system_transaction`, `decode_system_transaction_with_max_size`, and re-exports of every upstream crate for that version.
- Typed user-transaction decoders enforce `max_transaction_size` (`Error::TooLarge`), plus `max_nodes`, `max_child_refs`, and Ledger 8's `max_written_out_nodes` (`Error::LimitExceeded`), all configurable via `decode_transaction_with_limits`, and run on the same dedicated 64 MiB stack thread as Read. System-transaction decoders enforce only the byte size limit. The item, hashing, transcript, and logged-byte limits in `Limits` apply only to Read; walking upstream types is the caller's responsibility.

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

## Checklist for adding a ledger version

When a new Midnight ledger version (such as Ledger 10) is released, follow these steps:

1. **Pin upstream crates in `Cargo.toml`**: add exact (`=x.y.z`) optional dependencies for every upstream crate that defines a serialized type in the new version, using renamed dependencies (such as `-v10`) wherever a crate coexists with an earlier version. Add a `ledger-<N>` Cargo feature enabling those dependencies (plus the shared upstream crates and `dep:zeroize`), and add `ledger-<N>` to `default`.
2. **Add the version enum variant**: add `LedgerVersion::V<N>` in `src/lib.rs` and update `LedgerVersion::as_u32`.
3. **Register serialization tags**: add the exact transaction and system transaction tag rows to `KNOWN_TAGS` in `src/tags.rs`, and add a feature-gated test verifying those rows against the new upstream types' `Tagged::tag()` output.
4. **Add the per-version reader, system-transaction, viewing-key, and typed modules**:
   - Create `src/v<N>.rs` behind `#[cfg(feature = "ledger-<N>")]`. If the upstream types share the same names and shape as existing versions, include `src/read.rs` via `#[path = "read.rs"]` and provide the version's crate aliases, `Signature` type, `LEDGER_VERSION`, `LOGGED` callback, `write_intent_hash_data` helper, `map_version_specific_update` hook, `check_node_graph` pre-decode guard, and `#[cfg(test)] system_transaction_tag()`. Verify that the new version's user transactions still serialize as `TopoSortedNodes` (`Vec<TopoSortedNode { child_indices: Vec<u64>, data: Vec<u8> }>` with SCALE-encoded lengths and child indices) so `src/read.rs`'s allocation-free `scan_node_list` (bounding both Read and typed decode by `limits.max_nodes` and `limits.max_child_refs`) still applies. If the upstream type shapes differ, implement a dedicated reader in `src/v<N>.rs` with the same pre-decode storage-node and child-reference guard on both `read` and `decode`.
   - Create `src/read_system/v<N>.rs` (providing `ledger`, `LEDGER_VERSION`, and `map_version_specific` for `src/read_system/shared.rs`), wire it in `src/read_system.rs`, and verify that `check_list_lengths_before_decode` in `src/read_system.rs` still matches the new version's `SystemTransaction` enum discriminants and list positions.
   - Wire dispatch for `LedgerVersion::V<N>` in `read_transaction_with_limits` and `read_system_transaction_with_limits` in `src/lib.rs`.
   - Create `src/viewing_key/v<N>.rs` (providing `coin_structure`, `transient_crypto`, and `zswap` for `src/viewing_key/shared.rs`) and wire it into `src/viewing_key.rs` (module declaration, `ViewingKey::from_bytes` validation, and `ViewingKey::match_with_owner` dispatch).
   - Add `typed::v<N>` (transaction and system transaction type aliases, decode functions, upstream crate re-exports, and a panic-containment test case) in `src/typed.rs`.
   - Update feature gates mentioning compiled-in ledger versions across `src/contained.rs` (`catch_panic`), `src/events.rs` (`Logged` and `Log`), `src/model.rs` (`entry_point_name`), `src/read_system.rs`, `src/tags.rs` (`ExpectedPayload::Exact`), `src/viewing_key.rs`, `src/typed.rs`, and `src/lib.rs`.
5. **Add real fixtures and tests**:
   - Store a real serialized transaction fixture under `tests/fixtures/` (documented in `tests/fixtures/README.md`) and add a loader for it in `tests/common/mod.rs`.
   - Add `inspect` and `read_transaction` tests in `tests/inspect.rs` and `tests/read.rs` (updating helper feature gates, adding a `#[cfg(not(feature = "ledger-<N>"))]` test for `Error::VersionNotCompiledIn`, hostile-input tests, and cross-version dispatch tests).
   - Add per-version test modules for all five shared suites and update each driver file's feature gates and cross-version/`VersionNotCompiledIn` tests: `tests/read_constructed/v<N>.rs` (wired in `tests/read_constructed.rs`), `tests/read_system/v<N>.rs` (wired in `tests/read_system.rs`), `tests/typed/v<N>.rs` (wired in `tests/typed.rs`, which keeps its own `std`-only fixture loader), `tests/typed_system/v<N>.rs` (wired in `tests/typed_system.rs`), and `tests/viewing_key/v<N>.rs` (wired in `tests/viewing_key.rs`).
6. **Update CI and lockfile**: add `ledger-<N>` to the `clippy` and `test` feature matrices in `.github/workflows/ci.yml` so CI runs `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` for every feature combination (`--no-default-features`, each version alone, and all versions together), and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`. Commit the updated `Cargo.lock`.
7. **Update documentation**: add the new feature to the Features list and add the new version, tags, and exact upstream crate pins to the support tables in `README.md`.

## Requirements

- Minimum Rust version: 1.95
- License: Apache-2.0
