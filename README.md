# midnight-decoding

A standalone Rust library crate for inspecting and decoding Midnight transactions across ledger versions.

## Features

- `ledger-9` (enabled by default): decodes Ledger 9 transactions using the pinned upstream Ledger 9 crates.
- `--no-default-features`: builds with no upstream Midnight ledger crates for tag inspection only. Calling `read_transaction` on a Ledger 9 payload without the `ledger-9` feature returns `Error::VersionNotCompiledIn(LedgerVersion::V9)`.

## Inspect

`inspect` reads the `midnight:<tag>:` prefix from raw serialized bytes, identifies whether the payload is a transaction or a system transaction and which ledger version wrote it, and computes the SHA-256 hash of the bytes as given. It builds with no upstream Midnight ledger crates.

```rust
use midnight_decoding::{LedgerVersion, PayloadKind, inspect};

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
```

Note that `info.hash` is the SHA-256 of the input bytes as given. For canonical ledger serializations this matches the transaction hash reported by Midnight nodes; non-canonical or trailing bytes will hash differently.

## Read

`read_transaction` decodes untrusted transaction bytes into a plain, version-neutral `Transaction` description (hash as computed by the ledger, ledger version, kind and claim details, earliest time to live, contract actions, unshielded inputs and outputs, shielded offer counts, Dust fee totals, and contract events). Decoding runs on a dedicated thread with a 64 MiB stack and enforces limits on input size, item counts, deployment hashing, transcript operations, and logged bytes. Use `read_transaction_with_limits` to pass custom `Limits`.

```rust
use midnight_decoding::{ContractEvents, Limits, read_transaction, read_transaction_with_limits};

let tx = read_transaction(bytes)?;
println!("ledger: {}", tx.ledger_version);
println!("hash: {:02x?}", tx.hash);
println!("contract actions: {}", tx.contract_actions.len());
println!("Dust fee offered: {}", tx.dust_actions.fee_offered_by_spends);

if let ContractEvents::Read(events) = &tx.contract_events {
    for event in events {
        println!("event type={} name={:?}", event.event_type.name(), event.name());
    }
}

// Or supply tighter limits for an untrusted public endpoint:
let strict = Limits {
    max_transaction_size: 1 << 20,
    max_items: 1_000,
    ..Limits::default()
};
let tx = read_transaction_with_limits(bytes, strict)?;
```

## Supported ledger versions

Dispatch matches the full serialization tag between `midnight:` and the closing `:`.

| Ledger version | Transaction tag | System transaction tag | Feature |
| --- | --- | --- | --- |
| Ledger 8 | `transaction[v9](signature[v1],proof,pedersen-schnorr[v1])` | `system-transaction[v6]` | Inspect only (reader pending) |
| Ledger 9 | `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])` | `system-transaction[v9]` | `ledger-9` (default) |

### Pinned upstream versions (Ledger 9)

Every upstream crate that defines a serialized Ledger 9 type is pinned to an exact version:

| Crate | Version |
| --- | --- |
| `midnight-base-crypto` | `=1.1.1` |
| `midnight-coin-structure` | `=3.0.1` |
| `midnight-ledger-v9` | `=1.0.1` |
| `midnight-onchain-runtime` | `=4.0.1` |
| `midnight-onchain-state` | `=4.0.1` |
| `midnight-onchain-vm` | `=4.0.1` |
| `midnight-serialize` | `=1.2.1` |
| `midnight-storage` | `=3.0.0` |
| `midnight-storage-core` | `=1.2.3` |
| `midnight-transient-crypto` | `=3.0.1` |
| `midnight-zswap` | `=9.0.1` |

## Requirements

- Minimum Rust version: 1.95
- License: Apache-2.0
