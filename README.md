# midnight-decoding

A standalone Rust library crate for inspecting and decoding Midnight transactions across ledger versions.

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

## Supported ledger versions

Dispatch matches the full serialization tag between `midnight:` and the closing `:`.

| Ledger version | Transaction tag | System transaction tag |
| --- | --- | --- |
| Ledger 8 | `transaction[v9](signature[v1],proof,pedersen-schnorr[v1])` | `system-transaction[v6]` |
| Ledger 9 | `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])` | `system-transaction[v9]` |

## Requirements

- Minimum Rust version: 1.95
- License: Apache-2.0
