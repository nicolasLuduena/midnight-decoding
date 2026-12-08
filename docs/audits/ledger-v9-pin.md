# Audit: `midnight-ledger-v9` pin, 1.0.1 or 1.0.2

Issue #21. Audited on 2026-12-08.

**Decision: keep `midnight-ledger-v9 = "=1.0.1"` and its sibling pins.** That set is what the node on Mainnet and Preprod builds Ledger 9 with. Version 1.0.2 serializes the same way, but only pre-release nodes build it, and it would move two sibling crates off the node's versions.

## Which node Mainnet and Preprod run

- Midnight's support matrix ([`docs/relnotes/support-matrix.mdx`](https://github.com/midnightntwrk/midnight-docs/blob/09998c4161a2b7985829db1766b1b160fdbccabc/docs/relnotes/support-matrix.mdx) at `midnight-docs` commit `09998c4`) lists **node 2.1.101** for Mainnet, Preprod and Preview. It says all three networks "run ledger 9 with the same versions".
- [`node-2.1.101`](https://github.com/midnightntwrk/midnight-node/releases/tag/node-2.1.101) is the latest non-pre-release tag of `midnightntwrk/midnight-node` (commit `86774edf8cc76345a5c3a4221f3fe80c094b1c33`, 2026-11-08). Its release notes give the environment as "Mainnet first, followed by Preview and Preprod".
- The public `rpc.{mainnet,preprod}.midnight.network` endpoints are decommissioned. RPC now goes through Blockfrost and needs a project token, so this audit cites the published matrix and tag rather than a live `system_version` call.

## Ledger 9 crates in `node-2.1.101`'s `Cargo.lock`

All of these come from crates.io and equal this repo's pins exactly:

| Crate | `node-2.1.101` | This repo |
| --- | --- | --- |
| `midnight-ledger-v9` | 1.0.1 | `=1.0.1` |
| `midnight-coin-structure` | 3.0.1 | `=3.0.1` |
| `midnight-onchain-runtime` / `-state` / `-vm` | 4.0.1 | `=4.0.1` |
| `midnight-storage` | 3.0.0 | `=3.0.0` |
| `midnight-transient-crypto` | 3.0.1 | `=3.0.1` |
| `midnight-zswap` | 9.0.1 | `=9.0.1` |
| `midnight-base-crypto` (shared) | 1.1.1 | `=1.1.1` |
| `midnight-serialize` (shared) | 1.2.1 | `=1.2.1` |
| `midnight-storage-core` (shared) | 1.2.3 | `=1.2.3` |

The node's Ledger 8 crates (`midnight-ledger` 8.1.3 and siblings) also match this repo's `-v8` pins.

Where 1.0.2 appears:

- `node-2.1.200-rc.1` and `node-2.1.200-rc.2` are pre-releases. Their notes say "not a production release". They build `midnight-ledger-v9` 1.0.2 from the git tag `crate-ledger-9.1.0.2-rc.0` (`bfd7adf`), together with `midnight-storage` 3.1.0 and `midnight-transient-crypto` 3.1.0.
- `node-3.0.0-alpha.1` (Ledger 10 work) goes back to `midnight-ledger-v9` 1.0.1 from crates.io.
- On the client side, the support matrix asks for `@midnightntwrk/ledger-v9` 1.0.2 or later, which fixes three client bugs. Two of them, the gas budget and `OutsideTimeToDismiss`, are in transaction construction, which this crate does not use. The third, contract state that fails to load after a map write, is fixed by the opt-in `midnight-storage` 3.1.0 flag described below. The client's WASM wrapper sets that flag; neither `midnight-ledger-v9` nor the node does (see below).

## What changed between 1.0.1 and 1.0.2

The published crates were compared file by file (`midnight-ledger-v9` 1.0.1 at upstream `cce6d92`, 1.0.2 at `055e413`).

`midnight-ledger-v9`:

- Only `src/construct.rs` changes, plus the new `src/construct/{mock_tx,tx_shape}.rs` (and two upstream tests). This code builds and partitions transactions on the client side: `add_calls_with_tx_shape`, `TransactionShape`, mock transactions for sizing, and widest-commitment-index rehearsal.
- `src/structure.rs` is byte-identical, along with every other serialized-type module, the serialization tags, the hashing and `SystemTransaction`.
- Manifest changes: `midnight-transient-crypto` 3.0.1 → 3.1.0, `midnight-storage` 3.0.0 → 3.1.0, and `midnight-zkir` (v3) 3.2.0 → 3.2.1. The `midnight-zkir` dependency sits behind `test-utilities`, which this repo does not enable.

`midnight-storage` 3.0.0 → 3.1.0:

- Only `src/merkle_patricia_trie.rs` changes, plus a new `scoped-tls` dependency to support it. The change adds `ALLOW_SHORT_EXTENSION_CHAINS`, a scoped thread-local. While a caller sets it, deserialization accepts a trie shape that strict validation rejects. Earlier `Node::insert` calls wrote that shape into chain state, which is why clients could not load some contract state after a map write. Upstream marks the flag client-side only: "NEVER set this in a node, or in any code that validates data for consensus". When it is not set, deserialization and the byte format do not change. This crate decodes transactions the way the node validates them, so it keeps the node's strict check.

`midnight-transient-crypto` 3.0.1 → 3.1.0:

- Only `src/commitment.rs` changes. It adds the size helper `PureGeneratorPedersen::smallest_representable()`. The format does not change.

**Verdict:** 1.0.1 and 1.0.2 read and write the same bytes, with the same tags and hashes. Keeping 1.0.1 loses no decoding. It keeps this crate's whole upstream graph identical to the node that validates these transactions, and it keeps the stricter Merkle Patricia trie validation the node uses.

## When to revisit

Bump to `=1.0.2` together with `midnight-storage =3.1.0` and `midnight-transient-crypto =3.1.0` once a non-pre-release `midnight-node` tag that Mainnet or Preprod runs (per the support matrix) resolves them in its `Cargo.lock`. `tests/node_pin_parity.rs` pins the current set.
