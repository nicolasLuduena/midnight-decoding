# Verification

Per-repo verification policy read by `implement`, `implement-spec`, `code-review`, and `verify-*` skills. Machine-specific bindings (remote hosts and default agent models) live in gitignored `.agents/verification.local.md`; a worktree lacks it, so read it from the main checkout (the first path in `git worktree list`).

## Protected paths

Only a test-author commit (`test(<id>): freeze acceptance tests` or `test(<id>): amend frozen tests`) may change or delete these paths or this file. Anyone may add files under them. The test-author adds the tests and fixtures it creates or changes to this list.

- `tests/fixtures/**`
- `api/public-api.txt`
- `tests/manifest_pins.rs`
- `src/version_symmetry.rs`
- `tests/hostile_bounds.rs`
- `crates/midnight-node/tests/hardening.rs`
- `crates/midnight-node/tests/scripted_node.rs`
- `crates/midnight-node/tests/trail_block_at.rs`
- `crates/midnight-node/tests/ergonomics.rs`
- `tests/typed_system/limits_shared.rs`
- `tests/typed_system/shared.rs`
- `tests/typed_system/v8.rs`
- `tests/typed_system/v9.rs`
- `tests/block_limits.rs`
- `tests/zero_sized_bounds.rs`
- `tests/verification_gates.rs`
- `tests/json_block_strictness.rs`
- `crates/midnight-node/tests/rpc_strictness.rs`
- `tests/node_pin_parity.rs`
- `tests/outcome_segments.rs`
- `tests/settle_system.rs`
- `tests/timestamp_signed.rs`
- `tests/worker_pool.rs`
- `src/contained/pool_tests.rs`
- `tests/block_metadata_v16.rs`
- `tests/common/bech32_support.rs`
- `tests/viewing_key_hex.rs`
- `tests/bech32_addresses.rs`
- `tests/bech32_viewing_key.rs`
- `tests/bech32_manifest.rs`
- `tests/serde_manifest.rs`
- `tests/serde_roundtrip.rs`

## Threat model and adversarial checks

Read by the Adversarial subagent in `code-review`.

- Check byte-size, storage-node, child-reference, written-out-node, and list-length limits **before** upstream deserialization or heap pre-allocation from untrusted bytes.
- Contain untrusted upstream and SCALE decoding against panics and deep recursion so hostile inputs become `Error::LedgerFailed` or `DecodeError::Malformed` rather than crashing the caller.
- Never use `unwrap`, `expect`, unchecked slice indexing, or `panic!` in non-test library code (`src/` and `crates/midnight-node/src/`).
- Match upstream ledger structs and enums exhaustively instead of silently dropping fields with `..` or catching future variants without intention.
- Keep exact `=x.y.z` version pins for all upstream Midnight ledger crates and preserve cross-version file symmetry (`src/version_symmetry.rs`).
- Wipe secret key material on drop (`Zeroize`), redact `Debug`, and never derive `serde::Serialize` on secret keys (`ViewingKey`).
- Use `strip_prefix("0x")` (never `trim_start_matches("0x")`) when parsing hex inputs, and reject trailing bytes after canonical payloads.
- Bound in-memory caches and network buffers (`Follower::metadata_cache`, WebSocket message/frame sizes) against hostile or misbehaving nodes.
- Treat every RPC response, header, block, metadata blob, and event from the node as untrusted: require explicit JSON-RPC `result` or `error` fields and validate SCALE framing before use.
- Never silently ignore conflicting finalized heads at any remembered height on Trail; report `FollowError::FinalityViolation`.
- Keep optional features isolated so `--no-default-features` pulls zero upstream ledger, SCALE, or async dependencies.

## Verification suites and execution tiers

The one place suite commands live: `verify-*` points here and never copies them. Each suite runs where configured during development: `local` (in this checkout), `ci` (verified via CI on the PR), or `remote` (offloaded via `.agents/verification.local.md`).

| Suite | Command | Tier |
| --- | --- | --- |
| Format | `cargo fmt --all -- --check` | `local` |
| Clippy (workspace, all features) | `cargo clippy --locked --all-targets --all-features --workspace -- -D warnings` | `local` |
| Tests (workspace, all features) | `cargo test --locked --all-features --workspace` | `local` |
| Feature-matrix Clippy & Tests (7 targets) | `.github/workflows/ci.yml` (`no-default-features`, `block`, `ledger-8`, `ledger-9`, default, `all-features`, `midnight-node`) | `ci` |
| Rustdoc (`-D warnings`) | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked --workspace --all-features` | `ci` |
| Layer-B powerset (`cargo-hack`) | `./scripts/verify-heavy.sh powerset` | `local` |
| Layer-B public API snapshot | `./scripts/verify-heavy.sh api` | `local` |
| Layer-B mutation testing (`cargo-mutants`) | `./scripts/verify-heavy.sh mutants` | `local` |
| Layer-B libFuzzer targets | `./scripts/verify-heavy.sh fuzz` | `local` |
