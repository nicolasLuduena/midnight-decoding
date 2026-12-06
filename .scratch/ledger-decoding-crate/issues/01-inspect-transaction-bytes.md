# 01: Inspect transaction bytes without any ledger crate

**What to build:** a tool adds the crate with no ledger feature and asks what some bytes are. It gets back the full serialization tag, whether they are a transaction or a system transaction, which ledger version wrote them (8, 9, or unknown), and their SHA-256 hash. Spec stories 1-6, 62.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] The crate `midnight-decoding` exists at the repository root, Apache-2.0, minimum Rust 1.95, and builds and tests with `--no-default-features` with no `midnight-*` crate in its dependency tree
- [ ] Inspecting the real Ledger 8 preprod transaction gives ledger version 8, kind transaction, its full tag, and hash `ab764653a595a0c67ada025c9cb89d1759bd111f0a5d717cb0aa69c56beafaf9`
- [ ] Inspecting the real Ledger 9 preprod transaction gives ledger version 9, kind transaction and hash `48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45`
- [ ] Bytes tagged `system-transaction[v6]` and `system-transaction[v9]` are reported as system transactions of Ledger 8 and Ledger 9
- [ ] A well-formed tag the crate does not know comes back as an unknown version carrying the tag, not as an error
- [ ] Bytes without a `midnight:` tag, or whose tag does not end within its length limit, give the "not tagged" error
- [ ] The README states what the crate is, shows an Inspect example, and has the support table (ledger version, tags) for Ledger 8 and 9
- [ ] CI runs formatting, lints as errors, and tests for the no-feature build on Linux, with the committed lockfile
