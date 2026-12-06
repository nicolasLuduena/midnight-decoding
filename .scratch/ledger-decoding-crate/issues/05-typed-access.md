# 05: Hand back the upstream ledger's own types

**What to build:** a tool that needs more than the neutral description decodes a transaction into the upstream types of its ledger version, and names upstream types through this crate without pinning any upstream crate itself. Spec stories 50-52.

**Blocked by:** 03

**Status:** ready-for-agent

- [ ] Each ledger version has a module, behind its feature, with the fully instantiated upstream transaction type and a decode function for it
- [ ] Typed decode applies the size limit and the same thread containment as Read: an oversized input, a panic and deep nesting each behave as they do for Read, with tests
- [ ] Each version's module re-exports every upstream crate of that version; the crates both versions share are re-exported once
- [ ] A test crate or integration test that depends only on `midnight-decoding` decodes each real fixture to upstream types and calls an upstream method on it (its hash), naming upstream types only through the re-exports
- [ ] Decoding bytes of the other ledger version with a version's typed decode gives an error that names the tag it was given
- [ ] The docs say the item limits apply only to Read and that walking upstream types is the caller's responsibility
- [ ] The README shows a Typed example
