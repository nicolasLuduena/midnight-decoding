# 03: Read Ledger 8 transactions through the same function

**What to build:** with the `ledger-8` feature, the same read function reads transactions from before a network's Ledger 9 fork into the same neutral model. Its logs are reported as untyped, not as an empty list of events. With both features on (the default), a tool reads either version with no branch of its own. Spec stories 7, 10, 12, 36, 42, 60, 61.

**Blocked by:** 02

**Status:** ready-for-agent

- [ ] The `ledger-8` feature exists with the exact pins Oura uses for Ledger 8; both ledger features are on by default
- [ ] The real Ledger 8 preprod transaction reads to hash `ab764653...faf9`, ledger version 8, its `attest` call with its contract, its one Dust spend and its time to live, and reports its events as untyped
- [ ] Ledger versions whose upstream types share names and shape are read by one shared body compiled once per version; nothing in the Ledger 9 reader is copied by hand for Ledger 8
- [ ] The constructed-transaction tests run for both ledger versions from one shared test body
- [ ] A Ledger 8 list of shared copies past the item limit is refused from the bytes, before the upstream crates walk it
- [ ] A Ledger 8 transaction read by a build with only `ledger-9` gives "version not compiled in", and the reverse
- [ ] The tag-table check covers the Ledger 8 rows
- [ ] CI tests all four feature sets: none, `ledger-8`, `ledger-9`, both
- [ ] The README support table covers both versions with their pins, and holds the checklist for adding a ledger version
