# 02: Read Ledger 9 transactions into the neutral model

**What to build:** with the `ledger-9` feature, a tool gives transaction bytes to one read function and gets a plain description of what the transaction does: the model Oura's ledger module has today (hash, ledger version, kind and claim, time to live, contract actions with entry points and deployed addresses, unshielded inputs and outputs, shielded offer counts, Dust totals, contract events), read from untrusted bytes within limits. This is the port of Oura's Ledger 9 reader. Spec stories 7-9, 11, 13-15, 17-20, 23, 24, 26, 31, 34, 35, 41-49, 58, 59.

**Blocked by:** 01

**Status:** ready-for-agent

- [ ] The `ledger-9` feature exists and pins every upstream crate that defines a serialized type to the exact versions Oura's `midnight` feature pins for Ledger 9
- [ ] The real Ledger 9 preprod transaction reads to hash `48ed7dc2...0a45`, ledger version 9, its two contract calls with their contracts and entry points, and the one `SignBidirectionalEvent` Misc event of version 1 on its second call
- [ ] The hash returned is the one the upstream ledger computes for the decoded transaction
- [ ] A deployed contract's address equals the address the upstream ledger gives the deployment (constructed transaction)
- [ ] Constructed transactions cover a claim of rewards, unshielded inputs and outputs, shielded offers, Dust spends and registrations, and each is read back with the values it was built with
- [ ] Limits with Oura's defaults are enforced and each has a test at the public read function: size, items, bytes hashed for deployments, transcript operations and logged bytes (events left unread with the reason, the rest still read)
- [ ] A caller can pass its own limits
- [ ] A panic inside a reader comes back as the "ledger failed" error, deep nesting does not overflow the caller's stack, and a thread that cannot start gives the retryable "unavailable" error
- [ ] Bytes cut short, garbage after a valid tag and a huge length prefix give "malformed"; an unknown tag gives "unsupported version" with the tag; a Ledger 9 transaction read by a build without `ledger-9` gives "version not compiled in"
- [ ] No error message names Oura or any consuming tool
- [ ] A test fails if the Ledger 9 rows of the tag table differ from the tags the pinned upstream types report
- [ ] CI also tests the `ledger-9` feature set; the README shows a Read example and the pinned upstream versions for Ledger 9
