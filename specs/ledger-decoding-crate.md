# Spec: `midnight-decoding`, one crate that reads Midnight transactions of every ledger version

## Problem Statement

A Midnight transaction is the serialization of the ledger's own Rust types, behind a text tag that names them. Each ledger version writes its transactions with its own types under its own tag, and a network keeps the transactions of every version it ever ran. So a Rust tool that reads the chain from genesis has to:

- depend on the upstream ledger crates of every ledger version the network used (Ledger 8 and Ledger 9 today, Ledger 10 soon), 19 crates pinned to exact versions that are known to build together;
- look at the tag to pick the crates that read the bytes;
- guard itself against bytes it does not trust: the format lets a few kilobytes describe millions of items, and the upstream crates can panic;
- turn two sets of near-identical but distinct Rust types into one shape its own code can work with.

I did all of that once, inside Oura, where no other tool can reach it. My next Midnight tools (an indexer first) would repeat it, and each would have to solve the version pinning again when Ledger 10 lands. Oura's shape is also a summary made for a stream processor: it counts shielded coins and Dust actions, where an indexer needs the coins themselves.

## Solution

A standalone library crate, `midnight-decoding`, that any of my Midnight tools adds with one line. It offers three levels, each usable without the next:

1. **Inspect**: from the bytes alone, say what they are (a transaction or a system transaction), which ledger version wrote them, and their hash. This level builds without any upstream ledger crate.
2. **Read**: turn the bytes into one plain, version-neutral description of what the transaction does, the same Rust types for every ledger version, with enough detail to index: every coin, identifier, contract action, Dust action and contract event the bytes hold. Bytes are treated as untrusted.
3. **Typed**: hand back the transaction as the upstream ledger's own types for its version, and re-export the upstream crates, so a tool that needs something the neutral description leaves out (applying transactions to ledger state, for one) does not have to pin anything itself.

On top of Read, a tool can ask which shielded coins of a transaction a viewing key can decrypt.

Adding a ledger version is one change in this crate. Every tool gets it by updating one dependency.

## User Stories

Inspect

1. As a tool author, I want to know which ledger version wrote some transaction bytes, so that I can route, count or reject them without decoding them.
2. As a tool author, I want the hash of a transaction from its bytes alone, so that I can key and deduplicate transactions without decoding them.
3. As a tool author, I want to tell a transaction from a system transaction by its bytes, so that I send each to the right reader.
4. As a tool author, I want the full serialization tag of the bytes, so that I can log exactly what I was given when I do not support it.
5. As a tool author who only inspects, I want to build the crate without any upstream ledger crate, so that a tool that needs only versions and hashes stays small and builds in seconds.
6. As a tool author, I want bytes that carry no Midnight tag to be reported as such, so that I can tell garbage from a version I do not support.

Read: versions

7. As a tool author, I want one function that reads a transaction of any supported ledger version, so that my code has no per-version branches.
8. As a tool author, I want the description to say which ledger version the transaction was written in, so that I can record it.
9. As a tool author, I want to read Ledger 9 transactions, so that I can follow networks after their Ledger 9 fork.
10. As a tool author, I want to read Ledger 8 transactions, so that I can read a network from before its Ledger 9 fork.
11. As a tool author, I want a transaction of a ledger version the crate does not know to give an error that names its tag, so that I know to update the crate and nothing is silently skipped.
12. As a tool author, I want to compile in only the ledger versions I need, so that a tool for a network that only ever ran one version does not build the other.
13. As a tool author, I want a transaction of a version the crate knows but that I did not compile in to say so, so that the fix (turn the feature on) is obvious.
14. As a tool author, I want the hash Read gives to be the hash the ledger itself computes, so that it matches what the node and explorers report.

Read: what a transaction does

15. As a tool author, I want to know whether a transaction is a standard transaction or a claim of rewards, and for a claim its kind, owner and value, so that I can account for claimed Night.
16. As a tool author, I want each intent of a standard transaction, with its segment, its hash and its time to live, so that I can order effects the way the chain applies them and know when the transaction expires.
17. As a tool author, I want the earliest time to live of a transaction's intents, so that I know when the chain stops accepting it.
18. As a tool author, I want every contract action with its segment, the parts it runs in, its kind (call, deploy, maintain) and the contract's address, so that I can follow activity per contract.
19. As a tool author, I want the entry point a call names, as text when it is text, so that I can filter by entry point.
20. As a tool author, I want the address of a contract a transaction deploys, computed the way the ledger computes it, so that I can link later calls to the deployment.
21. As an indexer author, I want the initial state of a deployed contract as the ledger's serialized bytes, so that I can store it and serve it without recomputing anything.
22. As an indexer author, I want to know what each maintenance update changes (which entry points gain or lose a verifier key, whether the authority is replaced), so that I can keep a contract's entry points current.
23. As a tool author, I want every unshielded coin a transaction spends, with owner, token type, value and the identity of the coin (the intent that created it and its output number), so that I can mark that coin spent.
24. As a tool author, I want every unshielded coin a transaction creates, with owner, token type and value, so that I can credit addresses.
25. As an indexer author, I want each created unshielded coin to carry the identity the ledger will know it by (intent hash and output number), so that a later spend can be matched to it without applying ledger state.
26. As a tool author, I want each shielded offer with its segment and part and how many coins it spends, creates and creates-and-spends, so that I can show shielded activity without private data.
27. As an indexer author, I want each shielded input's nullifier, so that I can mark shielded coins spent for the wallets that own them.
28. As an indexer author, I want each shielded output's commitment, the contract that receives it if any, and its ciphertext if it has one, so that I can store what a wallet needs to find and prove its coins.
29. As an indexer author, I want each transient coin's nullifier, commitment, contract and ciphertext, so that coins created and spent in one transaction are not lost.
30. As an indexer author, I want each shielded offer's declared value deltas per token type, so that I can show what an offer mints, burns or leaves for fees.
31. As a tool author, I want the totals of what a transaction's Dust actions offer and allow for fees, so that I can show fee capacity at a glance.
32. As an indexer author, I want each Dust spend and each Dust registration with every field that is not a proof or a signature, so that I can track Dust the way a Dust wallet needs.
33. As an indexer author, I want a transaction's identifiers as the ledger derives them, so that I can answer "which transaction has this identifier", which is how wallets look up their submissions.
34. As a tool author, I want the events a Ledger 9 transaction's contract calls log, in the order the chain runs them, each tied to its call and part, so that I can react to contract events without running contracts.
35. As a tool author, I want to know, per call, how many logs gave no readable event, so that I know when the events are incomplete.
36. As a tool author, I want a Ledger 8 transaction to say plainly that its logs are not typed events, so that I do not mistake "no events" for "none logged".

Read: system transactions

37. As an indexer author, I want to read a system transaction of any supported ledger version into one neutral description, so that I can account for what the chain itself does: distributing Night, paying rewards, paying from the treasury, updating parameters.
38. As an indexer author, I want each system transaction's kind, and its amounts and recipients where the kind has them, so that I can credit the coins it creates.
39. As an indexer author, I want a system transaction's hash as the ledger computes it, so that I can key it like any other.
40. As a tool author, I want a system transaction kind this crate's model does not describe in detail to still come back named, so that a new upstream kind is visible and not an error.

Read: untrusted bytes

41. As an operator, I want a transaction larger than a size limit refused before any work, so that a hostile node cannot make my tool allocate without bound.
42. As an operator, I want a transaction that describes more items than any block can hold refused before any list is walked, so that a few kilobytes cannot cost minutes.
43. As an operator, I want the bytes hashed to compute deployment addresses bounded, so that shared state cannot make reading take minutes.
44. As an operator, I want events left unread, with the reason, when the transcripts or the logged values pass their limits, while the rest of the transaction is still read, so that an oversized log does not hide a transaction.
45. As an operator, I want a panic inside the upstream crates to come back as an error, so that one bad transaction cannot take my process down.
46. As an operator, I want deep nesting in the bytes to be read without overflowing my thread's stack, so that reading is safe from any thread.
47. As a tool author, I want to tell "these bytes are bad and will always be" from "this machine could not read them just now", so that I retry only what is worth retrying.
48. As a tool author, I want sensible default limits and a way to set my own, so that an indexer reading from its own node and a public service reading from strangers can each choose.
49. As a tool author, I want every error message to say what was wrong in plain words and to name the limit it hit, so that I can log it as is.

Typed

50. As an indexer author, I want a transaction decoded into the upstream ledger's own types for its version, so that I can use anything the ledger offers that the neutral description leaves out.
51. As an indexer author, I want the upstream crates of each ledger version re-exported from this crate, so that my tool names upstream types without pinning upstream crates itself and never ends up with a second, incompatible copy.
52. As an indexer author, I want typed decoding to apply the same size limit and the same protection against panics and deep nesting, so that the escape hatch is not a hole.
53. As an indexer author, I want system transactions available as upstream types too, so that I can apply them to ledger state.

Viewing keys

54. As an indexer author, I want to ask which shielded coins of a transaction a viewing key can decrypt, so that I can tell a wallet which transactions are theirs.
55. As an indexer author, I want the value, token type and nonce of each coin the key decrypts, so that I can show a wallet its balance changes.
56. As an indexer author, I want a viewing key that is not a valid key refused when I build it, so that a bad key never looks like "no coins".
57. As an indexer author, I want viewing-key matching to work the same for every supported ledger version, so that my wallet code has no per-version branches.

Maintenance

58. As the maintainer, I want the crate to pin every upstream crate that defines a serialized type to an exact version, so that a dependency update cannot change how bytes are read.
59. As the maintainer, I want a check that fails when the tags the crate knows differ from the tags the pinned upstream crates write, so that a pin bump that changes the format is caught at once.
60. As the maintainer, I want CI to build and test every combination of ledger features, so that I learn when two ledger versions stop building together, which has happened upstream.
61. As the maintainer, I want a written checklist for adding a ledger version, so that adding Ledger 10 is a known amount of work.
62. As a tool author, I want a README that shows each level with a short example and a table of supported ledger versions, tags and pinned upstream versions, so that I can start in minutes.
63. As a tool author, I want the crate's public types documented, including what each field means on chain, so that I do not need to read the ledger's source.

## Implementation Decisions

- **One library crate** at the root of this repository, named `midnight-decoding`, licensed Apache-2.0 like the code it is ported from. No binary, no async, no network, no node client, no state. (1-63)
- **Cargo features select ledger versions**: `ledger-8` and `ledger-9`, both on by default. With neither, only Inspect exists and no upstream ledger crate is in the tree. (5, 12, 13)
- **Inspect needs no upstream crate.** It splits the tag from the bytes, maps the full tag to a kind (transaction or system transaction) and a ledger version from a table the crate keeps, and hashes the bytes with SHA-256, which is how the ledger hashes a transaction's canonical serialization. It documents that the hash is of the bytes as given. A tag the table does not hold is reported with the tag, not as an error of Inspect: Inspect answers "unknown version" as data. (1, 2, 3, 4, 5, 6)
- **Dispatch is by exact, full tag.** A tag that differs anywhere from a known one is another version. The tags today: Ledger 8 writes `transaction[v9](signature[v1],proof,pedersen-schnorr[v1])` and `system-transaction[v6]`; Ledger 9 writes `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])` and `system-transaction[v9]`. The tag's own version numbers are not the ledger version. (1, 7, 11)
- **The tag table is checked against upstream.** With a ledger feature on, a test compares the table's entries for that version with the tags the pinned upstream types report. (59)
- **Read returns the ledger's hash**, computed by the upstream crates from the decoded transaction, not the hash of the bytes given. (14, 39)
- **One neutral model**, plain owned Rust data with no upstream type in it: fixed-size byte arrays for hashes, addresses, nullifiers and commitments, integers for values, byte vectors for ciphertexts and serialized state. It starts from the model in Oura's ledger module (hash, ledger version, kind and claim, time to live, contract actions, unshielded inputs and outputs, shielded offers, Dust totals, contract events) and adds: the intents with segment, hash and time to live; the identifiers; each created unshielded coin's intent hash and output number; the shielded coins of each offer (inputs, outputs, transients) and the offer's deltas; each Dust spend and registration; a deployment's initial state as serialized bytes; what each maintenance update changes. The counts Oura's model had stay available. (8, 15-36)
- **A created unshielded coin's identity is the ledger's.** The intent hash and output number are computed exactly as the ledger does when it applies the transaction and records the coin, so that a later spend's reference equals it. (23, 25)
- **A deployed contract's address is the ledger's**: the hash of the deployment's full tagged serialization. (20)
- **Contract events are read off the transcripts without running the contract**, as in Oura: a log's value is read when the operation before it pushes it and surely runs, and the event is made by the ledger's own VM from that value. Ledger 8 keeps logs untyped, so its transactions report "untyped", not an empty list. (34, 35, 36)
- **System transactions have their own entry point and their own neutral type.** Each kind the ledger version defines is named. Kinds that create coins or move amounts expose recipients and amounts. Parameter updates expose the new parameters as serialized bytes. A kind the model has no detail for comes back named with nothing else. (37, 38, 39, 40)
- **Limits**, with Oura's values as defaults: at most 4 MiB of bytes; at most 10,000 items in one transaction (intents, contract actions, unshielded coins, shielded offers and their coins, Dust actions), counted from the lengths the format carries before any list is walked; at most 4 MiB hashed for deployment addresses; at most 2^20 transcript operations and 4 MiB of logged values for events, past which only the events are left unread. The Ledger 8 crates verify a list by walking every copy, so for Ledger 8 the copies are counted from the bytes before decoding. A caller can pass its own limits. (41, 42, 43, 44, 48)
- **Every decode runs on its own thread** with a stack sized for the deepest nesting the upstream deserializer allows (64 MiB), and a panic there becomes an error. A thread that cannot be started is the one retryable error. (45, 46, 47)
- **Errors** are one enum: not tagged; unsupported version (with the tag); version not compiled in (with the ledger version); too large (size and limit); malformed (why); the ledger failed (a caught panic); unavailable (retry later). Messages are plain sentences and never name a consuming tool. (6, 11, 13, 47, 49)
- **Per-version readers share one body.** Ledger versions whose upstream types have the same names and shape are read by the same source compiled once per version against that version's crates; what differs (the signature type, how a log is read, the Ledger 8 pre-count) is supplied per version. A version whose shape differs gets a reader of its own. (7, 9, 10)
- **Typed access is one module per ledger version**, behind that version's feature. It holds the transaction and system transaction as fully instantiated upstream types, a decode function for each that applies the size limit and the thread containment, and re-exports of every upstream crate of that version, with the crates the versions share re-exported once. Walking upstream types is the caller's responsibility: the item limits apply only to Read. (50, 51, 52, 53)
- **A viewing key is the 32-byte encryption secret key.** Building one from bytes fails when they are not a valid key. Matching takes a neutral transaction and returns, for each shielded output and transient that carries a ciphertext the key decrypts, where the coin is (offer, position, output or transient) and its value, token type and nonce. Decryption uses the upstream crates of the transaction's ledger version. The key's bytes are wiped when it is dropped. (54, 55, 56, 57)
- **Upstream pins are exact** for every crate that defines a serialized type, and are the set Oura's `midnight` feature pins, which is known to build and to read real transactions of both versions. The lockfile is committed and CI builds with it. Minimum Rust is 1.95, which the upstream storage crate needs. (58)
- **CI** runs formatting, lints as errors, and tests for four feature sets: none, `ledger-8`, `ledger-9`, both. Linux only. (60)
- **Documentation**: a README with the three levels, an example of each, the support table (ledger version, tags, pinned upstream versions) and the checklist for adding a ledger version; doc comments on every public item. (61, 62, 63)

## Testing Decisions

- A good test here gives bytes to a public function and checks what comes back. It does not reach into per-version modules or assert on upstream internals. The seams are the public entry points: Inspect, Read for transactions, Read for system transactions, typed decode, and viewing-key matching.
- Real data first. Two real preprod transactions exist in Oura's fixtures and move here: a Ledger 8 transaction (a contract call with one Dust spend) and a Ledger 9 transaction that calls two contracts and logs one event (extrinsic 3 of preprod block 3379902). Tests assert their hashes, contracts, entry points, Dust, time to live and event against the values Oura's tests and fixture notes record.
- Constructed data for what no real fixture covers: tests build transactions and system transactions with the upstream crates (the test-only use of upstream construction is fine) and read them back. Oura's constructed-transaction tests are the prior art, one shared body run for each ledger version.
- Parity with the ledger is tested, not assumed: the hash Read returns equals the upstream hash; a deployed contract's address equals the upstream address; a created unshielded coin's identity equals what the upstream ledger records when it applies the transaction; the tag table equals upstream's tags; a coin encrypted to a key with upstream code is found by viewing-key matching with its value, token type and nonce.
- Hostile input is tested at the public functions: bytes cut short, garbage after a valid tag, a huge length prefix, bytes over the size limit, a list of shared copies past the item limit for each ledger version, deployments that share a large state, transcripts past the operation limit, a panic inside a reader, a thread that cannot start. Oura's tests cover most of these and are ported.
- Every test that needs a ledger version is gated on its feature, so each of the four feature sets passes on its own.
- Each ledger version's reader is tested through the same public functions with that version's data. There is no test of the shared body in isolation.

## Out of Scope

- Decoding without the upstream crates. The neutral model is produced by upstream types; this crate does not reimplement the format.
- Ledger state: applying transactions, the UTXO set, Merkle trees, contract state after a call, fees charged.
- What the chain did with a transaction (applied, partly applied, failed). That comes from the node's runtime events, not from the transaction's bytes.
- Blocks, extrinsics, SCALE, runtime metadata, node RPC.
- Decoding contract state or event data beyond handing back the bytes.
- Ledger 10, until its crates are released. The design leaves room: one feature, one tag row, one per-version reader.
- Ledger 7 and earlier.
- Publishing to crates.io, and moving Oura onto this crate. Both are follow-ups.
- Serde or JSON for the neutral model; text encodings of keys and addresses (Bech32m).
- Windows, macOS and WebAssembly builds.

## Further Notes

- Provenance: the reader is ported from the `midnight::ledger` module of Oura, repository `nicolasLuduena/oura`, branch `test/midnight-whole-pipeline`, commit `e6aa626`, with its tests and fixtures. That module imports nothing from the rest of Oura. Oura is Apache-2.0.
- Measured cost of the upstream dependency, cold, 16 cores: Ledger 9 alone is 293 crates and a 34 second debug build; adding Ledger 8 is 8 more crates and under 2 seconds. A release build of a two-version decoder takes 2 minutes and gives an 11 MB stripped binary. Upstream's proof stack, `reqwest`, `tokio` and `sysinfo` are unconditional dependencies, so features cannot trim it.
- Upstream release cadence: Ledger 8 in March 2026, Ledger 9 in November 2026, Ledger 10 at release-candidate stage in December 2026. Expect one "add a ledger version" change every few months.
- Two ledger versions failing to build together has happened upstream twice (midnight-ledger issues 580 and 709). The all-features CI job is the early warning.
- `midnight-ledger-v9` 1.0.2 exists. The pins stay at 1.0.1, the version midnight-node `node-2.1.101` (which Mainnet and Preprod run) builds with. 1.0.2 serializes the same bytes but is only built by node pre-releases (issue #21, `docs/audits/ledger-v9-pin.md`).
