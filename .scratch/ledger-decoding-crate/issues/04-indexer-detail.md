# 04: Give an indexer the coins, identifiers and state a transaction holds

**What to build:** the neutral description of a standard transaction carries enough to index without applying ledger state: each intent, each created unshielded coin's identity, each shielded coin, each Dust action, the transaction's identifiers, a deployment's initial state and what a maintenance update changes. For both ledger versions. Spec stories 16, 21, 22, 25, 27-30, 32, 33.

**Blocked by:** 03

**Status:** ready-for-agent

- [ ] Each intent is listed with its segment, its hash as the ledger computes it, and its time to live
- [ ] Each created unshielded coin carries the intent hash and output number the ledger knows it by: a test applies a constructed transaction with the upstream ledger and finds the same identities in the resulting state, and a second transaction's spend of that coin reads to the same identity
- [ ] Each shielded offer lists its inputs (nullifier, contract if any), outputs (commitment, contract if any, ciphertext if any) and transients (nullifier, commitment, contract, ciphertext), and its value deltas per token type; the counts the model already had still hold
- [ ] Each Dust spend and each Dust registration is listed with every field that is not a proof or a signature; the fee totals still hold
- [ ] The transaction's identifiers equal the ones the upstream ledger derives
- [ ] A deployment carries its initial state as the ledger's serialized bytes, within the limit on bytes written for deployments
- [ ] A maintenance update says which entry points gain or lose a verifier key and whether the authority is replaced
- [ ] Every new field is read within the existing item limit: nothing new is walked before it is counted
- [ ] All of the above is tested for Ledger 8 and Ledger 9 through the public read function, and the real fixtures still read to the values recorded for them
- [ ] Every new public item has a doc comment that says what it means on chain
