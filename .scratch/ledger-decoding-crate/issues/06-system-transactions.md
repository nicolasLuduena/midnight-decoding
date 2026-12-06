# 06: Read system transactions

**What to build:** a tool reads a system transaction of either ledger version into one neutral description of what the chain itself did: its hash, its kind, and the amounts and recipients the kind has. The upstream type is available too, like a transaction's. Spec stories 37-40, 53.

**Blocked by:** 03

**Status:** done

- [x] One read function for system transactions dispatches on the tag to the ledger version, with the same errors, size limit and thread containment as transactions
- [x] Every system transaction kind each pinned ledger version defines is named in the neutral type
- [x] Kinds that distribute Night or pay from the treasury expose each recipient and amount, and the token type where the kind has one; kinds that move a single amount expose it
- [x] A parameter update exposes the new parameters as the ledger's serialized bytes
- [x] A kind the model has no detail for comes back named, not as an error
- [x] The hash equals the one the upstream ledger computes
- [x] Lists inside a system transaction are bounded by the item limit before they are walked
- [x] Constructed system transactions of each kind are read back with the values they were built with, for both ledger versions, through the public function
- [x] Giving a system transaction to the transaction reader, or the reverse, gives an error that says which kind of bytes it was given
- [x] Each version's typed module has the upstream system transaction type and a decode function for it (if ticket 05 has not landed, add the module with only this)
- [x] The README shows the system transaction reader
