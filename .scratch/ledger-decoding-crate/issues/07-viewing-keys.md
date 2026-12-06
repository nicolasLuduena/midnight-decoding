# 07: Find the shielded coins a viewing key can decrypt

**What to build:** an indexer builds a viewing key from its 32 bytes and asks which shielded coins of a read transaction it decrypts. For each, it learns where the coin is and its value, token type and nonce. Same call for both ledger versions. Spec stories 54-57.

**Blocked by:** 04

**Status:** ready-for-agent

- [ ] A viewing key is built from 32 bytes; bytes that are not a valid key are refused with an error
- [ ] Matching takes a neutral transaction and returns, for each shielded output and transient whose ciphertext the key decrypts, the offer it is in, its position, whether it is an output or a transient, and the coin's value, token type and nonce
- [ ] A coin encrypted to a key with upstream code is found with the values it was built with; a different key finds nothing; a coin without a ciphertext is skipped. Tested for Ledger 8 and Ledger 9
- [ ] A ciphertext that does not deserialize is skipped, not an error and not a panic
- [ ] The key's bytes are wiped when it is dropped, and its debug output does not show them
- [ ] The README shows viewing-key matching
