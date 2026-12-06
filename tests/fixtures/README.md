# Test fixtures

Real Midnight transaction bytes from Midnight preprod, stored as lowercase hex without a `0x` prefix.

- `preprod_transaction_ledger_8.hex`: a Ledger 8 preprod transaction (`Midnight.send_mn_transaction` `midnight_tx` argument), copied from Oura's `tests/midnight/preprod_transaction_ledger_8.hex`. Tag: `transaction[v9](signature[v1],proof,pedersen-schnorr[v1])`. SHA-256: `ab764653a595a0c67ada025c9cb89d1759bd111f0a5d717cb0aa69c56beafaf9`. Calls the `attest` entry point of one contract and makes one Dust spend.
- `preprod_transaction_ledger_9.hex`: a Ledger 9 preprod transaction extracted from extrinsic 3 of preprod block 3379902 (`Midnight.send_mn_transaction` `midnight_tx` argument in Oura's `tests/midnight/preprod_blocks.json`). Tag: `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])`. SHA-256: `48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45`. Calls two contracts (`submitNative` and `signBidirectional`), emits one `SignBidirectionalEvent`, and makes one Dust spend.
