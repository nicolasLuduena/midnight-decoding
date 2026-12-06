//! Viewing-key matching tests for Ledger 9 transactions.

use midnight_coin_structure as coin_structure;
use midnight_decoding::LedgerVersion;
use midnight_ledger_v9 as ledger;
use midnight_storage as storage;
use midnight_transient_crypto as transient_crypto;
use midnight_zswap as zswap;

type Signature = ledger::structure::Signature;

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V9;
const SEGMENT: u16 = 59864;

fn real_bytes() -> Vec<u8> {
    hex::decode(include_str!("../fixtures/preprod_transaction_ledger_9.hex").trim()).unwrap()
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

#[cfg(feature = "ledger-8")]
pub use shared::single_encrypted_output_tx;
