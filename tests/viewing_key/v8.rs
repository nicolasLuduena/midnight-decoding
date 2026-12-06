//! Viewing-key matching tests for Ledger 8 transactions.

use midnight_coin_structure_v8 as coin_structure;
use midnight_decoding::LedgerVersion;
use midnight_ledger_v8 as ledger;
use midnight_storage_v8 as storage;
use midnight_transient_crypto_v8 as transient_crypto;
use midnight_zswap_v8 as zswap;

type Signature = midnight_base_crypto::schnorr::Signature;

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V8;
const SEGMENT: u16 = 38404;

fn real_bytes() -> Vec<u8> {
    hex::decode(include_str!("../fixtures/preprod_transaction_ledger_8.hex").trim()).unwrap()
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

#[cfg(feature = "ledger-9")]
pub use shared::single_encrypted_output_tx;
