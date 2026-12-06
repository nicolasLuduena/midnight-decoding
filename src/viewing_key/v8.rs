//! Ledger 8 viewing-key validation and decryption.

use midnight_coin_structure_v8 as coin_structure;
use midnight_transient_crypto_v8 as transient_crypto;
use midnight_zswap_v8 as zswap;

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

pub(super) use shared::{match_transaction, validate_key};
