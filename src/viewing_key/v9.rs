//! Ledger 9 viewing-key validation and decryption.

use midnight_coin_structure as coin_structure;
use midnight_transient_crypto as transient_crypto;
use midnight_zswap as zswap;

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

pub(super) use shared::{match_transaction, validate_key};
