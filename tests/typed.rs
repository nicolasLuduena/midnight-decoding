//! Integration tests for typed Midnight transaction decoding through
//! `midnight_decoding::typed`.
//!
//! Every upstream type, trait, and crate in this test file is named strictly
//! through `midnight_decoding::typed` re-exports.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

mod common;

use common::{preprod_ledger_8_transaction, preprod_ledger_9_transaction};

#[test]
fn shared_upstream_crates_are_re_exported_once_under_typed() {
    use midnight_decoding::typed::{
        midnight_base_crypto, midnight_serialize, midnight_storage_core,
    };

    let zero = midnight_base_crypto::hash::HashOutput([0u8; 32]);
    assert_eq!(zero.0, [0u8; 32]);
    const { assert!(midnight_serialize::RECURSION_LIMIT > 0) };

    fn assert_db_trait<D: midnight_storage_core::db::DB>() {}
    let _ = assert_db_trait::<midnight_storage_core::db::InMemoryDB>;
}

#[cfg(feature = "ledger-8")]
#[path = "typed/v8.rs"]
mod v8;

#[cfg(feature = "ledger-9")]
#[path = "typed/v9.rs"]
mod v9;
