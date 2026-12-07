//! Constructed-transaction integration tests for `midnight_decoding`.
//!
//! Each ledger version module modifies a real preprod transaction using that
//! version's pinned upstream crates, serializes it with the upstream
//! serializer, and reads it back through the public
//! `midnight_decoding::read_transaction` and
//! `midnight_decoding::read_transaction_with_limits` functions.
//!
//! Tests that hold for every ledger version live once in
//! `read_constructed/shared.rs` and are included into each version's module.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

mod common;

#[cfg(feature = "ledger-8")]
#[path = "read_constructed/v8.rs"]
mod v8;

#[cfg(feature = "ledger-9")]
#[path = "read_constructed/v9.rs"]
mod v9;
