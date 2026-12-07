//! Integration tests for typed Midnight system transaction decoding through
//! `midnight_decoding::typed`.
//!
//! Every upstream type, trait, and crate is named strictly through
//! `midnight_decoding::typed` re-exports.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

mod common;

#[cfg(feature = "ledger-8")]
#[path = "typed_system/v8.rs"]
mod v8;

#[cfg(feature = "ledger-9")]
#[path = "typed_system/v9.rs"]
mod v9;
