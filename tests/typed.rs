//! Integration tests for typed Midnight transaction decoding through
//! `midnight_decoding::typed`.
//!
//! This test file depends only on `midnight_decoding` (and `std`): every
//! upstream type, trait, and crate is named strictly through
//! `midnight_decoding::typed` re-exports.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

mod common;

fn unhex(text: &str) -> Vec<u8> {
    let text = text.trim().as_bytes();
    assert!(text.len().is_multiple_of(2));
    text.chunks_exact(2)
        .map(|pair| {
            let hi = hex_nibble(pair[0]);
            let lo = hex_nibble(pair[1]);
            (hi << 4) | lo
        })
        .collect()
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        other => panic!("invalid hex byte: {other}"),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn preprod_ledger_8_transaction() -> Vec<u8> {
    unhex(include_str!("fixtures/preprod_transaction_ledger_8.hex"))
}

fn preprod_ledger_9_transaction() -> Vec<u8> {
    unhex(include_str!("fixtures/preprod_transaction_ledger_9.hex"))
}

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
