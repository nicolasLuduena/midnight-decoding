//! Shared helpers for integration tests.

#![allow(dead_code)]

use midnight_decoding::Error;

/// Asserts that an error message never names a consuming tool such as Oura.
pub fn assert_no_tool_name(err: &Error) {
    let msg = err.to_string().to_lowercase();
    assert!(!msg.contains("oura"), "error message named Oura: {err}");
}

/// Decodes a trimmed hexadecimal string into bytes.
pub fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text.trim()).unwrap()
}

/// Raw bytes of the real Ledger 8 preprod transaction fixture.
pub fn preprod_ledger_8_transaction() -> Vec<u8> {
    unhex(include_str!("../fixtures/preprod_transaction_ledger_8.hex"))
}

/// Raw bytes of the real Ledger 9 preprod transaction fixture.
pub fn preprod_ledger_9_transaction() -> Vec<u8> {
    unhex(include_str!("../fixtures/preprod_transaction_ledger_9.hex"))
}
