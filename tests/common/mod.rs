//! Shared helpers for integration tests.

use midnight_decoding::Error;

/// Asserts that an error message never names a consuming tool such as Oura.
pub fn assert_no_tool_name(err: &Error) {
    let msg = err.to_string().to_lowercase();
    assert!(!msg.contains("oura"), "error message named Oura: {err}");
}
