//! Typed Ledger 9 transaction decoding tests.

use midnight_decoding::typed::v9 as typed_version;

const VERSION_NAME: &str = "Ledger 9";
const OTHER_VERSION_NAME: &str = "Ledger 8";
const OTHER_TAG: &str = "transaction[v9](signature[v1],proof,pedersen-schnorr[v1])";
const OWN_PREFIX: &str = "midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):";
const EXPECTED_HASH: &str = "48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45";

fn real_bytes() -> Vec<u8> {
    crate::preprod_ledger_9_transaction()
}

fn other_bytes() -> Vec<u8> {
    crate::preprod_ledger_8_transaction()
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;
