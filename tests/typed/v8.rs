//! Typed Ledger 8 transaction decoding tests.

use midnight_decoding::typed::v8 as typed_version;

const VERSION_NAME: &str = "Ledger 8";
const OTHER_VERSION_NAME: &str = "Ledger 9";
const OTHER_TAG: &str = "transaction[v12](signature[v2],proof,pedersen-schnorr[v1])";
const OWN_PREFIX: &str = "midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):";
const EXPECTED_HASH: &str = "ab764653a595a0c67ada025c9cb89d1759bd111f0a5d717cb0aa69c56beafaf9";

fn real_bytes() -> Vec<u8> {
    crate::preprod_ledger_8_transaction()
}

fn other_bytes() -> Vec<u8> {
    crate::preprod_ledger_9_transaction()
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;
