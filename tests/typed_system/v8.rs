//! Typed Ledger 8 system-transaction decoding tests.

use midnight_decoding::typed::midnight_serialize::tagged_serialize;
use midnight_decoding::typed::v8 as typed_version;
use typed_version::{SystemTransaction, midnight_ledger};

const VERSION_NAME: &str = "Ledger 8";
const OTHER_VERSION_NAME: &str = "Ledger 9";
const OTHER_SYS_TAG: &str = "system-transaction[v9]";
const OWN_TX_BYTES: &[u8] =
    b"midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):\x01";

fn sample_system_tx() -> (SystemTransaction, Vec<u8>) {
    let tx = midnight_ledger::structure::SystemTransaction::DistributeReserve(42_000);
    let mut bytes = Vec::new();
    tagged_serialize(&tx, &mut bytes).unwrap();
    (tx, bytes)
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;
