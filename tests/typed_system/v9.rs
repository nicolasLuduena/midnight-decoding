//! Typed Ledger 9 system-transaction decoding tests.

use midnight_decoding::typed::midnight_serialize::tagged_serialize;
use midnight_decoding::typed::v9 as typed_version;
use typed_version::{SystemTransaction, midnight_ledger};

const VERSION_NAME: &str = "Ledger 9";
const OTHER_VERSION_NAME: &str = "Ledger 8";
const OTHER_SYS_TAG: &str = "system-transaction[v6]";
const OWN_TX_BYTES: &[u8] =
    b"midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):\x01";

fn sample_system_tx() -> (SystemTransaction, Vec<u8>) {
    let tx = midnight_ledger::structure::SystemTransaction::UnlockToReserve { amount: 99_000 };
    let mut bytes = Vec::new();
    tagged_serialize(&tx, &mut bytes).unwrap();
    (tx, bytes)
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;
