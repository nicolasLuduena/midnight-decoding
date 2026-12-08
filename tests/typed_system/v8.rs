//! Typed Ledger 8 system-transaction decoding tests.

use midnight_decoding::typed::midnight_serialize::tagged_serialize;
use midnight_decoding::typed::v8 as typed_version;
use typed_version::{SystemTransaction, midnight_ledger};

const VERSION_NAME: &str = "Ledger 8";
const OTHER_VERSION_NAME: &str = "Ledger 9";
const OTHER_SYS_TAG: &str = "system-transaction[v9]";
const OWN_SYS_PREFIX: &[u8] = crate::common::V8_SYS_PREFIX;
const OWN_TX_BYTES: &[u8] =
    b"midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):\x01";

fn sample_system_tx() -> (SystemTransaction, Vec<u8>) {
    let tx = midnight_ledger::structure::SystemTransaction::DistributeReserve(42_000);
    let mut bytes = Vec::new();
    tagged_serialize(&tx, &mut bytes).unwrap();
    (tx, bytes)
}

fn non_list_system_txs() -> Vec<(&'static str, SystemTransaction)> {
    use midnight_ledger::structure::{INITIAL_PARAMETERS, SystemTransaction as SysTx};

    vec![
        (
            "OverwriteParameters",
            SysTx::OverwriteParameters(INITIAL_PARAMETERS),
        ),
        (
            "PayBlockRewardsToTreasury",
            SysTx::PayBlockRewardsToTreasury { amount: 12_345 },
        ),
        ("DistributeReserve", SysTx::DistributeReserve(42_000)),
    ]
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

#[allow(clippy::duplicate_mod)]
#[path = "limits_shared.rs"]
mod limits_shared;
