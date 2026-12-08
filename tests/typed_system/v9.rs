//! Typed Ledger 9 system-transaction decoding tests.

use midnight_decoding::typed::midnight_serialize::tagged_serialize;
use midnight_decoding::typed::v9 as typed_version;
use typed_version::{SystemTransaction, midnight_ledger};

const VERSION_NAME: &str = "Ledger 9";
const OTHER_VERSION_NAME: &str = "Ledger 8";
const OTHER_SYS_TAG: &str = "system-transaction[v6]";
const OWN_SYS_PREFIX: &[u8] = crate::common::V9_SYS_PREFIX;
const OWN_TX_BYTES: &[u8] =
    b"midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):\x01";

fn sample_system_tx() -> (SystemTransaction, Vec<u8>) {
    let tx = midnight_ledger::structure::SystemTransaction::UnlockToReserve { amount: 99_000 };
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
        (
            "DistributeReserve",
            SysTx::DistributeReserve { amount: 42_000 },
        ),
        (
            "UnlockToTreasury",
            SysTx::UnlockToTreasury { amount: 55_000 },
        ),
        ("UnlockToReserve", SysTx::UnlockToReserve { amount: 99_000 }),
    ]
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

#[allow(clippy::duplicate_mod)]
#[path = "limits_shared.rs"]
mod limits_shared;
