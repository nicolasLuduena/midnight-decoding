//! Constructed Ledger 9 system transaction tests.

use midnight_coin_structure as coin_structure;
use midnight_decoding::{LedgerVersion, SystemTransactionKind};
use midnight_ledger_v9 as ledger;
use midnight_transient_crypto as transient_crypto;

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V9;
const SYS_TAG: &str = "system-transaction[v9]";

fn distribute_reserve(amount: u128) -> ledger::structure::SystemTransaction {
    ledger::structure::SystemTransaction::DistributeReserve { amount }
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

#[test]
fn unlock_to_treasury_exposes_amount_and_hash() {
    let upstream = ledger::structure::SystemTransaction::UnlockToTreasury { amount: 55_000_000 };
    let read = shared::read_checked(&upstream);
    assert_eq!(read.kind.name(), "UnlockToTreasury");
    assert_eq!(
        read.kind,
        SystemTransactionKind::UnlockToTreasury { amount: 55_000_000 }
    );
}

#[test]
fn unlock_to_reserve_exposes_amount_and_hash() {
    let upstream = ledger::structure::SystemTransaction::UnlockToReserve { amount: 77_000_000 };
    let read = shared::read_checked(&upstream);
    assert_eq!(read.kind.name(), "UnlockToReserve");
    assert_eq!(
        read.kind,
        SystemTransactionKind::UnlockToReserve { amount: 77_000_000 }
    );
}
