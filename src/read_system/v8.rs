//! Ledger 8 system-transaction reader.

use midnight_ledger_v8 as ledger;

use crate::{LedgerVersion, SystemTransactionKind};

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V8;

fn map_version_specific(
    tx: &ledger::structure::SystemTransaction,
) -> Option<SystemTransactionKind> {
    match tx {
        ledger::structure::SystemTransaction::DistributeReserve(amount) => {
            Some(SystemTransactionKind::DistributeReserve { amount: *amount })
        }
        _ => None,
    }
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

pub(crate) use shared::{decode, read};
