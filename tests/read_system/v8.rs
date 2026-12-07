//! Constructed Ledger 8 system transaction tests.

use midnight_coin_structure_v8 as coin_structure;
use midnight_decoding::LedgerVersion;
use midnight_ledger_v8 as ledger;
use midnight_transient_crypto_v8 as transient_crypto;

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V8;
const SYS_TAG: &str = "system-transaction[v6]";

fn distribute_reserve(amount: u128) -> ledger::structure::SystemTransaction {
    ledger::structure::SystemTransaction::DistributeReserve(amount)
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;
