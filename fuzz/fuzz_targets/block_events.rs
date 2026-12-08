#![no_main]

#[path = "../common/preprod.rs"]
mod preprod;

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use midnight_decoding::block::{Phase, events_for_extrinsic, outcome};
use midnight_decoding::{Transaction, read_transaction};

/// Generous for a fuzz input; real preprod `System.Events` are a few KiB.
const MAX_EVENTS_SIZE: usize = 256 * 1024;

/// A real Ledger 9 preprod transaction, so `settle` also runs its hash check
/// and per-segment bookkeeping against fuzzed events.
fn transaction() -> &'static Transaction {
    static TRANSACTION: OnceLock<Transaction> = OnceLock::new();
    TRANSACTION.get_or_init(|| {
        let text = include_str!("../../tests/fixtures/preprod_transaction_ledger_9.hex").trim();
        let bytes = hex::decode(text).expect("ledger 9 fixture is hex");
        read_transaction(&bytes).expect("ledger 9 fixture reads")
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(events) = preprod::metadata().events_with_max_size(data, MAX_EVENTS_SIZE) else {
        return;
    };

    let mut indices: Vec<u32> = events
        .iter()
        .filter_map(|event| match event.phase {
            Phase::ApplyExtrinsic(index) => Some(index),
            Phase::Initialization | Phase::Finalization => None,
        })
        .collect();
    indices.sort_unstable();
    indices.dedup();

    for index in indices {
        let for_extrinsic = events_for_extrinsic(&events, index);
        let _ = outcome::settle(None, Ok(&for_extrinsic));
        let settled = outcome::settle(Some(transaction()), Ok(&for_extrinsic));
        let _ = settled.applied_segments();
        let _ = settled.failed_segments();
        let _ = settled.unsettled_segments();
    }

    let _ = outcome::settle(Some(transaction()), Err("events unavailable"));
});
