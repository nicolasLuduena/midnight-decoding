#![no_main]

#[path = "../common/preprod.rs"]
mod preprod;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use midnight_decoding::block::{Event, Phase, events_for_extrinsic, outcome};
use midnight_decoding::{Transaction, read_transaction};

/// Generous for a fuzz input; real preprod `System.Events` are a few KiB.
const MAX_EVENTS_SIZE: usize = 256 * 1024;

/// Real transactions that `settle` checks fuzzed events against: a Ledger 9
/// preprod contract call (hash check, contract actions and events, fallible
/// segments) and a Ledger 8 devnet transfer with fallible unshielded inputs and
/// outputs (`UnshieldedTokens` coin matching).
fn transactions() -> &'static [Transaction] {
    static TRANSACTIONS: OnceLock<Vec<Transaction>> = OnceLock::new();
    TRANSACTIONS.get_or_init(|| {
        [
            include_str!("../../tests/fixtures/preprod_transaction_ledger_9.hex"),
            include_str!("../../tests/fixtures/devnet_unshielded_transfer_ledger_8.hex"),
        ]
        .into_iter()
        .map(|text| {
            let bytes = hex::decode(text.trim()).expect("transaction fixture is hex");
            read_transaction(&bytes).expect("transaction fixture reads")
        })
        .collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(events) = preprod::metadata().events_with_max_size(data, MAX_EVENTS_SIZE) else {
        return;
    };

    // Group in one pass: calling `events_for_extrinsic` per index would scan
    // every event once per distinct index, quadratic in the input.
    let mut by_extrinsic: BTreeMap<u32, Vec<&Event>> = BTreeMap::new();
    for event in &events {
        match event.phase {
            Phase::ApplyExtrinsic(index) => by_extrinsic.entry(index).or_default().push(event),
            Phase::Initialization | Phase::Finalization => {}
        }
    }

    if let Some((&index, group)) = by_extrinsic.iter().next() {
        assert_eq!(&events_for_extrinsic(&events, index), group);
    }

    for group in by_extrinsic.values() {
        let _ = outcome::settle(None, Ok(group));
        for transaction in transactions() {
            let settled = outcome::settle(Some(transaction), Ok(group));
            let _ = settled.applied_segments();
            let _ = settled.failed_segments();
            let _ = settled.unsettled_segments();
        }
    }
});
