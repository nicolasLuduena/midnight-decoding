//! Deep field-by-field differential checks comparing the version-neutral Read
//! API (`read_transaction` / `read_system_transaction`) directly against the
//! upstream typed decoders (`typed::v8` / `typed::v9`) for every real fixture
//! under `tests/fixtures/` and across system transaction variants.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{
    RUNTIME_METADATA_FIXTURES, V8_SYSTEM_FIXTURES, V8_USER_FIXTURES, V9_SYSTEM_FIXTURES,
    V9_USER_FIXTURES, unhex,
};
use midnight_decoding::{Error, inspect};

/// Verifies that every `.hex` fixture file under `tests/fixtures/` is
/// explicitly categorized in the shared fixture tables so no real fixture can
/// be silently skipped by differential verification.
#[test]
fn every_hex_fixture_on_disk_is_registered_for_differential_checks() {
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let on_disk: BTreeSet<String> = fs::read_dir(&fixtures_dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", fixtures_dir.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".hex"))
        .collect();

    let all_registered: Vec<&str> = V8_USER_FIXTURES
        .iter()
        .chain(V9_USER_FIXTURES.iter())
        .chain(V8_SYSTEM_FIXTURES.iter())
        .chain(V9_SYSTEM_FIXTURES.iter())
        .chain(RUNTIME_METADATA_FIXTURES.iter())
        .map(|f| f.file_name)
        .collect();

    let registered: BTreeSet<String> = all_registered.iter().map(|&s| s.to_string()).collect();

    assert_eq!(
        all_registered.len(),
        registered.len(),
        "fixture tables in tests/common/mod.rs must not contain duplicate entries"
    );

    assert_eq!(
        on_disk, registered,
        "tests/fixtures/*.hex files must match the registered fixture tables"
    );

    // Ensure non-transaction runtime metadata fixtures really are metadata
    // payloads rather than miscategorized Midnight transactions.
    for fixture in RUNTIME_METADATA_FIXTURES {
        let bytes = unhex(fixture.hex);
        assert_eq!(
            inspect(&bytes),
            Err(Error::NotTagged),
            "{} is registered as runtime metadata, not a Midnight tagged transaction",
            fixture.file_name
        );

        #[cfg(feature = "block")]
        {
            midnight_decoding::block::Metadata::decode(&bytes).unwrap_or_else(|err| {
                panic!(
                    "{} failed to decode as Substrate runtime metadata: {err}",
                    fixture.file_name
                )
            });
        }
    }
}

#[cfg(feature = "ledger-8")]
#[path = "differential/v8.rs"]
mod v8;

#[cfg(feature = "ledger-9")]
#[path = "differential/v9.rs"]
mod v9;
