//! Deep field-by-field differential checks comparing the version-neutral Read
//! API (`read_transaction` / `read_system_transaction`) directly against the
//! upstream typed decoders (`typed::v8` / `typed::v9`) for every real fixture
//! under `tests/fixtures/` and across system transaction variants.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use common::{V8_SYSTEM_FIXTURES, V8_USER_FIXTURES, V9_SYSTEM_FIXTURES, V9_USER_FIXTURES};

/// Verifies that every `.hex` fixture file under `tests/fixtures/` is
/// registered in the shared fixture tables so no real fixture can be silently
/// skipped by differential verification.
#[test]
fn every_hex_fixture_on_disk_is_registered_for_differential_checks() {
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let on_disk: BTreeSet<String> = fs::read_dir(&fixtures_dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", fixtures_dir.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".hex"))
        .collect();

    let registered: BTreeSet<String> = V8_USER_FIXTURES
        .iter()
        .chain(V9_USER_FIXTURES.iter())
        .chain(V8_SYSTEM_FIXTURES.iter())
        .chain(V9_SYSTEM_FIXTURES.iter())
        .map(|f| f.file_name.to_string())
        .collect();

    assert_eq!(
        on_disk, registered,
        "tests/fixtures/*.hex files must match the registered differential fixture tables"
    );
}

#[cfg(feature = "ledger-8")]
#[path = "differential/v8.rs"]
mod v8;

#[cfg(feature = "ledger-9")]
#[path = "differential/v9.rs"]
mod v9;
