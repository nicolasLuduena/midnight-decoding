//! Integration tests for Midnight shielded viewing-key matching through the
//! public `ViewingKey`, `DecryptedCoin`, and `ShieldedCoinKind` API.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

use midnight_decoding::{Error, ViewingKey};

#[cfg(not(all(feature = "ledger-8", feature = "ledger-9")))]
use midnight_decoding::{ContractEvents, DustActions, LedgerVersion, Transaction, TransactionKind};

mod common;

use common::assert_no_tool_name;

#[test]
fn invalid_viewing_key_bytes_are_refused_with_an_error() {
    // Exact Jubjub scalar field modulus r (little-endian).
    let modulus: [u8; 32] = [
        0xb7, 0x2c, 0xf7, 0xd6, 0x5e, 0x0e, 0x97, 0xd0, 0x82, 0x10, 0xc8, 0xcc, 0x93, 0x20, 0x68,
        0xa6, 0x00, 0x3b, 0x34, 0x01, 0x01, 0x3b, 0x67, 0x06, 0xa9, 0xaf, 0x33, 0x65, 0xea, 0xb4,
        0x7d, 0x0e,
    ];
    let mut modulus_plus_one = modulus;
    modulus_plus_one[0] += 1;

    for invalid in [[0xff; 32], modulus, modulus_plus_one] {
        let err = ViewingKey::from_bytes(invalid).unwrap_err();
        assert_eq!(err, Error::InvalidViewingKey);
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);

        let err_try = ViewingKey::try_from(invalid).unwrap_err();
        assert_eq!(err_try, Error::InvalidViewingKey);
    }
}

#[test]
fn viewing_key_debug_output_does_not_show_key_bytes() {
    let mut raw = [0xab; 32];
    raw[31] = 0x05;
    let key = ViewingKey::from_bytes(raw).unwrap();

    let debug = format!("{key:?}");
    let pretty = format!("{key:#?}");
    assert_eq!(debug, "ViewingKey(<redacted>)");
    assert_eq!(pretty, "ViewingKey(<redacted>)");
    assert!(!debug.contains("171"));
    assert!(!debug.contains("ab"));
}

#[cfg(not(all(feature = "ledger-8", feature = "ledger-9")))]
fn empty_transaction(ledger_version: LedgerVersion) -> Transaction {
    Transaction {
        hash: [0; 32],
        ledger_version,
        kind: TransactionKind::Standard,
        ttl: None,
        intents: vec![],
        identifiers: vec![],
        contract_actions: vec![],
        unshielded_inputs: vec![],
        unshielded_outputs: vec![],
        shielded_offers: vec![],
        dust_actions: DustActions::default(),
        contract_events: ContractEvents::Untyped,
    }
}

#[cfg(not(feature = "ledger-8"))]
#[test]
fn matching_a_ledger_8_transaction_without_ledger_8_feature_returns_version_not_compiled_in() {
    let key = ViewingKey::from_bytes([1; 32]).unwrap();
    let tx = empty_transaction(LedgerVersion::V8);

    let err = key.match_transaction_unchecked(&tx).unwrap_err();
    assert_eq!(err, Error::VersionNotCompiledIn(LedgerVersion::V8));
    assert!(err.to_string().contains("Ledger 8"), "{err}");
    assert!(err.to_string().contains("ledger-8"), "{err}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    assert_eq!(
        key.match_transaction_for_owner(&tx, [2; 32]).unwrap_err(),
        Error::VersionNotCompiledIn(LedgerVersion::V8)
    );
}

#[cfg(not(feature = "ledger-9"))]
#[test]
fn matching_a_ledger_9_transaction_without_ledger_9_feature_returns_version_not_compiled_in() {
    let key = ViewingKey::from_bytes([1; 32]).unwrap();
    let tx = empty_transaction(LedgerVersion::V9);

    let err = key.match_transaction_unchecked(&tx).unwrap_err();
    assert_eq!(err, Error::VersionNotCompiledIn(LedgerVersion::V9));
    assert!(err.to_string().contains("Ledger 9"), "{err}");
    assert!(err.to_string().contains("ledger-9"), "{err}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    assert_eq!(
        key.match_transaction_for_owner(&tx, [2; 32]).unwrap_err(),
        Error::VersionNotCompiledIn(LedgerVersion::V9)
    );
}

#[cfg(feature = "ledger-8")]
#[path = "viewing_key/v8.rs"]
mod v8;

#[cfg(feature = "ledger-9")]
#[path = "viewing_key/v9.rs"]
mod v9;

#[cfg(all(feature = "ledger-8", feature = "ledger-9"))]
#[test]
fn one_viewing_key_matches_both_ledger_8_and_ledger_9_transactions() {
    use midnight_decoding::{DecryptedCoin, LedgerVersion, ShieldedCoinKind, read_transaction};

    let seed = [0x33; 32];
    let v8_keys =
        midnight_zswap_v8::keys::SecretKeys::from(midnight_zswap_v8::keys::Seed::from(seed));
    let v9_keys = midnight_zswap::keys::SecretKeys::from(midnight_zswap::keys::Seed::from(seed));
    assert_eq!(
        v8_keys.encryption_secret_key.repr(),
        v9_keys.encryption_secret_key.repr()
    );
    assert_eq!(v8_keys.coin_public_key().0.0, v9_keys.coin_public_key().0.0);

    let key = ViewingKey::from_bytes(v9_keys.encryption_secret_key.repr()).unwrap();
    let coin_pk = v9_keys.coin_public_key().0.0;

    let v8_tx_bytes = v8::single_encrypted_output_tx(&v8_keys, 111_000, [0x11; 32], [0x22; 32]);
    let v9_tx_bytes = v9::single_encrypted_output_tx(&v9_keys, 222_000, [0x33; 32], [0x44; 32]);

    let v8_tx = read_transaction(&v8_tx_bytes).unwrap();
    let v9_tx = read_transaction(&v9_tx_bytes).unwrap();
    assert_eq!(v8_tx.ledger_version, LedgerVersion::V8);
    assert_eq!(v9_tx.ledger_version, LedgerVersion::V9);

    let expected_v8 = vec![DecryptedCoin {
        offer: 0,
        position: 0,
        kind: ShieldedCoinKind::Output,
        value: 111_000,
        token_type: [0x11; 32],
        nonce: [0x22; 32],
    }];
    let expected_v9 = vec![DecryptedCoin {
        offer: 0,
        position: 0,
        kind: ShieldedCoinKind::Output,
        value: 222_000,
        token_type: [0x33; 32],
        nonce: [0x44; 32],
    }];

    assert_eq!(
        key.match_transaction_unchecked(&v8_tx).unwrap(),
        expected_v8
    );
    assert_eq!(
        key.match_transaction_unchecked(&v9_tx).unwrap(),
        expected_v9
    );
    assert_eq!(
        key.match_transaction_for_owner(&v8_tx, coin_pk).unwrap(),
        expected_v8
    );
    assert_eq!(
        key.match_transaction_for_owner(&v9_tx, coin_pk).unwrap(),
        expected_v9
    );
}
