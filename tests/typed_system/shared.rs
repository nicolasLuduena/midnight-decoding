//! Shared typed system-transaction decoding tests compiled once per ledger
//! version.
//!
//! Each version module (`v8.rs` and `v9.rs`) provides `typed_version`,
//! `VERSION_NAME`, `OTHER_VERSION_NAME`, `OTHER_SYS_TAG`, `OWN_TX_BYTES`, and
//! `sample_system_tx()`.

use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
use midnight_decoding::typed::midnight_serialize::tagged_serialize;
use midnight_decoding::{
    DEFAULT_MAX_ITEMS, DEFAULT_MAX_TRANSACTION_SIZE, Error, Limits, inspect,
    read_system_transaction,
};

use super::typed_version::{self, SystemTransaction, midnight_coin_structure, midnight_ledger};
use super::{OTHER_SYS_TAG, OTHER_VERSION_NAME, OWN_TX_BYTES, VERSION_NAME, sample_system_tx};
use crate::common::assert_no_tool_name;

#[test]
fn decodes_system_transaction_to_upstream_type_and_matches_hash() {
    let (expected, bytes) = sample_system_tx();
    let decoded: SystemTransaction = typed_version::decode_system_transaction(&bytes).unwrap();

    assert_eq!(decoded, expected);
    let hash = decoded.transaction_hash().0.0;
    assert_eq!(hash, inspect(&bytes).unwrap().hash);
    assert_eq!(hash, read_system_transaction(&bytes).unwrap().hash);
}

#[test]
fn refuses_wrong_version_user_tx_untagged_and_unknown_tags() {
    let other_bytes = format!("midnight:{OTHER_SYS_TAG}:\x01\x02").into_bytes();
    let err = typed_version::decode_system_transaction(&other_bytes).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::Malformed(reason)
                if reason.contains(OTHER_SYS_TAG)
                    && reason.contains(VERSION_NAME)
                    && reason.contains(OTHER_VERSION_NAME)
        ),
        "{err:?}"
    );
    assert_no_tool_name(&err);

    let err = typed_version::decode_system_transaction(OWN_TX_BYTES).unwrap_err();
    let expected_msg = format!("expected a {VERSION_NAME} system transaction");
    let got_msg = format!("got a {VERSION_NAME} transaction");
    assert!(
        matches!(
            &err,
            Error::Malformed(reason)
                if reason.contains(&expected_msg) && reason.contains(&got_msg)
        ),
        "{err:?}"
    );
    assert_no_tool_name(&err);

    assert_eq!(
        typed_version::decode_system_transaction(b"garbage").unwrap_err(),
        Error::NotTagged
    );
    assert_eq!(
        typed_version::decode_system_transaction(b"midnight:system-transaction[v99]:\x01")
            .unwrap_err(),
        Error::UnsupportedVersion("system-transaction[v99]".into())
    );
}

#[test]
fn enforces_default_and_custom_max_size_and_rejects_malformed_bytes() {
    let (_, bytes) = sample_system_tx();

    let mut oversized = bytes.clone();
    oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);
    assert_eq!(
        typed_version::decode_system_transaction(&oversized).unwrap_err(),
        Error::TooLarge {
            size: DEFAULT_MAX_TRANSACTION_SIZE + 1,
            limit: DEFAULT_MAX_TRANSACTION_SIZE,
        }
    );

    assert_eq!(
        typed_version::decode_system_transaction_with_max_size(&bytes, 10).unwrap_err(),
        Error::TooLarge {
            size: bytes.len(),
            limit: 10,
        }
    );

    let truncated = &bytes[..bytes.len() - 1];
    assert!(matches!(
        typed_version::decode_system_transaction(truncated),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn default_item_limit_applies_to_typed_system_transaction_decode_and_can_be_raised() {
    let output = midnight_ledger::structure::OutputInstructionShielded {
        amount: 1,
        target_key: midnight_coin_structure::coin::PublicKey(HashOutput([1; 32])),
    };
    let tx = midnight_ledger::structure::SystemTransaction::PayFromTreasuryShielded {
        outputs: vec![output; DEFAULT_MAX_ITEMS + 1],
        nonce: HashOutput([2; 32]),
        token_type: midnight_coin_structure::coin::ShieldedTokenType(HashOutput([3; 32])),
    };
    let mut bytes = Vec::new();
    tagged_serialize(&tx, &mut bytes).unwrap();

    assert!(matches!(
        read_system_transaction(&bytes),
        Err(Error::LimitExceeded(_))
    ));

    let err = typed_version::decode_system_transaction(&bytes).unwrap_err();
    assert!(matches!(err, Error::LimitExceeded(_)), "{err:?}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    let err = typed_version::decode_system_transaction_with_max_size(
        &bytes,
        DEFAULT_MAX_TRANSACTION_SIZE,
    )
    .unwrap_err();
    assert!(matches!(err, Error::LimitExceeded(_)), "{err:?}");

    let mut raised = Limits::default();
    raised.max_items = DEFAULT_MAX_ITEMS + 1;
    let decoded = typed_version::decode_system_transaction_with_limits(&bytes, raised).unwrap();
    assert_eq!(decoded, tx);
}
