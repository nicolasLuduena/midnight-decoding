//! Integration tests for reading Midnight system transactions through the
//! public `midnight_decoding::read_system_transaction` and
//! `midnight_decoding::read_system_transaction_with_limits` entry points.

use midnight_decoding::{
    DEFAULT_MAX_TRANSACTION_SIZE, Error, Limits, read_system_transaction,
    read_system_transaction_with_limits, read_transaction,
};

#[cfg(not(all(feature = "ledger-8", feature = "ledger-9")))]
use midnight_decoding::LedgerVersion;

const V8_TX_TAG: &str = "transaction[v9](signature[v1],proof,pedersen-schnorr[v1])";
const V9_TX_TAG: &str = "transaction[v12](signature[v2],proof,pedersen-schnorr[v1])";
const V8_SYS_TAG: &str = "system-transaction[v6]";
const V9_SYS_TAG: &str = "system-transaction[v9]";

fn assert_no_tool_name(err: &Error) {
    let msg = err.to_string().to_lowercase();
    assert!(!msg.contains("oura"), "error message named Oura: {err}");
}

#[test]
fn bytes_without_a_serialization_tag_are_not_a_system_transaction() {
    for bytes in [
        &b"garbage"[..],
        b"",
        b"midnight:no second colon",
        b"midnight::",
    ] {
        let err = read_system_transaction(bytes).unwrap_err();
        assert_eq!(err, Error::NotTagged, "{bytes:?}");
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[test]
fn another_ledger_version_system_transaction_is_not_supported_and_named() {
    for tag in ["system-transaction[v99]", "system-transaction[v6]extra"] {
        let mut bytes = format!("midnight:{tag}:").into_bytes();
        bytes.extend([1, 2, 3]);

        let err = read_system_transaction(&bytes).unwrap_err();
        assert_eq!(err, Error::UnsupportedVersion(tag.into()));
        assert!(err.to_string().contains(tag), "{err}");
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[test]
fn giving_a_transaction_to_the_system_transaction_reader_says_what_kind_it_got() {
    for (tag, fixture) in [
        (
            V8_TX_TAG,
            hex::decode(include_str!("fixtures/preprod_transaction_ledger_8.hex").trim()).unwrap(),
        ),
        (
            V9_TX_TAG,
            hex::decode(include_str!("fixtures/preprod_transaction_ledger_9.hex").trim()).unwrap(),
        ),
    ] {
        let err = read_system_transaction(&fixture).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Malformed(reason)
                    if reason.contains("expected a system transaction")
                        && reason.contains("got a transaction")
                        && reason.contains(tag)
            ),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[test]
fn giving_a_system_transaction_to_the_transaction_reader_says_what_kind_it_got() {
    for tag in [V8_SYS_TAG, V9_SYS_TAG] {
        let mut bytes = format!("midnight:{tag}:").into_bytes();
        bytes.extend([1, 2, 3]);

        let err = read_transaction(&bytes).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Malformed(reason)
                    if reason.contains("expected a transaction")
                        && reason.contains("got a system transaction")
                        && reason.contains(tag)
            ),
            "{err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[cfg(not(feature = "ledger-8"))]
#[test]
fn ledger_8_system_transaction_without_feature_returns_version_not_compiled_in() {
    let bytes = b"midnight:system-transaction[v6]:\x01\x02";
    let err = read_system_transaction(bytes).unwrap_err();
    assert_eq!(err, Error::VersionNotCompiledIn(LedgerVersion::V8));
    assert!(err.to_string().contains("Ledger 8"), "{err}");
    assert!(err.to_string().contains("ledger-8"), "{err}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[cfg(not(feature = "ledger-9"))]
#[test]
fn ledger_9_system_transaction_without_feature_returns_version_not_compiled_in() {
    let bytes = b"midnight:system-transaction[v9]:\x01\x02";
    let err = read_system_transaction(bytes).unwrap_err();
    assert_eq!(err, Error::VersionNotCompiledIn(LedgerVersion::V9));
    assert!(err.to_string().contains("Ledger 9"), "{err}");
    assert!(err.to_string().contains("ledger-9"), "{err}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn a_system_transaction_larger_than_the_default_cap_is_not_read() {
    for tag in [V8_SYS_TAG, V9_SYS_TAG] {
        let mut oversized = format!("midnight:{tag}:").into_bytes();
        oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

        let err = read_system_transaction(&oversized).unwrap_err();
        assert_eq!(
            err,
            Error::TooLarge {
                size: DEFAULT_MAX_TRANSACTION_SIZE + 1,
                limit: DEFAULT_MAX_TRANSACTION_SIZE,
            },
            "{tag}"
        );
        assert!(
            err.to_string()
                .contains(&DEFAULT_MAX_TRANSACTION_SIZE.to_string()),
            "{err}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[test]
fn caller_can_pass_a_smaller_size_limit_for_system_transactions() {
    let mut bytes = format!("midnight:{V9_SYS_TAG}:").into_bytes();
    bytes.resize(200, 0);

    let limits = Limits {
        max_transaction_size: 100,
        ..Limits::default()
    };

    let err = read_system_transaction_with_limits(&bytes, limits).unwrap_err();
    assert_eq!(
        err,
        Error::TooLarge {
            size: 200,
            limit: 100,
        }
    );
    assert!(err.to_string().contains("100"), "{err}");
    assert_no_tool_name(&err);
}

#[cfg(feature = "ledger-8")]
#[path = "read_system/v8.rs"]
mod v8;

#[cfg(feature = "ledger-9")]
#[path = "read_system/v9.rs"]
mod v9;

#[cfg(all(feature = "ledger-8", feature = "ledger-9"))]
#[test]
fn read_system_transaction_dispatches_each_ledger_version_by_its_tag() {
    use midnight_decoding::LedgerVersion;
    use midnight_serialize::tagged_serialize;

    let mut v8_bytes = Vec::new();
    tagged_serialize(
        &midnight_ledger_v8::structure::SystemTransaction::PayBlockRewardsToTreasury {
            amount: 100,
        },
        &mut v8_bytes,
    )
    .unwrap();

    let mut v9_bytes = Vec::new();
    tagged_serialize(
        &midnight_ledger_v9::structure::SystemTransaction::PayBlockRewardsToTreasury {
            amount: 200,
        },
        &mut v9_bytes,
    )
    .unwrap();

    let read_v8 = read_system_transaction(&v8_bytes).unwrap();
    let read_v9 = read_system_transaction(&v9_bytes).unwrap();

    assert_eq!(read_v8.ledger_version, LedgerVersion::V8);
    assert_eq!(read_v9.ledger_version, LedgerVersion::V9);
    assert_eq!(
        read_v8.kind,
        midnight_decoding::SystemTransactionKind::PayBlockRewardsToTreasury { amount: 100 }
    );
    assert_eq!(
        read_v9.kind,
        midnight_decoding::SystemTransactionKind::PayBlockRewardsToTreasury { amount: 200 }
    );
}
