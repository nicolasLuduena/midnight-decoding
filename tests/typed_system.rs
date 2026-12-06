//! Integration tests for typed Midnight system transaction decoding through
//! `midnight_decoding::typed`.
//!
//! Every upstream type, trait, and crate is named strictly through
//! `midnight_decoding::typed` re-exports.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

use midnight_decoding::{DEFAULT_MAX_TRANSACTION_SIZE, Error};

#[cfg(feature = "ledger-8")]
const V9_SYS_TAG: &str = "system-transaction[v9]";
#[cfg(feature = "ledger-9")]
const V8_SYS_TAG: &str = "system-transaction[v6]";

fn assert_no_tool_name(err: &Error) {
    let msg = err.to_string().to_lowercase();
    assert!(!msg.contains("oura"), "error message named Oura: {err}");
}

#[cfg(feature = "ledger-8")]
mod ledger_8 {
    use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    use midnight_decoding::typed::midnight_serialize::tagged_serialize;
    use midnight_decoding::typed::v8::{
        self, SystemTransaction, midnight_coin_structure, midnight_ledger,
    };
    use midnight_decoding::{DEFAULT_MAX_ITEMS, inspect, read_system_transaction};

    use super::*;

    fn sample_system_tx() -> (SystemTransaction, Vec<u8>) {
        let tx = midnight_ledger::structure::SystemTransaction::DistributeReserve(42_000);
        let mut bytes = Vec::new();
        tagged_serialize(&tx, &mut bytes).unwrap();
        (tx, bytes)
    }

    #[test]
    fn decodes_ledger_8_system_transaction_to_upstream_type_and_matches_hash() {
        let (expected, bytes) = sample_system_tx();
        let decoded: SystemTransaction = v8::decode_system_transaction(&bytes).unwrap();

        assert_eq!(decoded, expected);
        let hash = decoded.transaction_hash().0.0;
        assert_eq!(hash, inspect(&bytes).unwrap().hash);
        assert_eq!(hash, read_system_transaction(&bytes).unwrap().hash);
    }

    #[test]
    fn refuses_wrong_version_user_tx_untagged_and_unknown_tags() {
        let v9_bytes = format!("midnight:{V9_SYS_TAG}:\x01\x02").into_bytes();
        let err = v8::decode_system_transaction(&v9_bytes).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Malformed(reason)
                    if reason.contains(V9_SYS_TAG)
                        && reason.contains("Ledger 8")
                        && reason.contains("Ledger 9")
            ),
            "{err:?}"
        );
        assert_no_tool_name(&err);

        let user_tx = b"midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):\x01";
        let err = v8::decode_system_transaction(user_tx).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Malformed(reason)
                    if reason.contains("expected a Ledger 8 system transaction")
                        && reason.contains("got a Ledger 8 transaction")
            ),
            "{err:?}"
        );
        assert_no_tool_name(&err);

        assert_eq!(
            v8::decode_system_transaction(b"garbage").unwrap_err(),
            Error::NotTagged
        );
        assert_eq!(
            v8::decode_system_transaction(b"midnight:system-transaction[v99]:\x01").unwrap_err(),
            Error::UnsupportedVersion("system-transaction[v99]".into())
        );
    }

    #[test]
    fn enforces_default_and_custom_max_size_and_rejects_malformed_bytes() {
        let (_, bytes) = sample_system_tx();

        let mut oversized = bytes.clone();
        oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);
        assert_eq!(
            v8::decode_system_transaction(&oversized).unwrap_err(),
            Error::TooLarge {
                size: DEFAULT_MAX_TRANSACTION_SIZE + 1,
                limit: DEFAULT_MAX_TRANSACTION_SIZE,
            }
        );

        assert_eq!(
            v8::decode_system_transaction_with_max_size(&bytes, 10).unwrap_err(),
            Error::TooLarge {
                size: bytes.len(),
                limit: 10,
            }
        );

        let truncated = &bytes[..bytes.len() - 1];
        assert!(matches!(
            v8::decode_system_transaction(truncated),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn read_item_limits_do_not_apply_to_typed_system_transaction_decode() {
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
            Err(Error::Malformed(_))
        ));

        let decoded = v8::decode_system_transaction(&bytes).unwrap();
        assert_eq!(decoded, tx);
    }
}

#[cfg(feature = "ledger-9")]
mod ledger_9 {
    use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    use midnight_decoding::typed::midnight_serialize::tagged_serialize;
    use midnight_decoding::typed::v9::{
        self, SystemTransaction, midnight_coin_structure, midnight_ledger,
    };
    use midnight_decoding::{DEFAULT_MAX_ITEMS, inspect, read_system_transaction};

    use super::*;

    fn sample_system_tx() -> (SystemTransaction, Vec<u8>) {
        let tx = midnight_ledger::structure::SystemTransaction::UnlockToReserve { amount: 99_000 };
        let mut bytes = Vec::new();
        tagged_serialize(&tx, &mut bytes).unwrap();
        (tx, bytes)
    }

    #[test]
    fn decodes_ledger_9_system_transaction_to_upstream_type_and_matches_hash() {
        let (expected, bytes) = sample_system_tx();
        let decoded: SystemTransaction = v9::decode_system_transaction(&bytes).unwrap();

        assert_eq!(decoded, expected);
        let hash = decoded.transaction_hash().0.0;
        assert_eq!(hash, inspect(&bytes).unwrap().hash);
        assert_eq!(hash, read_system_transaction(&bytes).unwrap().hash);
    }

    #[test]
    fn refuses_wrong_version_user_tx_untagged_and_unknown_tags() {
        let v8_bytes = format!("midnight:{V8_SYS_TAG}:\x01\x02").into_bytes();
        let err = v9::decode_system_transaction(&v8_bytes).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Malformed(reason)
                    if reason.contains(V8_SYS_TAG)
                        && reason.contains("Ledger 9")
                        && reason.contains("Ledger 8")
            ),
            "{err:?}"
        );
        assert_no_tool_name(&err);

        let user_tx = b"midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):\x01";
        let err = v9::decode_system_transaction(user_tx).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Malformed(reason)
                    if reason.contains("expected a Ledger 9 system transaction")
                        && reason.contains("got a Ledger 9 transaction")
            ),
            "{err:?}"
        );
        assert_no_tool_name(&err);

        assert_eq!(
            v9::decode_system_transaction(b"garbage").unwrap_err(),
            Error::NotTagged
        );
        assert_eq!(
            v9::decode_system_transaction(b"midnight:system-transaction[v99]:\x01").unwrap_err(),
            Error::UnsupportedVersion("system-transaction[v99]".into())
        );
    }

    #[test]
    fn enforces_default_and_custom_max_size_and_rejects_malformed_bytes() {
        let (_, bytes) = sample_system_tx();

        let mut oversized = bytes.clone();
        oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);
        assert_eq!(
            v9::decode_system_transaction(&oversized).unwrap_err(),
            Error::TooLarge {
                size: DEFAULT_MAX_TRANSACTION_SIZE + 1,
                limit: DEFAULT_MAX_TRANSACTION_SIZE,
            }
        );

        assert_eq!(
            v9::decode_system_transaction_with_max_size(&bytes, 10).unwrap_err(),
            Error::TooLarge {
                size: bytes.len(),
                limit: 10,
            }
        );

        let truncated = &bytes[..bytes.len() - 1];
        assert!(matches!(
            v9::decode_system_transaction(truncated),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn read_item_limits_do_not_apply_to_typed_system_transaction_decode() {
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
            Err(Error::Malformed(_))
        ));

        let decoded = v9::decode_system_transaction(&bytes).unwrap();
        assert_eq!(decoded, tx);
    }
}
