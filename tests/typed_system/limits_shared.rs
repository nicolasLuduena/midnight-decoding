//! Shared contract tests for `decode_system_transaction_with_limits` and
//! pre-decode list-length enforcement, compiled once per ledger version.
//!
//! Each version module (`v8.rs` and `v9.rs`) provides `typed_version`,
//! `OTHER_SYS_TAG`, `OWN_SYS_PREFIX`, `OWN_TX_BYTES`, `sample_system_tx()`,
//! and `non_list_system_txs()`.

use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
use midnight_decoding::typed::midnight_base_crypto::time::Timestamp;
use midnight_decoding::typed::midnight_serialize::{Serializable, tagged_serialize};
use midnight_decoding::{DEFAULT_MAX_ITEMS, DEFAULT_MAX_TRANSACTION_SIZE, Error, Limits};

use super::typed_version::{
    self, SystemTransaction, midnight_coin_structure, midnight_ledger, midnight_transient_crypto,
};
use super::{OTHER_SYS_TAG, OWN_SYS_PREFIX, OWN_TX_BYTES, non_list_system_txs, sample_system_tx};
use crate::common::assert_no_tool_name;

const FORGED_LIST_HEADERS: &[(&str, &[u8])] = &[
    ("DistributeNight(Reward)", &[1u8, 0u8]),
    ("DistributeNight(CardanoBridge)", &[1u8, 1u8]),
    ("PayFromTreasuryShielded", &[3u8]),
    ("PayFromTreasuryUnshielded", &[4u8]),
    ("CNightGeneratesDustUpdate", &[6u8]),
];

fn serialize_sys(tx: &SystemTransaction) -> Vec<u8> {
    let mut bytes = Vec::new();
    tagged_serialize(tx, &mut bytes).unwrap();
    bytes
}

fn forged_list_payload(header: &[u8], forged_len: u32) -> Vec<u8> {
    let mut out = OWN_SYS_PREFIX.to_vec();
    out.extend_from_slice(header);
    Serializable::serialize(&forged_len, &mut out).unwrap();
    out
}

fn sample_unshielded_outputs(
    count: usize,
) -> Vec<midnight_ledger::structure::OutputInstructionUnshielded> {
    use midnight_coin_structure::coin::{Nonce, UserAddress};
    use midnight_ledger::structure::OutputInstructionUnshielded;

    (0..count)
        .map(|i| {
            let b = (i as u8).wrapping_add(1);
            OutputInstructionUnshielded {
                amount: (i as u128 + 1) * 100,
                target_address: UserAddress(HashOutput([b; 32])),
                nonce: Nonce(HashOutput([b.wrapping_add(0x40); 32])),
            }
        })
        .collect()
}

fn sample_shielded_outputs(
    count: usize,
) -> Vec<midnight_ledger::structure::OutputInstructionShielded> {
    use midnight_coin_structure::coin::PublicKey;
    use midnight_ledger::structure::OutputInstructionShielded;

    (0..count)
        .map(|i| {
            let b = (i as u8).wrapping_add(1);
            OutputInstructionShielded {
                amount: (i as u128 + 1) * 250,
                target_key: PublicKey(HashOutput([b; 32])),
            }
        })
        .collect()
}

fn sample_dust_events(count: usize) -> Vec<midnight_ledger::structure::CNightGeneratesDustEvent> {
    use midnight_ledger::dust::{DustPublicKey, InitialNonce};
    use midnight_ledger::structure::{CNightGeneratesDustActionType, CNightGeneratesDustEvent};
    use midnight_transient_crypto::curve::Fr;

    (0..count)
        .map(|i| {
            let b = (i as u8).wrapping_add(1);
            CNightGeneratesDustEvent {
                value: (i as u128 + 1) * 500,
                owner: DustPublicKey(Fr::from(i as u64 + 1)),
                time: Timestamp::from_secs(1_700_000_000 + i as u64),
                action: if i.is_multiple_of(2) {
                    CNightGeneratesDustActionType::Create
                } else {
                    CNightGeneratesDustActionType::Destroy
                },
                nonce: InitialNonce(HashOutput([b; 32])),
            }
        })
        .collect()
}

fn list_bearing_system_txs(count: usize) -> Vec<(&'static str, SystemTransaction)> {
    use midnight_coin_structure::coin::{ShieldedTokenType, UnshieldedTokenType};
    use midnight_ledger::structure::{ClaimKind, SystemTransaction as SysTx};

    vec![
        (
            "DistributeNight(Reward)",
            SysTx::DistributeNight(ClaimKind::Reward, sample_unshielded_outputs(count)),
        ),
        (
            "DistributeNight(CardanoBridge)",
            SysTx::DistributeNight(ClaimKind::CardanoBridge, sample_unshielded_outputs(count)),
        ),
        (
            "PayFromTreasuryShielded",
            SysTx::PayFromTreasuryShielded {
                outputs: sample_shielded_outputs(count),
                nonce: HashOutput([0xaa; 32]),
                token_type: ShieldedTokenType(HashOutput([0xbb; 32])),
            },
        ),
        (
            "PayFromTreasuryUnshielded",
            SysTx::PayFromTreasuryUnshielded {
                outputs: sample_unshielded_outputs(count),
                token_type: UnshieldedTokenType(HashOutput([0xcc; 32])),
            },
        ),
        (
            "CNightGeneratesDustUpdate",
            SysTx::CNightGeneratesDustUpdate {
                events: sample_dust_events(count),
            },
        ),
    ]
}

#[test]
fn with_limits_enforces_max_items_across_all_four_list_variants() {
    const N: usize = 3;

    for (label, tx) in list_bearing_system_txs(N) {
        let bytes = serialize_sys(&tx);

        // Exact boundary: max_items == N succeeds.
        let mut exact = Limits::default();
        exact.max_items = N;
        let decoded = typed_version::decode_system_transaction_with_limits(&bytes, exact)
            .unwrap_or_else(|err| panic!("{label}: expected Ok at max_items={N}, got {err:?}"));
        assert_eq!(decoded, tx, "{label}: decoded mismatch at exact max_items");

        // Above boundary: max_items > N succeeds.
        let mut roomy = Limits::default();
        roomy.max_items = N + 1;
        let decoded = typed_version::decode_system_transaction_with_limits(&bytes, roomy)
            .unwrap_or_else(|err| {
                panic!("{label}: expected Ok at max_items={}, got {err:?}", N + 1)
            });
        assert_eq!(decoded, tx, "{label}: decoded mismatch above max_items");

        // Just below boundary: max_items == N - 1 returns LimitExceeded.
        let mut tight = Limits::default();
        tight.max_items = N - 1;
        let err = typed_version::decode_system_transaction_with_limits(&bytes, tight).unwrap_err();
        assert!(
            matches!(err, Error::LimitExceeded(_)),
            "{label}: expected LimitExceeded at max_items={}, got {err:?}",
            N - 1
        );
        assert!(!err.is_retryable(), "{label}");
        assert_no_tool_name(&err);

        // Zero max_items rejects non-empty list variants.
        let mut zero = Limits::default();
        zero.max_items = 0;
        let err = typed_version::decode_system_transaction_with_limits(&bytes, zero).unwrap_err();
        assert!(
            matches!(err, Error::LimitExceeded(_)),
            "{label}: expected LimitExceeded at max_items=0, got {err:?}"
        );
    }

    // Empty lists (N = 0) are accepted even when max_items == 0.
    let mut zero = Limits::default();
    zero.max_items = 0;
    for (label, tx) in list_bearing_system_txs(0) {
        let bytes = serialize_sys(&tx);
        let decoded = typed_version::decode_system_transaction_with_limits(&bytes, zero)
            .unwrap_or_else(|err| {
                panic!("{label} (empty): expected Ok at max_items=0, got {err:?}")
            });
        assert_eq!(decoded, tx, "{label} (empty): decoded mismatch");
    }
}

#[test]
fn with_limits_enforces_max_items_pre_decode_on_forged_lengths() {
    for &(label, header) in FORGED_LIST_HEADERS {
        // Forged list length 5 with zero element bytes.
        let forged = forged_list_payload(header, 5);

        // Below forged length: rejected pre-decode with LimitExceeded, not Malformed.
        let mut tight = Limits::default();
        tight.max_items = 4;
        let err = typed_version::decode_system_transaction_with_limits(&forged, tight).unwrap_err();
        assert!(
            matches!(err, Error::LimitExceeded(_)),
            "{label}: expected pre-decode LimitExceeded (len=5 > max_items=4), got {err:?}"
        );
        assert!(!err.is_retryable(), "{label}");
        assert_no_tool_name(&err);

        // At forged length: passes pre-decode guard and fails upstream decode as Malformed.
        let mut exact = Limits::default();
        exact.max_items = 5;
        let err = typed_version::decode_system_transaction_with_limits(&forged, exact).unwrap_err();
        assert!(
            matches!(err, Error::Malformed(_)),
            "{label}: expected Malformed once pre-decode guard passes (len=5 == max_items=5), got {err:?}"
        );
    }
}

#[test]
fn with_limits_enforces_max_transaction_size() {
    let (sample_tx, sample_bytes) = sample_system_tx();

    // Exact byte limit succeeds.
    let mut exact = Limits::default();
    exact.max_transaction_size = sample_bytes.len();
    assert_eq!(
        typed_version::decode_system_transaction_with_limits(&sample_bytes, exact).unwrap(),
        sample_tx
    );

    // One byte smaller fails with TooLarge.
    let mut too_small = Limits::default();
    too_small.max_transaction_size = sample_bytes.len() - 1;
    assert_eq!(
        typed_version::decode_system_transaction_with_limits(&sample_bytes, too_small).unwrap_err(),
        Error::TooLarge {
            size: sample_bytes.len(),
            limit: sample_bytes.len() - 1,
        }
    );

    // Byte size limit also applies to list-bearing variants and takes precedence
    // over forged list-length prefixes.
    let forged = forged_list_payload(&[3u8], u32::MAX);
    let mut tiny = Limits::default();
    tiny.max_transaction_size = 10;
    tiny.max_items = 0;
    assert_eq!(
        typed_version::decode_system_transaction_with_limits(&forged, tiny).unwrap_err(),
        Error::TooLarge {
            size: forged.len(),
            limit: 10,
        }
    );
}

#[test]
fn with_limits_default_matches_decode_system_transaction_and_ignores_unrelated_fields() {
    let (_, sample_bytes) = sample_system_tx();
    let other_version_bytes = format!("midnight:{OTHER_SYS_TAG}:\x01\x02").into_bytes();
    let truncated = sample_bytes[..sample_bytes.len() - 1].to_vec();
    let forged_huge = forged_list_payload(&[3u8], u32::MAX);

    let list_samples: Vec<Vec<u8>> = list_bearing_system_txs(2)
        .into_iter()
        .map(|(_, tx)| serialize_sys(&tx))
        .collect();

    let mut inputs: Vec<(&str, &[u8])> = vec![
        ("valid sample", &sample_bytes),
        ("wrong ledger version", &other_version_bytes),
        ("user transaction", OWN_TX_BYTES),
        ("untagged", b"garbage"),
        ("unknown tag", b"midnight:system-transaction[v99]:\x01"),
        ("truncated", &truncated),
        ("forged huge list", &forged_huge),
    ];
    for bytes in &list_samples {
        inputs.push(("valid list variant", bytes));
    }

    for (label, input) in inputs {
        let default_res = typed_version::decode_system_transaction(input);
        let with_limits_res =
            typed_version::decode_system_transaction_with_limits(input, Limits::default());
        assert_eq!(
            with_limits_res, default_res,
            "{label}: decode_system_transaction_with_limits(Limits::default()) diverged from decode_system_transaction"
        );
    }

    // Setting every unrelated Limits field to 0 must not affect typed system decoding.
    let mut only_size_and_items = Limits::default();
    only_size_and_items.max_hashed_bytes = 0;
    only_size_and_items.max_intent_hash_bytes = 0;
    only_size_and_items.max_transcript_ops = 0;
    only_size_and_items.max_logged_bytes = 0;
    only_size_and_items.max_nodes = 0;
    only_size_and_items.max_child_refs = 0;
    only_size_and_items.max_written_out_nodes = 0;

    for (label, tx) in list_bearing_system_txs(2) {
        let bytes = serialize_sys(&tx);
        let decoded =
            typed_version::decode_system_transaction_with_limits(&bytes, only_size_and_items)
                .unwrap_or_else(|err| {
                    panic!("{label}: unrelated Limits fields should be ignored, got {err:?}")
                });
        assert_eq!(decoded, tx, "{label}");
    }
    for (label, tx) in non_list_system_txs() {
        let bytes = serialize_sys(&tx);
        let decoded =
            typed_version::decode_system_transaction_with_limits(&bytes, only_size_and_items)
                .unwrap_or_else(|err| {
                    panic!("{label}: unrelated Limits fields should be ignored, got {err:?}")
                });
        assert_eq!(decoded, tx, "{label}");
    }
}

#[test]
fn decode_system_transaction_and_with_max_size_reject_forged_over_default_max_items() {
    let over_default = (DEFAULT_MAX_ITEMS + 1) as u32;

    for &(label, header) in FORGED_LIST_HEADERS {
        for forged_len in [over_default, u32::MAX] {
            let forged = forged_list_payload(header, forged_len);

            let err = typed_version::decode_system_transaction(&forged).unwrap_err();
            assert!(
                matches!(err, Error::LimitExceeded(_)),
                "{label} (len={forged_len}): decode_system_transaction expected LimitExceeded, got {err:?}"
            );
            assert!(!err.is_retryable(), "{label}");
            assert_no_tool_name(&err);

            let err = typed_version::decode_system_transaction_with_max_size(
                &forged,
                DEFAULT_MAX_TRANSACTION_SIZE,
            )
            .unwrap_err();
            assert!(
                matches!(err, Error::LimitExceeded(_)),
                "{label} (len={forged_len}): decode_system_transaction_with_max_size(default) expected LimitExceeded, got {err:?}"
            );
            assert!(!err.is_retryable(), "{label}");
            assert_no_tool_name(&err);

            let err = typed_version::decode_system_transaction_with_max_size(&forged, forged.len())
                .unwrap_err();
            assert!(
                matches!(err, Error::LimitExceeded(_)),
                "{label} (len={forged_len}): decode_system_transaction_with_max_size(exact) expected LimitExceeded, got {err:?}"
            );
        }

        // At exactly DEFAULT_MAX_ITEMS with zero element bytes, the pre-decode
        // guard permits decoding and upstream reports Malformed (EOF).
        let at_default = forged_list_payload(header, DEFAULT_MAX_ITEMS as u32);
        let err = typed_version::decode_system_transaction(&at_default).unwrap_err();
        assert!(
            matches!(err, Error::Malformed(_)),
            "{label} (len=DEFAULT_MAX_ITEMS): expected Malformed, got {err:?}"
        );
        let err = typed_version::decode_system_transaction_with_max_size(
            &at_default,
            DEFAULT_MAX_TRANSACTION_SIZE,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::Malformed(_)),
            "{label} (len=DEFAULT_MAX_ITEMS): with_max_size expected Malformed, got {err:?}"
        );
    }
}

#[test]
fn non_list_variants_are_unaffected_by_zero_max_items() {
    let mut zero_items = Limits::default();
    zero_items.max_items = 0;

    for (label, tx) in non_list_system_txs() {
        let bytes = serialize_sys(&tx);
        let decoded = typed_version::decode_system_transaction_with_limits(&bytes, zero_items)
            .unwrap_or_else(|err| {
                panic!("{label}: non-list variant should ignore max_items=0, got {err:?}")
            });
        assert_eq!(decoded, tx, "{label}: decoded mismatch");
    }
}
