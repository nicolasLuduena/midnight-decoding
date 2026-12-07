//! Shared constructed system-transaction test body compiled once per ledger
//! version.
//!
//! Each version module (`v8.rs` and `v9.rs`) provides its crate aliases
//! (`coin_structure`, `ledger`, `transient_crypto`), `LEDGER_VERSION`,
//! `SYS_TAG`, and `distribute_reserve(amount)`.

use midnight_base_crypto::hash::HashOutput;
use midnight_base_crypto::time::Timestamp;
use midnight_decoding::{
    CNightGeneratesDustActionType as ReadCNightActionType,
    CNightGeneratesDustEvent as ReadCNightEvent, ClaimKind, DEFAULT_MAX_ITEMS, Error, Limits,
    ShieldedOutputInstruction, SystemTransactionKind, UnshieldedOutputInstruction, inspect,
    read_system_transaction, read_system_transaction_with_limits, read_transaction,
};
use midnight_serialize::{Serializable, tagged_deserialize, tagged_serialize};

use super::coin_structure::coin::{
    Nonce, PublicKey, ShieldedTokenType, UnshieldedTokenType, UserAddress,
};
use super::ledger::dust::{DustPublicKey, InitialNonce};
use super::ledger::structure::{
    CNightGeneratesDustActionType, CNightGeneratesDustEvent, ClaimKind as LedgerClaimKind,
    INITIAL_PARAMETERS, LedgerParameters, OutputInstructionShielded, OutputInstructionUnshielded,
    SystemTransaction as UpstreamSystemTransaction,
};
use super::transient_crypto::curve::Fr;
use super::{LEDGER_VERSION, SYS_TAG, distribute_reserve};

pub(super) fn serialize(tx: &UpstreamSystemTransaction) -> Vec<u8> {
    let mut bytes = Vec::new();
    tagged_serialize(tx, &mut bytes).unwrap();
    bytes
}

use crate::common::assert_no_tool_name;

fn unshielded_output(seed: u8, amount: u128) -> OutputInstructionUnshielded {
    OutputInstructionUnshielded {
        amount,
        target_address: UserAddress(HashOutput([seed; 32])),
        nonce: Nonce(HashOutput([seed.wrapping_add(100); 32])),
    }
}

fn shielded_output(seed: u8, amount: u128) -> OutputInstructionShielded {
    OutputInstructionShielded {
        amount,
        target_key: PublicKey(HashOutput([seed; 32])),
    }
}

fn cnight_event(seed: u8) -> CNightGeneratesDustEvent {
    CNightGeneratesDustEvent {
        value: 1_000 + u128::from(seed),
        owner: DustPublicKey(Fr::from(u64::from(seed) + 1)),
        time: Timestamp::from_secs(1_700_000_000 + u64::from(seed)),
        action: if seed.is_multiple_of(2) {
            CNightGeneratesDustActionType::Create
        } else {
            CNightGeneratesDustActionType::Destroy
        },
        nonce: InitialNonce(HashOutput([seed; 32])),
    }
}

#[test]
fn overwrite_parameters_exposes_serialized_parameters_and_upstream_hash() {
    let mut params = INITIAL_PARAMETERS;
    params.c_to_m_bridge_min_amount = 42_000;
    params.cardano_to_midnight_bridge_fee_basis_points = 125;

    let upstream = UpstreamSystemTransaction::OverwriteParameters(params.clone());
    let expected_hash = upstream.transaction_hash().0.0;
    let bytes = serialize(&upstream);

    let read = read_system_transaction(&bytes).unwrap();
    assert_eq!(read.hash, expected_hash);
    assert_eq!(read.hash, inspect(&bytes).unwrap().hash);
    assert_eq!(read.ledger_version, LEDGER_VERSION);
    assert_eq!(read.kind.name(), "OverwriteParameters");

    let SystemTransactionKind::OverwriteParameters { parameters } = read.kind else {
        panic!("expected OverwriteParameters, got {:?}", read.kind);
    };

    let mut expected_params_bytes = Vec::new();
    tagged_serialize(&params, &mut expected_params_bytes).unwrap();
    assert_eq!(parameters, expected_params_bytes);

    let decoded_params: LedgerParameters = tagged_deserialize(&mut parameters.as_slice()).unwrap();
    assert_eq!(decoded_params, params);
}

#[test]
fn distribute_night_exposes_claim_kind_recipients_amounts_and_nonces() {
    for (ledger_kind, expected_kind) in [
        (LedgerClaimKind::Reward, ClaimKind::Reward),
        (LedgerClaimKind::CardanoBridge, ClaimKind::CardanoBridge),
    ] {
        let outputs = vec![
            unshielded_output(1, 500_000),
            unshielded_output(2, 1_250_000),
        ];
        let upstream = UpstreamSystemTransaction::DistributeNight(ledger_kind, outputs);
        let expected_hash = upstream.transaction_hash().0.0;
        let bytes = serialize(&upstream);

        let read = read_system_transaction(&bytes).unwrap();
        assert_eq!(read.hash, expected_hash);
        assert_eq!(read.hash, inspect(&bytes).unwrap().hash);
        assert_eq!(read.ledger_version, LEDGER_VERSION);
        assert_eq!(read.kind.name(), "DistributeNight");
        assert_eq!(
            read.kind,
            SystemTransactionKind::DistributeNight {
                claim_kind: expected_kind,
                outputs: vec![
                    UnshieldedOutputInstruction {
                        recipient: [1; 32],
                        amount: 500_000,
                        nonce: [101; 32],
                    },
                    UnshieldedOutputInstruction {
                        recipient: [2; 32],
                        amount: 1_250_000,
                        nonce: [102; 32],
                    },
                ],
            }
        );
    }
}

#[test]
fn pay_block_rewards_to_treasury_exposes_amount_and_hash() {
    let upstream = UpstreamSystemTransaction::PayBlockRewardsToTreasury {
        amount: 9_876_543_210,
    };
    let expected_hash = upstream.transaction_hash().0.0;
    let bytes = serialize(&upstream);

    let read = read_system_transaction(&bytes).unwrap();
    assert_eq!(read.hash, expected_hash);
    assert_eq!(read.hash, inspect(&bytes).unwrap().hash);
    assert_eq!(read.ledger_version, LEDGER_VERSION);
    assert_eq!(read.kind.name(), "PayBlockRewardsToTreasury");
    assert_eq!(
        read.kind,
        SystemTransactionKind::PayBlockRewardsToTreasury {
            amount: 9_876_543_210,
        }
    );
}

#[test]
fn pay_from_treasury_shielded_exposes_token_type_nonce_and_outputs() {
    let upstream = UpstreamSystemTransaction::PayFromTreasuryShielded {
        outputs: vec![shielded_output(7, 300), shielded_output(8, 450)],
        nonce: HashOutput([0xaa; 32]),
        token_type: ShieldedTokenType(HashOutput([0xbb; 32])),
    };
    let expected_hash = upstream.transaction_hash().0.0;
    let bytes = serialize(&upstream);

    let read = read_system_transaction(&bytes).unwrap();
    assert_eq!(read.hash, expected_hash);
    assert_eq!(read.hash, inspect(&bytes).unwrap().hash);
    assert_eq!(read.ledger_version, LEDGER_VERSION);
    assert_eq!(read.kind.name(), "PayFromTreasuryShielded");
    assert_eq!(
        read.kind,
        SystemTransactionKind::PayFromTreasuryShielded {
            token_type: [0xbb; 32],
            nonce: [0xaa; 32],
            outputs: vec![
                ShieldedOutputInstruction {
                    recipient: [7; 32],
                    amount: 300,
                },
                ShieldedOutputInstruction {
                    recipient: [8; 32],
                    amount: 450,
                },
            ],
        }
    );
}

#[test]
fn pay_from_treasury_unshielded_exposes_token_type_and_outputs() {
    let upstream = UpstreamSystemTransaction::PayFromTreasuryUnshielded {
        outputs: vec![unshielded_output(3, 777), unshielded_output(4, 888)],
        token_type: UnshieldedTokenType(HashOutput([0xcc; 32])),
    };
    let expected_hash = upstream.transaction_hash().0.0;
    let bytes = serialize(&upstream);

    let read = read_system_transaction(&bytes).unwrap();
    assert_eq!(read.hash, expected_hash);
    assert_eq!(read.hash, inspect(&bytes).unwrap().hash);
    assert_eq!(read.ledger_version, LEDGER_VERSION);
    assert_eq!(read.kind.name(), "PayFromTreasuryUnshielded");
    assert_eq!(
        read.kind,
        SystemTransactionKind::PayFromTreasuryUnshielded {
            token_type: [0xcc; 32],
            outputs: vec![
                UnshieldedOutputInstruction {
                    recipient: [3; 32],
                    amount: 777,
                    nonce: [103; 32],
                },
                UnshieldedOutputInstruction {
                    recipient: [4; 32],
                    amount: 888,
                    nonce: [104; 32],
                },
            ],
        }
    );
}

#[test]
fn distribute_reserve_exposes_amount_and_hash() {
    let upstream = distribute_reserve(123_456_789);
    let expected_hash = upstream.transaction_hash().0.0;
    let bytes = serialize(&upstream);

    let read = read_system_transaction(&bytes).unwrap();
    assert_eq!(read.hash, expected_hash);
    assert_eq!(read.hash, inspect(&bytes).unwrap().hash);
    assert_eq!(read.ledger_version, LEDGER_VERSION);
    assert_eq!(read.kind.name(), "DistributeReserve");
    assert_eq!(
        read.kind,
        SystemTransactionKind::DistributeReserve {
            amount: 123_456_789,
        }
    );
}

#[test]
fn cnight_generates_dust_update_exposes_all_event_fields_and_hash() {
    let upstream = UpstreamSystemTransaction::CNightGeneratesDustUpdate {
        events: vec![cnight_event(1), cnight_event(2)],
    };
    let expected_hash = upstream.transaction_hash().0.0;
    let bytes = serialize(&upstream);

    let read = read_system_transaction(&bytes).unwrap();
    assert_eq!(read.hash, expected_hash);
    assert_eq!(read.hash, inspect(&bytes).unwrap().hash);
    assert_eq!(read.ledger_version, LEDGER_VERSION);
    assert_eq!(read.kind.name(), "CNightGeneratesDustUpdate");
    assert_eq!(
        read.kind,
        SystemTransactionKind::CNightGeneratesDustUpdate {
            events: vec![
                ReadCNightEvent {
                    value: 1_001,
                    owner: Fr::from(2u64).as_le_bytes().try_into().unwrap(),
                    time: 1_700_000_001,
                    action: ReadCNightActionType::Destroy,
                    nonce: [1; 32],
                },
                ReadCNightEvent {
                    value: 1_002,
                    owner: Fr::from(3u64).as_le_bytes().try_into().unwrap(),
                    time: 1_700_000_002,
                    action: ReadCNightActionType::Create,
                    nonce: [2; 32],
                },
            ],
        }
    );
}

#[test]
fn lists_inside_a_system_transaction_are_bounded_by_custom_max_items() {
    let cases = [
        (
            "DistributeNight",
            serialize(&UpstreamSystemTransaction::DistributeNight(
                LedgerClaimKind::Reward,
                vec![
                    unshielded_output(1, 1),
                    unshielded_output(2, 2),
                    unshielded_output(3, 3),
                ],
            )),
        ),
        (
            "PayFromTreasuryShielded",
            serialize(&UpstreamSystemTransaction::PayFromTreasuryShielded {
                outputs: vec![
                    shielded_output(1, 1),
                    shielded_output(2, 2),
                    shielded_output(3, 3),
                ],
                nonce: HashOutput([1; 32]),
                token_type: ShieldedTokenType(HashOutput([2; 32])),
            }),
        ),
        (
            "PayFromTreasuryUnshielded",
            serialize(&UpstreamSystemTransaction::PayFromTreasuryUnshielded {
                outputs: vec![
                    unshielded_output(1, 1),
                    unshielded_output(2, 2),
                    unshielded_output(3, 3),
                ],
                token_type: UnshieldedTokenType(HashOutput([2; 32])),
            }),
        ),
        (
            "CNightGeneratesDustUpdate",
            serialize(&UpstreamSystemTransaction::CNightGeneratesDustUpdate {
                events: vec![cnight_event(1), cnight_event(2), cnight_event(3)],
            }),
        ),
    ];

    for (label, bytes) in cases {
        let refused = read_system_transaction_with_limits(
            &bytes,
            Limits {
                max_items: 2,
                ..Limits::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(&refused, Error::LimitExceeded(reason) if reason.contains("more than the 2 item limit")),
            "{label}: {refused:?}"
        );
        assert!(!refused.is_retryable());
        assert_no_tool_name(&refused);

        let accepted = read_system_transaction_with_limits(
            &bytes,
            Limits {
                max_items: 3,
                ..Limits::default()
            },
        )
        .unwrap();
        assert_eq!(accepted.kind.name(), label);
    }
}

#[test]
fn default_max_items_refuses_system_transaction_with_too_many_outputs() {
    let outputs = vec![shielded_output(1, 1); DEFAULT_MAX_ITEMS + 1];
    let bytes = serialize(&UpstreamSystemTransaction::PayFromTreasuryShielded {
        outputs,
        nonce: HashOutput([9; 32]),
        token_type: ShieldedTokenType(HashOutput([8; 32])),
    });
    assert!(bytes.len() < midnight_decoding::DEFAULT_MAX_TRANSACTION_SIZE);

    let err = read_system_transaction(&bytes).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason) if reason.contains(&DEFAULT_MAX_ITEMS.to_string())
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn giving_constructed_system_transaction_to_transaction_reader_returns_malformed() {
    let bytes = serialize(&UpstreamSystemTransaction::PayBlockRewardsToTreasury { amount: 1 });
    let err = read_transaction(&bytes).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::Malformed(reason)
                if reason.contains("system transaction") && reason.contains(SYS_TAG)
        ),
        "{err:?}"
    );
    assert_no_tool_name(&err);
}

#[test]
fn truncated_trailing_garbage_and_huge_length_prefix_are_malformed() {
    let valid = serialize(&UpstreamSystemTransaction::DistributeNight(
        LedgerClaimKind::Reward,
        vec![unshielded_output(1, 42)],
    ));

    // Truncated bytes.
    for len in (format!("midnight:{SYS_TAG}:").len()..valid.len()).step_by(17) {
        let err = read_system_transaction(&valid[..len]).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "len {len}: {err:?}");
        assert_no_tool_name(&err);
    }

    // Trailing byte after valid serialization.
    let mut trailing = valid.clone();
    trailing.push(0x00);
    let err = read_system_transaction(&trailing).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
    assert_no_tool_name(&err);

    // Random-looking garbage after valid tag.
    let mut garbage = format!("midnight:{SYS_TAG}:").into_bytes();
    garbage.extend([0xff, 0xaa, 0x55, 0x01, 0x02, 0x03]);
    let err = read_system_transaction(&garbage).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
    assert_no_tool_name(&err);

    // Huge Vec length prefix right after DistributeNight(Reward, ...):
    // caught by the pre-decode item limit check.
    let mut huge_len = format!("midnight:{SYS_TAG}:").into_bytes();
    huge_len.extend([0x01, 0x00, 0xfe, 0xff, 0xff, 0xff]);
    let err = read_system_transaction(&huge_len).unwrap_err();
    assert!(matches!(err, Error::LimitExceeded(_)), "{err:?}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn huge_length_prefix_is_refused_by_item_limit_before_decoding_elements() {
    let mut max_u32 = Vec::new();
    Serializable::serialize(&u32::MAX, &mut max_u32).unwrap();

    // Variant headers before each list's SCALE u32 length prefix, with zero
    // element bytes following. Refusal with the item-limit message (rather
    // than EOF) proves the list length is checked before upstream deserializes
    // or reserves capacity for the Vec.
    let headers: &[(&str, &[u8])] = &[
        ("DistributeNight", &[1u8, 0u8]),
        ("PayFromTreasuryShielded", &[3u8]),
        ("PayFromTreasuryUnshielded", &[4u8]),
        ("CNightGeneratesDustUpdate", &[6u8]),
    ];

    for (label, header) in headers {
        let mut bytes = format!("midnight:{SYS_TAG}:").into_bytes();
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(&max_u32);

        let err = read_system_transaction(&bytes).unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LimitExceeded(reason)
                    if reason.contains(&u32::MAX.to_string())
                        && reason.contains(&format!("more than the {DEFAULT_MAX_ITEMS} item limit"))
            ),
            "{label}: {err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[test]
fn large_distribute_night_with_tight_max_items_is_refused_before_walking_elements() {
    let outputs = vec![unshielded_output(1, 1); 50_000];
    let bytes = serialize(&UpstreamSystemTransaction::DistributeNight(
        LedgerClaimKind::Reward,
        outputs,
    ));
    assert!(
        bytes.len() < midnight_decoding::DEFAULT_MAX_TRANSACTION_SIZE,
        "{} bytes",
        bytes.len()
    );

    let tight = Limits {
        max_items: 10,
        ..Limits::default()
    };

    // Full ~3.1 MiB DistributeNight with 50,000 outputs refused quickly.
    let start = std::time::Instant::now();
    let err = read_system_transaction_with_limits(&bytes, tight).unwrap_err();
    let took = start.elapsed();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason) if reason.contains("50000 items, more than the 10 item limit")
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert!(took < std::time::Duration::from_secs(1), "took {took:?}");
    assert_no_tool_name(&err);

    // Truncated right after the length prefix (no elements present): still
    // refused by the item limit rather than EOF, proving elements are not walked.
    let prefix_len = format!("midnight:{SYS_TAG}:").len() + 2 + 4;
    let err = read_system_transaction_with_limits(&bytes[..prefix_len], tight).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason) if reason.contains("50000 items, more than the 10 item limit")
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn reading_a_system_transaction_from_a_small_caller_stack_succeeds() {
    let upstream = UpstreamSystemTransaction::OverwriteParameters(INITIAL_PARAMETERS);
    let expected_hash = upstream.transaction_hash().0.0;
    let bytes = serialize(&upstream);

    let handle = std::thread::Builder::new()
        .name("sys-tx-small-caller".into())
        .stack_size(128 << 10)
        .spawn(move || read_system_transaction(&bytes))
        .unwrap();

    let read = handle.join().unwrap().unwrap();
    assert_eq!(read.hash, expected_hash);
    assert_eq!(read.ledger_version, LEDGER_VERSION);
    assert_eq!(read.kind.name(), "OverwriteParameters");
}

#[test]
fn max_nodes_limit_does_not_apply_to_system_transactions() {
    let upstream = UpstreamSystemTransaction::PayBlockRewardsToTreasury { amount: 42 };
    let bytes = serialize(&upstream);

    let read = read_system_transaction_with_limits(
        &bytes,
        Limits {
            max_nodes: 0,
            ..Limits::default()
        },
    )
    .unwrap();
    assert_eq!(
        read.kind,
        SystemTransactionKind::PayBlockRewardsToTreasury { amount: 42 }
    );
}
