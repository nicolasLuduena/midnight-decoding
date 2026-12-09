//! Integration and adversarial tests for the opt-in `serde` feature across
//! version-neutral models, real Ledger 8 / Ledger 9 fixtures, decoded blocks,
//! runtime events, settled outcomes, and viewing-key security invariants.

#![cfg(feature = "serde")]

mod common;

use std::fmt::Debug;

use midnight_decoding::{
    ActionKind, CNightGeneratesDustActionType, CNightGeneratesDustEvent, Claim, ClaimKind,
    ContractAction, ContractEvent, ContractEvents, DustActions, DustRegistration, DustSpend,
    EventType, Inspection, Intent, LedgerVersion, Limits, MaintenanceChange, MaintenanceUpdate,
    Part, PayloadKind, ShieldedDelta, ShieldedInput, ShieldedOffer, ShieldedOutput,
    ShieldedOutputInstruction, ShieldedTransient, SystemTransaction, SystemTransactionKind,
    Transaction, TransactionIdentifier, TransactionKind, UnshieldedInput, UnshieldedOutput,
    UnshieldedOutputInstruction, inspect,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use common::{V8_SYSTEM_FIXTURES, V8_USER_FIXTURES, V9_USER_FIXTURES, unhex};

/// Serializes `value` to JSON, deserializes it back, asserts equality with the
/// original, and re-serializes to assert JSON stability.
fn assert_roundtrip<T>(value: &T) -> String
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let json = serde_json::to_string(value).expect("serialize to JSON");
    let decoded: T = serde_json::from_str(&json).expect("deserialize from JSON");
    assert_eq!(&decoded, value, "round-trip mismatch for JSON: {json}");
    let json_again = serde_json::to_string(&decoded).expect("re-serialize to JSON");
    assert_eq!(
        json_again, json,
        "re-serialization must produce identical JSON"
    );
    json
}

#[test]
fn ledger_version_and_payload_kind_variants_round_trip() {
    for version in [LedgerVersion::V8, LedgerVersion::V9] {
        assert_roundtrip(&version);
    }

    for kind in [
        PayloadKind::Transaction(LedgerVersion::V8),
        PayloadKind::Transaction(LedgerVersion::V9),
        PayloadKind::SystemTransaction(LedgerVersion::V8),
        PayloadKind::SystemTransaction(LedgerVersion::V9),
        PayloadKind::Unknown,
    ] {
        assert_roundtrip(&kind);
    }
}

#[test]
fn inspect_results_for_all_real_fixtures_and_unknown_tag_round_trip() {
    for fixture in V8_USER_FIXTURES
        .iter()
        .chain(V9_USER_FIXTURES.iter())
        .chain(V8_SYSTEM_FIXTURES.iter())
    {
        let bytes = unhex(fixture.hex);
        let info = inspect(&bytes).expect("inspect real fixture");
        let json = assert_roundtrip(&info);

        // Plain reversible serde representation: `[u8; 32]` serializes as a
        // 32-element JSON array of byte integers, not custom hex/Bech32m.
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let hash_arr = value
            .get("hash")
            .and_then(serde_json::Value::as_array)
            .expect("hash field must serialize as a JSON array");
        assert_eq!(hash_arr.len(), 32, "fixture {}", fixture.file_name);
        for (i, elem) in hash_arr.iter().enumerate() {
            assert_eq!(
                elem.as_u64(),
                Some(u64::from(info.hash[i])),
                "fixture {} byte {i}",
                fixture.file_name
            );
        }
    }

    let unknown = inspect(b"midnight:future-payload[v99]:\xde\xad\xbe\xef").unwrap();
    assert_eq!(unknown.kind, PayloadKind::Unknown);
    assert_roundtrip(&unknown);
}

#[test]
fn limits_default_and_non_default_round_trip() {
    let default_limits = Limits::default();
    assert_roundtrip(&default_limits);

    let mut custom = Limits::default();
    custom.max_transaction_size = 512 * 1024;
    custom.max_items = 250;
    custom.max_hashed_bytes = 128 * 1024;
    custom.max_intent_hash_bytes = 64 * 1024;
    custom.max_transcript_ops = 4096;
    custom.max_logged_bytes = 32 * 1024;
    custom.max_nodes = 1024;
    custom.max_child_refs = 2048;
    custom.max_written_out_nodes = u64::MAX;
    assert_ne!(custom, default_limits);
    assert_roundtrip(&custom);
}

#[test]
fn constructed_transaction_and_every_nested_model_variant_round_trip() {
    let all_event_types = [
        EventType::ShieldedSpend,
        EventType::ShieldedReceive,
        EventType::ShieldedMint,
        EventType::ShieldedBurn,
        EventType::UnshieldedSpend,
        EventType::UnshieldedReceive,
        EventType::UnshieldedMint,
        EventType::UnshieldedBurn,
        EventType::Paused,
        EventType::Unpaused,
        EventType::Misc,
    ];

    let contract_events: Vec<ContractEvent> = all_event_types
        .iter()
        .enumerate()
        .map(|(i, &event_type)| ContractEvent {
            action: i as u32,
            part: if i % 2 == 0 {
                Part::Guaranteed
            } else {
                Part::Fallible
            },
            version: 1,
            event_type,
            data: vec![0x41, 0x42, i as u8],
        })
        .collect();

    let standard_tx = Transaction {
        hash: [0x11; 32],
        ledger_version: LedgerVersion::V9,
        kind: TransactionKind::Standard,
        ttl: Some(1_800_000_000),
        intents: vec![
            Intent {
                segment: 1,
                hash: [0x22; 32],
                ttl: 1_800_000_000,
            },
            Intent {
                segment: 2,
                hash: [0x33; 32],
                ttl: 1_800_000_100,
            },
        ],
        identifiers: vec![
            TransactionIdentifier::Merged([0x44; 32]),
            TransactionIdentifier::Unique([0x55; 32]),
        ],
        contract_actions: vec![
            ContractAction {
                segment: 1,
                parts: vec![Part::Guaranteed, Part::Fallible],
                kind: ActionKind::Call,
                contract: [0x66; 32],
                entry_point: Some("transfer".into()),
                unreadable_logs: Some(1),
                initial_state: None,
                maintenance_update: None,
            },
            ContractAction {
                segment: 1,
                parts: vec![Part::Fallible],
                kind: ActionKind::Deploy,
                contract: [0x77; 32],
                entry_point: None,
                unreadable_logs: Some(0),
                initial_state: Some(b"midnight:contract-state[v1]:\x01\x02".to_vec()),
                maintenance_update: None,
            },
            ContractAction {
                segment: 2,
                parts: vec![Part::Fallible],
                kind: ActionKind::Maintain,
                contract: [0x88; 32],
                entry_point: None,
                unreadable_logs: None,
                initial_state: None,
                maintenance_update: Some(MaintenanceUpdate {
                    counter: 42,
                    changes: vec![
                        MaintenanceChange::ReplaceAuthority,
                        MaintenanceChange::VerifierKeyInsert {
                            entry_point: Some("mint".into()),
                        },
                        MaintenanceChange::VerifierKeyRemove { entry_point: None },
                        MaintenanceChange::IrInsert {
                            entry_point: Some("burn".into()),
                        },
                        MaintenanceChange::IrRemove { entry_point: None },
                        MaintenanceChange::Unknown,
                    ],
                }),
            },
        ],
        unshielded_inputs: vec![UnshieldedInput {
            segment: 1,
            part: Part::Guaranteed,
            owner: [0x91; 32],
            token_type: [0x92; 32],
            value: 500_000,
            intent_hash: [0x93; 32],
            output_no: 0,
        }],
        unshielded_outputs: vec![UnshieldedOutput {
            segment: 1,
            part: Part::Fallible,
            owner: [0x94; 32],
            token_type: [0x95; 32],
            value: 499_000,
            intent_hash: [0x96; 32],
            output_no: 1,
        }],
        shielded_offers: vec![ShieldedOffer {
            segment: 0,
            part: Part::Guaranteed,
            inputs: vec![
                ShieldedInput {
                    nullifier: [0xa1; 32],
                    contract: None,
                },
                ShieldedInput {
                    nullifier: [0xa2; 32],
                    contract: Some([0xa3; 32]),
                },
            ],
            outputs: vec![
                ShieldedOutput {
                    commitment: [0xb1; 32],
                    contract: None,
                    ciphertext: Some(vec![1, 2, 3, 4]),
                },
                ShieldedOutput {
                    commitment: [0xb2; 32],
                    contract: Some([0xb3; 32]),
                    ciphertext: None,
                },
            ],
            transients: vec![ShieldedTransient {
                nullifier: [0xc1; 32],
                commitment: [0xc2; 32],
                contract: Some([0xc3; 32]),
                ciphertext: Some(vec![5, 6, 7]),
            }],
            deltas: vec![
                ShieldedDelta {
                    token_type: [0xd1; 32],
                    value: -42,
                },
                ShieldedDelta {
                    token_type: [0xd2; 32],
                    value: 100,
                },
            ],
        }],
        dust_actions: DustActions {
            spends: vec![DustSpend {
                segment: 1,
                ctime: 1_700_000_000,
                v_fee: 10_000,
                old_nullifier: [0xe1; 32],
                new_commitment: [0xe2; 32],
            }],
            fee_offered_by_spends: 10_000,
            registrations: vec![
                DustRegistration {
                    segment: 1,
                    ctime: 1_700_000_000,
                    night_address: [0xf1; 32],
                    dust_address: Some([0xf2; 32]),
                    allow_fee_payment: 20_000,
                },
                DustRegistration {
                    segment: 2,
                    ctime: 1_700_000_001,
                    night_address: [0xf3; 32],
                    dust_address: None,
                    allow_fee_payment: 0,
                },
            ],
            fee_allowed_from_registrations: 20_000,
        },
        contract_events: ContractEvents::Read(contract_events),
    };
    assert_roundtrip(&standard_tx);

    assert_roundtrip(&ContractEvents::Untyped);
    assert_roundtrip(&ContractEvents::Refused("transcript op limit".into()));

    for claim_kind in [ClaimKind::Reward, ClaimKind::CardanoBridge] {
        let claim_tx = Transaction {
            hash: [0x12; 32],
            ledger_version: LedgerVersion::V8,
            kind: TransactionKind::ClaimRewards(Claim {
                kind: claim_kind,
                owner: [0x21; 32],
                value: 50_000_000_000_000,
            }),
            ttl: None,
            intents: vec![],
            identifiers: vec![TransactionIdentifier::Unique([0x31; 32])],
            contract_actions: vec![],
            unshielded_inputs: vec![],
            unshielded_outputs: vec![],
            shielded_offers: vec![],
            dust_actions: DustActions::default(),
            contract_events: ContractEvents::Untyped,
        };
        assert_roundtrip(&claim_tx);
    }
}

#[test]
fn constructed_system_transaction_variants_round_trip() {
    let variants = [
        SystemTransactionKind::OverwriteParameters {
            parameters: b"midnight:ledger-parameters[v5]:\x01\x02\x03".to_vec(),
        },
        SystemTransactionKind::DistributeNight {
            claim_kind: ClaimKind::Reward,
            outputs: vec![UnshieldedOutputInstruction {
                recipient: [0x01; 32],
                amount: 1_000_000,
                nonce: [0x02; 32],
            }],
        },
        SystemTransactionKind::PayBlockRewardsToTreasury { amount: 2_000_000 },
        SystemTransactionKind::PayFromTreasuryShielded {
            token_type: [0x03; 32],
            nonce: [0x04; 32],
            outputs: vec![ShieldedOutputInstruction {
                recipient: [0x05; 32],
                amount: 3_000_000,
            }],
        },
        SystemTransactionKind::PayFromTreasuryUnshielded {
            token_type: [0x06; 32],
            outputs: vec![UnshieldedOutputInstruction {
                recipient: [0x07; 32],
                amount: 4_000_000,
                nonce: [0x08; 32],
            }],
        },
        SystemTransactionKind::DistributeReserve { amount: 5_000_000 },
        SystemTransactionKind::CNightGeneratesDustUpdate {
            events: vec![
                CNightGeneratesDustEvent {
                    value: 6_000_000,
                    owner: [0x09; 32],
                    time: 1_700_000_000,
                    action: CNightGeneratesDustActionType::Create,
                    nonce: [0x0a; 32],
                },
                CNightGeneratesDustEvent {
                    value: 7_000_000,
                    owner: [0x0b; 32],
                    time: 1_700_000_010,
                    action: CNightGeneratesDustActionType::Destroy,
                    nonce: [0x0c; 32],
                },
            ],
        },
        SystemTransactionKind::UnlockToTreasury { amount: 8_000_000 },
        SystemTransactionKind::UnlockToReserve { amount: 9_000_000 },
        SystemTransactionKind::Other {
            name: "FutureSystemAction".into(),
        },
    ];

    for (idx, kind) in variants.into_iter().enumerate() {
        let stx = SystemTransaction {
            hash: [idx as u8; 32],
            ledger_version: if idx % 2 == 0 {
                LedgerVersion::V8
            } else {
                LedgerVersion::V9
            },
            kind,
        };
        assert_roundtrip(&stx);
    }
}

#[test]
fn u128_and_i128_values_beyond_64_bit_bounds_survive_json_round_trip() {
    let above_u64_max: u128 = u128::from(u64::MAX) + 123_456_789;
    let huge_u128: u128 = u128::MAX;
    let below_i64_min: i128 = i128::from(i64::MIN) - 987_654_321;

    for delta_value in [i128::MIN, below_i64_min, -1, 0, 1, i128::MAX] {
        let delta = ShieldedDelta {
            token_type: [0xaa; 32],
            value: delta_value,
        };
        assert_roundtrip(&delta);
    }

    for amount in [above_u64_max, 1u128 << 100, huge_u128] {
        let claim = Claim {
            kind: ClaimKind::CardanoBridge,
            owner: [0xbb; 32],
            value: amount,
        };
        assert_roundtrip(&claim);

        let unshielded_in = UnshieldedInput {
            segment: 1,
            part: Part::Guaranteed,
            owner: [0x01; 32],
            token_type: [0x02; 32],
            value: amount,
            intent_hash: [0x03; 32],
            output_no: 0,
        };
        assert_roundtrip(&unshielded_in);

        let unshielded_out = UnshieldedOutput {
            segment: 1,
            part: Part::Fallible,
            owner: [0x04; 32],
            token_type: [0x05; 32],
            value: amount,
            intent_hash: [0x06; 32],
            output_no: 1,
        };
        assert_roundtrip(&unshielded_out);

        let dust_actions = DustActions {
            spends: vec![DustSpend {
                segment: 1,
                ctime: u64::MAX,
                v_fee: amount,
                old_nullifier: [0x07; 32],
                new_commitment: [0x08; 32],
            }],
            fee_offered_by_spends: amount,
            registrations: vec![DustRegistration {
                segment: 1,
                ctime: u64::MAX,
                night_address: [0x09; 32],
                dust_address: Some([0x0a; 32]),
                allow_fee_payment: amount,
            }],
            fee_allowed_from_registrations: amount,
        };
        assert_roundtrip(&dust_actions);

        let sys_out = UnshieldedOutputInstruction {
            recipient: [0x0b; 32],
            amount,
            nonce: [0x0c; 32],
        };
        assert_roundtrip(&sys_out);

        let shielded_out = ShieldedOutputInstruction {
            recipient: [0x0d; 32],
            amount,
        };
        assert_roundtrip(&shielded_out);

        let cnight_event = CNightGeneratesDustEvent {
            value: amount,
            owner: [0x0e; 32],
            time: u64::MAX,
            action: CNightGeneratesDustActionType::Create,
            nonce: [0x0f; 32],
        };
        assert_roundtrip(&cnight_event);
    }
}

#[test]
fn malformed_json_and_wrong_length_hash_arrays_are_rejected_without_panicking() {
    // Truncated / syntactically invalid JSON.
    for bad in ["", "{", "null", "123", "\"hello\"", "[]", "{\"hash\":"] {
        assert!(serde_json::from_str::<Inspection>(bad).is_err(), "{bad}");
        assert!(serde_json::from_str::<Transaction>(bad).is_err(), "{bad}");
        assert!(
            serde_json::from_str::<SystemTransaction>(bad).is_err(),
            "{bad}"
        );
        assert!(serde_json::from_str::<Limits>(bad).is_err(), "{bad}");
    }

    // Wrong-length `[u8; 32]` arrays (31 bytes, 33 bytes, empty, out-of-range u8).
    let hash_31 = serde_json::to_string(&vec![0u8; 31]).unwrap();
    let hash_33 = serde_json::to_string(&vec![0u8; 33]).unwrap();
    let hash_overflow = format!("[256{}]", ",0".repeat(31));
    let hash_negative = format!("[-1{}]", ",0".repeat(31));

    for bad_hash in [&hash_31, &hash_33, "[]", &hash_overflow, &hash_negative] {
        let inspection_json = format!(
            "{{\"tag\":\"system-transaction[v6]\",\"kind\":\"Unknown\",\"hash\":{bad_hash}}}"
        );
        assert!(
            serde_json::from_str::<Inspection>(&inspection_json).is_err(),
            "accepted bad Inspection hash: {bad_hash}"
        );

        let delta_json = format!("{{\"token_type\":{bad_hash},\"value\":0}}");
        assert!(
            serde_json::from_str::<ShieldedDelta>(&delta_json).is_err(),
            "accepted bad ShieldedDelta token_type: {bad_hash}"
        );
    }

    // Unknown enum variants must fail cleanly.
    assert!(serde_json::from_str::<LedgerVersion>("\"V999\"").is_err());
    assert!(serde_json::from_str::<PayloadKind>("\"NonExistent\"").is_err());
    assert!(serde_json::from_str::<Part>("\"Sideways\"").is_err());
    assert!(serde_json::from_str::<ActionKind>("\"Burn\"").is_err());
    assert!(serde_json::from_str::<ClaimKind>("\"Airdrop\"").is_err());
    assert!(serde_json::from_str::<EventType>("\"Other\"").is_err());

    // Integer overflow and negative values for u128 / i128 fields.
    let valid_owner = serde_json::to_string(&[0u8; 32]).unwrap();
    let negative_claim = format!("{{\"kind\":\"Reward\",\"owner\":{valid_owner},\"value\":-1}}");
    assert!(serde_json::from_str::<Claim>(&negative_claim).is_err());

    let overflow_u128_claim = format!(
        "{{\"kind\":\"Reward\",\"owner\":{valid_owner},\"value\":340282366920938463463374607431768211456}}"
    );
    assert!(serde_json::from_str::<Claim>(&overflow_u128_claim).is_err());

    let overflow_i128_delta = format!(
        "{{\"token_type\":{valid_owner},\"value\":170141183460469231731687303715884105728}}"
    );
    assert!(serde_json::from_str::<ShieldedDelta>(&overflow_i128_delta).is_err());
}

#[cfg(feature = "ledger-8")]
mod ledger_8_fixtures {
    use midnight_decoding::{read_system_transaction, read_transaction};

    use super::*;

    #[test]
    fn all_real_ledger_8_user_transaction_fixtures_round_trip() {
        for fixture in V8_USER_FIXTURES {
            let bytes = unhex(fixture.hex);
            let tx = read_transaction(&bytes).unwrap_or_else(|err| {
                panic!("failed to decode {}: {err}", fixture.file_name);
            });
            assert_roundtrip(&tx);
        }
    }

    #[test]
    fn all_real_ledger_8_system_transaction_fixtures_round_trip() {
        for fixture in V8_SYSTEM_FIXTURES {
            let bytes = unhex(fixture.hex);
            let stx = read_system_transaction(&bytes).unwrap_or_else(|err| {
                panic!("failed to decode {}: {err}", fixture.file_name);
            });
            assert_roundtrip(&stx);
        }
    }
}

#[cfg(feature = "ledger-9")]
mod ledger_9_fixtures {
    use midnight_decoding::read_transaction;

    use super::*;

    #[test]
    fn all_real_ledger_9_user_transaction_fixtures_round_trip() {
        for fixture in V9_USER_FIXTURES {
            let bytes = unhex(fixture.hex);
            let tx = read_transaction(&bytes).unwrap_or_else(|err| {
                panic!("failed to decode {}: {err}", fixture.file_name);
            });
            assert_roundtrip(&tx);
        }
    }
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
mod viewing_key_and_decrypted_coins {
    use midnight_decoding::{DecryptedCoin, ShieldedCoinKind, ViewingKey};

    use super::*;

    // Security invariant: `ViewingKey` holds secret key material and MUST NOT
    // implement `serde::Serialize` (nor `serde::Deserialize`).
    // Each ambiguity block below compiles if and only if `ViewingKey` does NOT
    // implement the corresponding serde trait.
    trait AmbiguousIfSerialize<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
    #[allow(dead_code)]
    struct InvalidSerialize;
    impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<InvalidSerialize> for T {}
    const _: fn() = || {
        let _ = <ViewingKey as AmbiguousIfSerialize<_>>::some_item;
    };

    trait AmbiguousIfDeserialize<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfDeserialize<()> for T {}
    #[allow(dead_code)]
    struct InvalidDeserialize;
    impl<T: serde::de::DeserializeOwned> AmbiguousIfDeserialize<InvalidDeserialize> for T {}
    const _: fn() = || {
        let _ = <ViewingKey as AmbiguousIfDeserialize<_>>::some_item;
    };

    #[test]
    fn decrypted_coin_and_shielded_coin_kind_round_trip() {
        for kind in [ShieldedCoinKind::Output, ShieldedCoinKind::Transient] {
            assert_roundtrip(&kind);

            let coin = DecryptedCoin {
                offer: 0,
                position: 3,
                kind,
                value: u128::from(u64::MAX) + 42,
                token_type: [0x1a; 32],
                nonce: [0x2b; 32],
            };
            assert_roundtrip(&coin);
        }

        let max_coin = DecryptedCoin {
            offer: 2,
            position: 0,
            kind: ShieldedCoinKind::Output,
            value: u128::MAX,
            token_type: [0xff; 32],
            nonce: [0x00; 32],
        };
        assert_roundtrip(&max_coin);

        // Wrong-length token_type or unknown ShieldedCoinKind must error cleanly.
        assert!(serde_json::from_str::<ShieldedCoinKind>("\"Input\"").is_err());
        let bad_coin = "{\"offer\":0,\"position\":0,\"kind\":\"Output\",\"value\":1,\"token_type\":[0],\"nonce\":[0]}";
        assert!(serde_json::from_str::<DecryptedCoin>(bad_coin).is_err());
    }

    #[cfg(feature = "ledger-8")]
    #[test]
    fn viewing_key_match_output_vec_round_trips() {
        let mut raw = [0u8; 32];
        raw[0] = 1;
        let key = ViewingKey::from_bytes(raw).unwrap();
        let bytes = unhex(V8_USER_FIXTURES[3].hex); // preprod_shielded_offer_ledger_8.hex
        let tx = midnight_decoding::read_transaction(&bytes).unwrap();
        let coins = key.match_transaction_unchecked(&tx).unwrap();
        assert_roundtrip(&coins);
    }
}

#[cfg(feature = "block")]
mod block_and_outcome_fixtures {
    use std::collections::BTreeMap;

    use midnight_decoding::block::{
        Block, BlockRef, ExtrinsicPayload, Header, Metadata, Phase, events_for_extrinsic, outcome,
        read_block,
    };
    use serde_json::Value as Json;

    use super::*;

    fn preprod_metadata() -> Metadata {
        let bytes = unhex(include_str!("fixtures/preprod_metadata.hex"));
        Metadata::decode(&bytes).expect("decode preprod metadata")
    }

    fn preprod_blocks_json() -> Vec<Json> {
        serde_json::from_str(include_str!("fixtures/preprod_blocks.json"))
            .expect("parse preprod_blocks.json")
    }

    #[test]
    fn real_preprod_blocks_headers_extrinsics_events_and_outcomes_round_trip() {
        let metadata = preprod_metadata();
        let entries = preprod_blocks_json();
        assert_eq!(entries.len(), 5);

        for entry in entries {
            let raw_block = unhex(entry["raw"].as_str().unwrap());
            let raw_events = unhex(entry["events"].as_str().unwrap());

            // Raw Block, Header, and BlockRef.
            let raw = Block::decode(&raw_block).unwrap();
            assert_roundtrip(&raw);
            assert_roundtrip(&raw.header);
            let block_ref: BlockRef = raw.header.block_ref();
            assert_roundtrip(&block_ref);

            // Individual decoded Extrinsic via Metadata::extrinsic.
            for raw_ext in &raw.extrinsics {
                let ext = metadata.extrinsic(raw_ext).unwrap();
                assert_roundtrip(&ext);
                assert_roundtrip(&ext.call);
            }

            // Whole DecodedBlock, DecodedHeader, DecodedExtrinsic, ExtrinsicPayload, Call.
            let decoded = read_block(&raw_block, &metadata).unwrap();
            assert_roundtrip(&decoded);
            assert_roundtrip(&decoded.header);
            for ext in &decoded.extrinsics {
                assert_roundtrip(ext);
                assert_roundtrip(&ext.payload);
                assert_roundtrip(&ext.call);
            }

            // Runtime events and phases.
            let events = metadata.events(&raw_events).unwrap();
            assert_roundtrip(&events);
            for event in &events {
                assert_roundtrip(event);
                assert_roundtrip(&event.phase);
            }

            // Settled outcomes (without decoded tx, and with decoded tx when ledger-9 is enabled).
            for (ext_index, tx_bytes) in decoded.transactions() {
                let ext_events = events_for_extrinsic(&events, ext_index);
                let without_tx = outcome::settle(None, Ok(&ext_events));
                assert_roundtrip(&without_tx);
                assert_roundtrip(&without_tx.status);

                #[cfg(feature = "ledger-9")]
                {
                    let tx = midnight_decoding::read_transaction(tx_bytes).unwrap();
                    let with_tx = outcome::settle(Some(&tx), Ok(&ext_events));
                    assert_roundtrip(&with_tx);
                }
                let _ = tx_bytes;
            }
        }
    }

    #[test]
    fn block_enums_and_all_outcome_status_variants_round_trip() {
        for payload in [
            ExtrinsicPayload::Transaction(vec![1, 2, 3]),
            ExtrinsicPayload::SystemTransaction(vec![4, 5, 6]),
            ExtrinsicPayload::Other,
        ] {
            assert_roundtrip(&payload);
        }

        for phase in [
            Phase::Initialization,
            Phase::ApplyExtrinsic(0),
            Phase::ApplyExtrinsic(u32::MAX),
            Phase::Finalization,
        ] {
            assert_roundtrip(&phase);
        }

        for status in [
            outcome::Status::Applied,
            outcome::Status::PartlyApplied,
            outcome::Status::Failed,
            outcome::Status::Unknown("events unavailable".into()),
        ] {
            assert_roundtrip(&status);
        }

        // Settle with Err(reason) produces Status::Unknown(String).
        let unknown_outcome = outcome::settle(None, Err("storage pruned"));
        assert_eq!(
            unknown_outcome.status,
            outcome::Status::Unknown("storage pruned".into())
        );
        assert_roundtrip(&unknown_outcome);

        // Constructed Outcome exercising BTreeMap<u16, Option<bool>> and all tri-state entries.
        let mut fallible_segments = BTreeMap::new();
        fallible_segments.insert(1, Some(true));
        fallible_segments.insert(2, Some(false));
        fallible_segments.insert(3, None);

        let partial = outcome::Outcome {
            status: outcome::Status::PartlyApplied,
            reported_hash: Some([0xab; 32]),
            fallible_segments,
            contract_actions: vec![Some(true), Some(false), None],
            unshielded_inputs: vec![Some(true)],
            unshielded_outputs: vec![Some(false)],
            shielded_offers: vec![None],
            contract_events: vec![Some(true), None],
        };
        assert_roundtrip(&partial);
    }

    #[test]
    fn malformed_block_json_inputs_are_rejected_without_panicking() {
        let short_hash = serde_json::to_string(&vec![0u8; 31]).unwrap();
        let bad_ref = format!("{{\"height\":1,\"hash\":{short_hash}}}");
        assert!(serde_json::from_str::<BlockRef>(&bad_ref).is_err());

        assert!(serde_json::from_str::<Header>("{}").is_err());
        assert!(serde_json::from_str::<Phase>("\"UnknownPhase\"").is_err());
        assert!(serde_json::from_str::<outcome::Status>("\"Reverted\"").is_err());
    }
}
