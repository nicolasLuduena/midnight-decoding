//! Shared Read-vs-Typed differential checks compiled once per ledger version.
//!
//! Included via `#[path = "shared.rs"]` by each version module (`v8.rs` and
//! `v9.rs`), which supplies `typed_version`, `LEDGER_VERSION`, `USER_FIXTURES`,
//! `SYSTEM_FIXTURES`, `map_version_specific_maintenance_change`,
//! `assert_version_specific_system_parity`, and `sample_system_transactions`.

use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
use midnight_decoding::typed::midnight_base_crypto::time::Timestamp;
use midnight_decoding::typed::midnight_serialize::{Serializable, tagged_serialize};
use midnight_decoding::{
    ActionKind, CNightGeneratesDustActionType, CNightGeneratesDustEvent, Claim, ClaimKind,
    ContractAction, DustActions, DustRegistration, DustSpend, Intent, MaintenanceChange,
    MaintenanceUpdate, Part, ShieldedDelta, ShieldedInput, ShieldedOffer, ShieldedOutput,
    ShieldedOutputInstruction, ShieldedTransient, SystemTransaction, SystemTransactionKind,
    Transaction, TransactionIdentifier, TransactionKind, UnshieldedInput, UnshieldedOutput,
    UnshieldedOutputInstruction, inspect, read_system_transaction, read_transaction,
};

use super::typed_version::midnight_coin_structure::coin::{
    Nonce, PublicKey, ShieldedTokenType, UnshieldedTokenType, UserAddress,
};
use super::typed_version::midnight_ledger::dust::{DustPublicKey, InitialNonce};
use super::typed_version::midnight_ledger::structure::{
    CNightGeneratesDustActionType as LedgerCNightActionType,
    CNightGeneratesDustEvent as LedgerCNightEvent, ClaimKind as LedgerClaimKind,
    ContractAction as LedgerAction, INITIAL_PARAMETERS, OutputInstructionShielded,
    OutputInstructionUnshielded, SingleUpdate, SystemTransaction as LedgerSystemTransaction,
    Transaction as LedgerTransaction, TransactionIdentifier as LedgerTransactionIdentifier,
};
use super::typed_version::midnight_transient_crypto::curve::Fr;
use super::typed_version::{self, SystemTransaction as TypedSystemTransaction};
use super::{
    LEDGER_VERSION, SYSTEM_FIXTURES, USER_FIXTURES, assert_version_specific_system_parity,
    distribute_reserve, extra_system_transactions, map_version_specific_maintenance_change,
};
use crate::common::unhex;

fn fr_bytes(fr: Fr) -> [u8; 32] {
    fr.as_le_bytes()
        .try_into()
        .expect("Fr little-endian encoding is 32 bytes")
}

fn entry_point_name(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|name| !name.chars().any(char::is_control))
        .map(str::to_string)
}

fn map_claim_kind(kind: LedgerClaimKind) -> ClaimKind {
    match kind {
        LedgerClaimKind::Reward => ClaimKind::Reward,
        LedgerClaimKind::CardanoBridge => ClaimKind::CardanoBridge,
    }
}

fn tagged_bytes<T: Serializable + midnight_decoding::typed::midnight_serialize::Tagged>(
    value: &T,
) -> Vec<u8> {
    let mut buf = Vec::new();
    tagged_serialize(value, &mut buf).expect("upstream tagged_serialize succeeds");
    buf
}

fn assert_user_tx_parity(label: &str, bytes: &[u8]) {
    let read: Transaction = read_transaction(bytes)
        .unwrap_or_else(|err| panic!("{label}: read_transaction failed: {err}"));
    let typed = typed_version::decode_transaction(bytes)
        .unwrap_or_else(|err| panic!("{label}: typed decode_transaction failed: {err}"));

    // 1. Hash and ledger version parity (plus inspect SHA-256 agreement).
    let expected_hash = typed.transaction_hash().0.0;
    assert_eq!(read.hash, expected_hash, "{label}: transaction hash");
    assert_eq!(
        read.hash,
        inspect(bytes).unwrap().hash,
        "{label}: inspect hash"
    );
    assert_eq!(
        read.ledger_version, LEDGER_VERSION,
        "{label}: ledger_version"
    );

    // 2. Identifiers parity (exact order, variant, inner bytes, and 33-byte wire form).
    let expected_identifiers: Vec<TransactionIdentifier> = typed
        .identifiers()
        .map(|id| match id {
            LedgerTransactionIdentifier::Merged(pedersen) => {
                let mut raw = Vec::with_capacity(32);
                Serializable::serialize(&pedersen, &mut raw).unwrap();
                TransactionIdentifier::Merged(raw.try_into().unwrap())
            }
            LedgerTransactionIdentifier::Unique(hash) => TransactionIdentifier::Unique(hash.0),
        })
        .collect();
    assert_eq!(
        read.identifiers, expected_identifiers,
        "{label}: identifiers"
    );
    for (read_id, up_id) in read.identifiers.iter().zip(typed.identifiers()) {
        let mut upstream_wire = Vec::with_capacity(33);
        Serializable::serialize(&up_id, &mut upstream_wire).unwrap();
        assert_eq!(
            read_id.to_ledger_bytes().as_slice(),
            upstream_wire.as_slice(),
            "{label}: identifier wire encoding"
        );
    }

    // 3. Kind and body parity.
    match &typed {
        LedgerTransaction::ClaimRewards(claim) => {
            assert_eq!(
                read.kind,
                TransactionKind::ClaimRewards(Claim {
                    kind: map_claim_kind(claim.kind),
                    owner: UserAddress::from(claim.owner.clone()).0.0,
                    value: claim.value,
                }),
                "{label}: ClaimRewards kind/owner/value"
            );
            assert_eq!(read.ttl, None, "{label}: ClaimRewards ttl");
            assert!(read.intents.is_empty(), "{label}: ClaimRewards intents");
            assert!(
                read.contract_actions.is_empty(),
                "{label}: ClaimRewards contract_actions"
            );
            assert!(
                read.unshielded_inputs.is_empty(),
                "{label}: ClaimRewards unshielded_inputs"
            );
            assert!(
                read.unshielded_outputs.is_empty(),
                "{label}: ClaimRewards unshielded_outputs"
            );
            assert!(
                read.shielded_offers.is_empty(),
                "{label}: ClaimRewards shielded_offers"
            );
            assert_eq!(
                read.dust_actions,
                DustActions::default(),
                "{label}: ClaimRewards dust_actions"
            );
        }
        LedgerTransaction::Standard(standard) => {
            assert_eq!(
                read.kind,
                TransactionKind::Standard,
                "{label}: Standard kind"
            );

            let mut upstream_intents: Vec<_> = standard.intents().collect();
            upstream_intents.sort_by_key(|(seg, _)| *seg);

            // 3a. Intents (count, segment, TTL, upstream intent_hash) and earliest TTL.
            let mut expected_intents = Vec::with_capacity(upstream_intents.len());
            let mut expected_earliest_ttl: Option<u64> = None;
            let mut expected_actions = Vec::new();
            let mut expected_unshielded_inputs = Vec::new();
            let mut expected_unshielded_outputs = Vec::new();
            let mut expected_dust_spends = Vec::new();
            let mut expected_dust_regs = Vec::new();
            let mut expected_fee_offered = 0u128;
            let mut expected_fee_allowed = 0u128;

            for (segment, up_intent) in &upstream_intents {
                let segment = *segment;
                let intent_ttl = up_intent.ttl.to_secs();
                expected_earliest_ttl =
                    Some(expected_earliest_ttl.map_or(intent_ttl, |min| min.min(intent_ttl)));

                let erased = up_intent.erase_proofs().erase_signatures();
                let intent_hash = erased.intent_hash(segment).0.0;
                expected_intents.push(Intent {
                    segment,
                    hash: intent_hash,
                    ttl: intent_ttl,
                });

                // 3b. Contract actions.
                for up_action in up_intent.actions.iter_deref() {
                    let expected = match up_action {
                        LedgerAction::Call(call) => {
                            let mut parts = Vec::new();
                            if call.guaranteed_transcript.is_some() {
                                parts.push(Part::Guaranteed);
                            }
                            if call.fallible_transcript.is_some() {
                                parts.push(Part::Fallible);
                            }
                            ContractAction {
                                segment,
                                parts,
                                kind: ActionKind::Call,
                                contract: call.address.0.0,
                                entry_point: entry_point_name(call.entry_point.as_ref()),
                                unreadable_logs: None,
                                initial_state: None,
                                maintenance_update: None,
                            }
                        }
                        LedgerAction::Deploy(deploy) => ContractAction {
                            segment,
                            parts: vec![Part::Fallible],
                            kind: ActionKind::Deploy,
                            contract: deploy.address().0.0,
                            entry_point: None,
                            unreadable_logs: None,
                            initial_state: Some(tagged_bytes(&deploy.initial_state)),
                            maintenance_update: None,
                        },
                        LedgerAction::Maintain(update) => {
                            let changes = update
                                .updates
                                .iter_deref()
                                .map(|single| match single {
                                    SingleUpdate::ReplaceAuthority(_) => {
                                        MaintenanceChange::ReplaceAuthority
                                    }
                                    SingleUpdate::VerifierKeyInsert(ep, _) => {
                                        MaintenanceChange::VerifierKeyInsert {
                                            entry_point: entry_point_name(ep.as_ref()),
                                        }
                                    }
                                    SingleUpdate::VerifierKeyRemove(ep, _) => {
                                        MaintenanceChange::VerifierKeyRemove {
                                            entry_point: entry_point_name(ep.as_ref()),
                                        }
                                    }
                                    #[allow(unreachable_patterns)]
                                    other => map_version_specific_maintenance_change(other),
                                })
                                .collect();
                            ContractAction {
                                segment,
                                parts: vec![Part::Fallible],
                                kind: ActionKind::Maintain,
                                contract: update.address.0.0,
                                entry_point: None,
                                unreadable_logs: None,
                                initial_state: None,
                                maintenance_update: Some(MaintenanceUpdate {
                                    counter: update.counter,
                                    changes,
                                }),
                            }
                        }
                    };
                    expected_actions.push(expected);
                }

                // 3c. Unshielded inputs and outputs (guaranteed then fallible).
                for (part, offer) in [
                    (Part::Guaranteed, &up_intent.guaranteed_unshielded_offer),
                    (Part::Fallible, &up_intent.fallible_unshielded_offer),
                ] {
                    if let Some(offer) = offer {
                        let output_intent_hash = match part {
                            Part::Guaranteed => erased.intent_hash(0).0.0,
                            Part::Fallible => intent_hash,
                        };
                        for spend in offer.inputs.iter_deref() {
                            expected_unshielded_inputs.push(UnshieldedInput {
                                segment,
                                part,
                                owner: UserAddress::from(spend.owner.clone()).0.0,
                                token_type: spend.type_.0.0,
                                value: spend.value,
                                intent_hash: spend.intent_hash.0.0,
                                output_no: spend.output_no,
                            });
                        }
                        for (output_no, out) in offer.outputs.iter_deref().enumerate() {
                            expected_unshielded_outputs.push(UnshieldedOutput {
                                segment,
                                part,
                                owner: out.owner.0.0,
                                token_type: out.type_.0.0,
                                value: out.value,
                                intent_hash: output_intent_hash,
                                output_no: u32::try_from(output_no).unwrap(),
                            });
                        }
                    }
                }

                // 3d. Dust spends and registrations.
                if let Some(dust) = &up_intent.dust_actions {
                    let ctime = dust.ctime.to_secs();
                    for spend in dust.spends.iter_deref() {
                        expected_fee_offered = expected_fee_offered
                            .checked_add(spend.v_fee)
                            .expect("fee sum fits in u128");
                        expected_dust_spends.push(DustSpend {
                            segment,
                            ctime,
                            v_fee: spend.v_fee,
                            old_nullifier: fr_bytes(spend.old_nullifier.0),
                            new_commitment: fr_bytes(spend.new_commitment.0),
                        });
                    }
                    for reg in dust.registrations.iter_deref() {
                        expected_fee_allowed = expected_fee_allowed
                            .checked_add(reg.allow_fee_payment)
                            .expect("registration fee sum fits in u128");
                        expected_dust_regs.push(DustRegistration {
                            segment,
                            ctime,
                            night_address: UserAddress::from(reg.night_key.clone()).0.0,
                            dust_address: reg.dust_address.as_ref().map(|pk| fr_bytes(pk.0)),
                            allow_fee_payment: reg.allow_fee_payment,
                        });
                    }
                }
            }

            assert_eq!(read.ttl, expected_earliest_ttl, "{label}: earliest ttl");
            assert_eq!(read.intents, expected_intents, "{label}: intents");

            assert_eq!(
                read.contract_actions.len(),
                expected_actions.len(),
                "{label}: contract_actions len"
            );
            for (idx, (actual, expected)) in read
                .contract_actions
                .iter()
                .zip(&expected_actions)
                .enumerate()
            {
                assert_eq!(
                    actual.segment, expected.segment,
                    "{label}: action[{idx}].segment"
                );
                assert_eq!(actual.parts, expected.parts, "{label}: action[{idx}].parts");
                assert_eq!(actual.kind, expected.kind, "{label}: action[{idx}].kind");
                assert_eq!(
                    actual.contract, expected.contract,
                    "{label}: action[{idx}].contract"
                );
                assert_eq!(
                    actual.entry_point, expected.entry_point,
                    "{label}: action[{idx}].entry_point"
                );
                assert_eq!(
                    actual.initial_state, expected.initial_state,
                    "{label}: action[{idx}].initial_state"
                );
                assert_eq!(
                    actual.maintenance_update, expected.maintenance_update,
                    "{label}: action[{idx}].maintenance_update"
                );
            }

            assert_eq!(
                read.unshielded_inputs, expected_unshielded_inputs,
                "{label}: unshielded_inputs"
            );
            assert_eq!(
                read.unshielded_outputs, expected_unshielded_outputs,
                "{label}: unshielded_outputs"
            );

            // 3e. Shielded offers (guaranteed first, then fallible in segment order).
            let mut expected_offers = Vec::new();
            if let Some(offer) = &standard.guaranteed_coins {
                expected_offers.push(map_shielded_offer(0, Part::Guaranteed, offer));
            }
            let mut fallible_offers: Vec<_> = standard
                .fallible_coins
                .iter()
                .map(|entry| {
                    let (seg, offer) = &*entry;
                    map_shielded_offer(**seg, Part::Fallible, offer)
                })
                .collect();
            fallible_offers.sort_by_key(|o| o.segment);
            expected_offers.extend(fallible_offers);

            assert_eq!(
                read.shielded_offers, expected_offers,
                "{label}: shielded_offers"
            );

            // 3f. Dust actions.
            assert_eq!(
                read.dust_actions.spend_count(),
                expected_dust_spends.len(),
                "{label}: dust spend_count"
            );
            assert_eq!(
                read.dust_actions.spends, expected_dust_spends,
                "{label}: dust spends"
            );
            assert_eq!(
                read.dust_actions.fee_offered_by_spends, expected_fee_offered,
                "{label}: dust fee_offered_by_spends"
            );
            assert_eq!(
                read.dust_actions.registration_count(),
                expected_dust_regs.len(),
                "{label}: dust registration_count"
            );
            assert_eq!(
                read.dust_actions.registrations, expected_dust_regs,
                "{label}: dust registrations"
            );
            assert_eq!(
                read.dust_actions.fee_allowed_from_registrations, expected_fee_allowed,
                "{label}: dust fee_allowed_from_registrations"
            );
        }
    }
}

fn map_shielded_offer(
    segment: u16,
    part: Part,
    offer: &super::typed_version::midnight_zswap::Offer<
        super::typed_version::midnight_transient_crypto::proofs::Proof,
        super::typed_version::midnight_storage::DefaultDB,
    >,
) -> ShieldedOffer {
    let inputs = offer
        .inputs
        .iter_deref()
        .map(|input| ShieldedInput {
            nullifier: input.nullifier.0.0,
            contract: input.contract_address.as_ref().map(|a| a.0.0),
        })
        .collect();
    let outputs = offer
        .outputs
        .iter_deref()
        .map(|output| ShieldedOutput {
            commitment: output.coin_com.0.0,
            contract: output.contract_address.as_ref().map(|a| a.0.0),
            ciphertext: output.ciphertext.as_ref().map(|ct| tagged_bytes(&**ct)),
        })
        .collect();
    let transients = offer
        .transient
        .iter_deref()
        .map(|transient| ShieldedTransient {
            nullifier: transient.nullifier.0.0,
            commitment: transient.coin_com.0.0,
            contract: transient.contract_address.as_ref().map(|a| a.0.0),
            ciphertext: transient.ciphertext.as_ref().map(|ct| tagged_bytes(&**ct)),
        })
        .collect();
    let deltas = offer
        .deltas
        .iter_deref()
        .map(|delta| ShieldedDelta {
            token_type: delta.token_type.0.0,
            value: delta.value,
        })
        .collect();

    ShieldedOffer {
        segment,
        part,
        inputs,
        outputs,
        transients,
        deltas,
    }
}

fn assert_system_tx_parity(label: &str, bytes: &[u8]) {
    let read: SystemTransaction = read_system_transaction(bytes)
        .unwrap_or_else(|err| panic!("{label}: read_system_transaction failed: {err}"));
    let typed: TypedSystemTransaction = typed_version::decode_system_transaction(bytes)
        .unwrap_or_else(|err| panic!("{label}: typed decode_system_transaction failed: {err}"));

    assert_eq!(
        read.hash,
        typed.transaction_hash().0.0,
        "{label}: system tx hash"
    );
    assert_eq!(
        read.hash,
        inspect(bytes).unwrap().hash,
        "{label}: inspect hash"
    );
    assert_eq!(
        read.ledger_version, LEDGER_VERSION,
        "{label}: ledger_version"
    );

    match &typed {
        LedgerSystemTransaction::OverwriteParameters(params) => {
            assert_eq!(
                read.kind,
                SystemTransactionKind::OverwriteParameters {
                    parameters: tagged_bytes(params),
                },
                "{label}: OverwriteParameters"
            );
        }
        LedgerSystemTransaction::DistributeNight(claim_kind, outputs) => {
            let expected_outputs = outputs
                .iter()
                .map(|o| UnshieldedOutputInstruction {
                    recipient: o.target_address.0.0,
                    amount: o.amount,
                    nonce: o.nonce.0.0,
                })
                .collect();
            assert_eq!(
                read.kind,
                SystemTransactionKind::DistributeNight {
                    claim_kind: map_claim_kind(*claim_kind),
                    outputs: expected_outputs,
                },
                "{label}: DistributeNight"
            );
        }
        LedgerSystemTransaction::PayBlockRewardsToTreasury { amount } => {
            assert_eq!(
                read.kind,
                SystemTransactionKind::PayBlockRewardsToTreasury { amount: *amount },
                "{label}: PayBlockRewardsToTreasury"
            );
        }
        LedgerSystemTransaction::PayFromTreasuryShielded {
            outputs,
            nonce,
            token_type,
        } => {
            let expected_outputs = outputs
                .iter()
                .map(|o| ShieldedOutputInstruction {
                    recipient: o.target_key.0.0,
                    amount: o.amount,
                })
                .collect();
            assert_eq!(
                read.kind,
                SystemTransactionKind::PayFromTreasuryShielded {
                    token_type: token_type.0.0,
                    nonce: nonce.0,
                    outputs: expected_outputs,
                },
                "{label}: PayFromTreasuryShielded"
            );
        }
        LedgerSystemTransaction::PayFromTreasuryUnshielded {
            outputs,
            token_type,
        } => {
            let expected_outputs = outputs
                .iter()
                .map(|o| UnshieldedOutputInstruction {
                    recipient: o.target_address.0.0,
                    amount: o.amount,
                    nonce: o.nonce.0.0,
                })
                .collect();
            assert_eq!(
                read.kind,
                SystemTransactionKind::PayFromTreasuryUnshielded {
                    token_type: token_type.0.0,
                    outputs: expected_outputs,
                },
                "{label}: PayFromTreasuryUnshielded"
            );
        }
        LedgerSystemTransaction::CNightGeneratesDustUpdate { events } => {
            let expected_events = events
                .iter()
                .map(|e| CNightGeneratesDustEvent {
                    value: e.value,
                    owner: fr_bytes(e.owner.0),
                    time: e.time.to_secs(),
                    action: match e.action {
                        LedgerCNightActionType::Create => CNightGeneratesDustActionType::Create,
                        LedgerCNightActionType::Destroy => CNightGeneratesDustActionType::Destroy,
                    },
                    nonce: e.nonce.0.0,
                })
                .collect();
            assert_eq!(
                read.kind,
                SystemTransactionKind::CNightGeneratesDustUpdate {
                    events: expected_events,
                },
                "{label}: CNightGeneratesDustUpdate"
            );
        }
        other => assert_version_specific_system_parity(label, &read.kind, other),
    }
}

#[test]
fn real_user_fixtures_match_typed_field_by_field() {
    assert!(
        !USER_FIXTURES.is_empty(),
        "expected at least one real user fixture for {LEDGER_VERSION}"
    );
    for fixture in USER_FIXTURES {
        let bytes = unhex(fixture.hex);
        assert_user_tx_parity(fixture.file_name, &bytes);
    }
}

#[test]
fn real_system_fixtures_match_typed_field_by_field() {
    for fixture in SYSTEM_FIXTURES {
        let bytes = unhex(fixture.hex);
        assert_system_tx_parity(fixture.file_name, &bytes);
    }
}

#[test]
fn all_system_transaction_variants_match_typed_field_by_field() {
    let mut samples: Vec<(&str, LedgerSystemTransaction)> = vec![
        (
            "OverwriteParameters",
            LedgerSystemTransaction::OverwriteParameters(INITIAL_PARAMETERS),
        ),
        (
            "DistributeNight(Reward)",
            LedgerSystemTransaction::DistributeNight(
                LedgerClaimKind::Reward,
                vec![OutputInstructionUnshielded {
                    amount: 500_000,
                    target_address: UserAddress(HashOutput([0x11; 32])),
                    nonce: Nonce(HashOutput([0x22; 32])),
                }],
            ),
        ),
        (
            "DistributeNight(CardanoBridge)",
            LedgerSystemTransaction::DistributeNight(
                LedgerClaimKind::CardanoBridge,
                vec![OutputInstructionUnshielded {
                    amount: 750_000,
                    target_address: UserAddress(HashOutput([0x33; 32])),
                    nonce: Nonce(HashOutput([0x44; 32])),
                }],
            ),
        ),
        (
            "PayBlockRewardsToTreasury",
            LedgerSystemTransaction::PayBlockRewardsToTreasury {
                amount: 9_876_543_210,
            },
        ),
        (
            "PayFromTreasuryShielded",
            LedgerSystemTransaction::PayFromTreasuryShielded {
                outputs: vec![OutputInstructionShielded {
                    amount: 321,
                    target_key: PublicKey(HashOutput([0x55; 32])),
                }],
                nonce: HashOutput([0x66; 32]),
                token_type: ShieldedTokenType(HashOutput([0x77; 32])),
            },
        ),
        (
            "PayFromTreasuryUnshielded",
            LedgerSystemTransaction::PayFromTreasuryUnshielded {
                outputs: vec![OutputInstructionUnshielded {
                    amount: 654,
                    target_address: UserAddress(HashOutput([0x88; 32])),
                    nonce: Nonce(HashOutput([0x99; 32])),
                }],
                token_type: UnshieldedTokenType(HashOutput([0xaa; 32])),
            },
        ),
        ("DistributeReserve", distribute_reserve(123_456_789)),
        (
            "CNightGeneratesDustUpdate",
            LedgerSystemTransaction::CNightGeneratesDustUpdate {
                events: vec![
                    LedgerCNightEvent {
                        value: 1_000,
                        owner: DustPublicKey(Fr::from(1u64)),
                        time: Timestamp::from_secs(1_770_000_001),
                        action: LedgerCNightActionType::Create,
                        nonce: InitialNonce(HashOutput([0xbb; 32])),
                    },
                    LedgerCNightEvent {
                        value: 2_000,
                        owner: DustPublicKey(Fr::from(2u64)),
                        time: Timestamp::from_secs(1_770_000_002),
                        action: LedgerCNightActionType::Destroy,
                        nonce: InitialNonce(HashOutput([0xcc; 32])),
                    },
                ],
            },
        ),
    ];

    samples.extend(extra_system_transactions());

    for (label, upstream) in samples {
        let bytes = tagged_bytes(&upstream);
        assert_system_tx_parity(label, &bytes);
    }
}
