#![cfg(feature = "block")]

use std::collections::BTreeMap;

use midnight_decoding::block::outcome::{
    EXTRINSIC_SUCCESS, Outcome, Status, TX_PARTIAL_SUCCESS, UNSHIELDED_TOKENS, settle,
};
use midnight_decoding::block::{Event, MIDNIGHT_PALLET, Phase, SYSTEM_PALLET};
use midnight_decoding::{
    ActionKind, ContractAction, ContractEvent, ContractEvents, DustActions, EventType,
    LedgerVersion, Part, ShieldedOffer, Transaction, TransactionKind, UnshieldedInput,
    UnshieldedOutput,
};
use serde_json::{Value as Json, json};

const HASH: [u8; 32] = [0x99; 32];

fn event(pallet: &str, name: &str, fields: Json) -> Event {
    Event {
        phase: Phase::ApplyExtrinsic(3),
        pallet: pallet.into(),
        name: name.into(),
        fields: fields.as_object().unwrap().clone(),
        topics: vec![],
    }
}

fn midnight(name: &str, details: Json) -> Event {
    event(MIDNIGHT_PALLET, name, json!({ "0": details }))
}

fn tx_partial_success(hash: [u8; 32]) -> Event {
    midnight(TX_PARTIAL_SUCCESS, json!({ "tx_hash": hex::encode(hash) }))
}

fn extrinsic_success() -> Event {
    event(
        SYSTEM_PALLET,
        EXTRINSIC_SUCCESS,
        json!({
            "dispatch_info": {
                "class": "Normal",
                "pays_fee": "Yes",
                "weight": { "proof_size": "0", "ref_time": "1" },
            }
        }),
    )
}

fn unshielded_tokens(spent: &[([u8; 32], u32)], created: &[([u8; 32], u32)]) -> Event {
    let render = |list: &[([u8; 32], u32)]| -> Vec<Json> {
        list.iter()
            .map(|(intent, output_no)| {
                json!({
                    "address": hex::encode([1; 32]),
                    "token_type": hex::encode([0; 32]),
                    "intent_hash": hex::encode(intent),
                    "value": "10",
                    "output_no": output_no,
                })
            })
            .collect()
    };
    midnight(
        UNSHIELDED_TOKENS,
        json!({ "spent": render(spent), "created": render(created) }),
    )
}

fn contract_call_event(hash: [u8; 32], contract: [u8; 32]) -> Event {
    let mut address = b"midnight:contract-address[v2]:".to_vec();
    address.extend(contract);
    midnight(
        "ContractCall",
        json!({
            "tx_hash": hex::encode(hash),
            "contract_address": hex::encode(address),
        }),
    )
}

fn call(segment: u16, parts: &[Part], contract: u8) -> ContractAction {
    ContractAction {
        segment,
        parts: parts.to_vec(),
        kind: ActionKind::Call,
        contract: [contract; 32],
        entry_point: Some("go".into()),
        initial_state: None,
        maintenance_update: None,
        unreadable_logs: Some(0),
    }
}

fn input(segment: u16, part: Part, intent: u8, output_no: u32) -> UnshieldedInput {
    UnshieldedInput {
        segment,
        part,
        owner: [1; 32],
        token_type: [0; 32],
        value: 10,
        intent_hash: [intent; 32],
        output_no,
    }
}

fn output(segment: u16, part: Part, intent: u8, output_no: u32) -> UnshieldedOutput {
    UnshieldedOutput {
        segment,
        part,
        owner: [1; 32],
        token_type: [0; 32],
        value: 10,
        intent_hash: [intent; 32],
        output_no,
    }
}

fn offer(segment: u16, part: Part) -> ShieldedOffer {
    ShieldedOffer {
        segment,
        part,
        inputs: vec![],
        outputs: vec![],
        transients: vec![],
        deltas: vec![],
    }
}

fn logged(action: u32, part: Part) -> ContractEvent {
    ContractEvent {
        action,
        part,
        version: 1,
        event_type: EventType::Misc,
        data: vec![],
    }
}

fn base_tx() -> Transaction {
    Transaction {
        hash: HASH,
        ledger_version: LedgerVersion::V9,
        kind: TransactionKind::Standard,
        ttl: Some(1),
        intents: vec![],
        identifiers: vec![],
        contract_actions: vec![],
        unshielded_inputs: vec![],
        unshielded_outputs: vec![],
        shielded_offers: vec![],
        dust_actions: DustActions::default(),
        contract_events: ContractEvents::Read(vec![]),
    }
}

fn settle_events(tx: &Transaction, events: &[Event]) -> Outcome {
    let refs: Vec<&Event> = events.iter().collect();
    settle(Some(tx), Ok(&refs))
}

#[test]
fn single_fallible_segment_partly_applied_without_unshielded_coins_is_failed() {
    let mut tx = base_tx();
    tx.contract_actions = vec![
        call(1, &[Part::Guaranteed, Part::Fallible], 10),
        call(1, &[Part::Fallible], 11),
        call(1, &[Part::Guaranteed], 12),
    ];
    tx.shielded_offers = vec![offer(0, Part::Guaranteed), offer(1, Part::Fallible)];
    tx.contract_events = ContractEvents::Read(vec![
        logged(0, Part::Guaranteed),
        logged(0, Part::Fallible),
        logged(1, Part::Fallible),
    ]);

    let outcome = settle_events(&tx, &[tx_partial_success(HASH), extrinsic_success()]);

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(false))])
    );
    assert!(outcome.applied_segments().is_empty());
    assert_eq!(outcome.failed_segments(), vec![1]);
    assert!(outcome.unsettled_segments().is_empty());
    assert_eq!(
        outcome.contract_actions,
        vec![Some(false), Some(false), Some(true)]
    );
    assert_eq!(outcome.shielded_offers, vec![Some(true), Some(false)]);
    assert_eq!(
        outcome.contract_events,
        vec![Some(true), Some(false), Some(false)]
    );
}

#[test]
fn single_fallible_segment_with_unshielded_coins_and_only_guaranteed_in_events_is_failed() {
    let mut tx = base_tx();
    tx.contract_actions = vec![call(1, &[Part::Guaranteed, Part::Fallible], 10)];
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Guaranteed, 8, 0),
        output(1, Part::Fallible, 8, 1),
    ];
    tx.shielded_offers = vec![offer(1, Part::Fallible)];

    let outcome = settle_events(
        &tx,
        &[
            unshielded_tokens(&[([7; 32], 0)], &[([8; 32], 0)]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(false))])
    );
    assert!(outcome.applied_segments().is_empty());
    assert_eq!(outcome.failed_segments(), vec![1]);
    assert!(outcome.unsettled_segments().is_empty());
    assert_eq!(outcome.contract_actions, vec![Some(false)]);
    assert_eq!(outcome.unshielded_inputs, vec![Some(true), Some(false)]);
    assert_eq!(outcome.unshielded_outputs, vec![Some(true), Some(false)]);
    assert_eq!(outcome.shielded_offers, vec![Some(false)]);
}

#[test]
fn single_fallible_segment_with_no_guaranteed_spends_and_absent_unshielded_tokens_is_failed() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![input(1, Part::Fallible, 7, 1)];
    tx.unshielded_outputs = vec![output(1, Part::Fallible, 8, 1)];

    let outcome = settle_events(&tx, &[tx_partial_success(HASH), extrinsic_success()]);

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(false))])
    );
    assert_eq!(outcome.failed_segments(), vec![1]);
    assert_eq!(outcome.unshielded_inputs, vec![Some(false)]);
    assert_eq!(outcome.unshielded_outputs, vec![Some(false)]);
}

#[test]
fn single_fallible_segment_partly_applied_with_its_coin_listed_does_not_mark_failed() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
    ];
    tx.unshielded_outputs = vec![output(1, Part::Fallible, 8, 1)];

    for (label, tokens) in [
        (
            "both fallible input and output listed",
            unshielded_tokens(&[([7; 32], 0), ([7; 32], 1)], &[([8; 32], 1)]),
        ),
        (
            "only fallible input listed",
            unshielded_tokens(&[([7; 32], 0), ([7; 32], 1)], &[]),
        ),
        (
            "only fallible output listed",
            unshielded_tokens(&[([7; 32], 0)], &[([8; 32], 1)]),
        ),
    ] {
        let outcome = settle_events(
            &tx,
            &[tokens, tx_partial_success(HASH), extrinsic_success()],
        );

        assert_eq!(outcome.status, Status::PartlyApplied, "{label}");
        assert_eq!(
            outcome.fallible_segments,
            BTreeMap::from([(1, None)]),
            "{label}"
        );
        assert!(outcome.failed_segments().is_empty(), "{label}");
        assert!(outcome.applied_segments().is_empty(), "{label}");
        assert_eq!(outcome.unsettled_segments(), vec![1], "{label}");
        assert_eq!(outcome.unshielded_inputs, vec![Some(true), None], "{label}");
        assert_eq!(outcome.unshielded_outputs, vec![None], "{label}");
    }
}

#[test]
fn single_fallible_segment_missing_guaranteed_spend_leaves_segment_unsettled() {
    let mut tx = base_tx();
    tx.contract_actions = vec![call(1, &[Part::Fallible], 10)];
    tx.unshielded_inputs = vec![input(1, Part::Guaranteed, 7, 0)];

    for (label, events) in [
        (
            "UnshieldedTokens absent",
            vec![tx_partial_success(HASH), extrinsic_success()],
        ),
        (
            "UnshieldedTokens omits guaranteed spend",
            vec![
                unshielded_tokens(&[], &[]),
                tx_partial_success(HASH),
                extrinsic_success(),
            ],
        ),
    ] {
        let outcome = settle_events(&tx, &events);

        assert_eq!(outcome.status, Status::PartlyApplied, "{label}");
        assert_eq!(
            outcome.fallible_segments,
            BTreeMap::from([(1, None)]),
            "{label}"
        );
        assert!(outcome.failed_segments().is_empty(), "{label}");
        assert_eq!(outcome.unsettled_segments(), vec![1], "{label}");
        assert_eq!(outcome.unshielded_inputs, vec![Some(true)], "{label}");
        assert_eq!(outcome.contract_actions, vec![None], "{label}");
    }
}

#[test]
fn multi_segment_partly_applied_separates_applied_failed_and_unsettled_segments() {
    let mut tx = base_tx();
    tx.contract_actions = vec![
        call(1, &[Part::Guaranteed, Part::Fallible], 10),
        call(2, &[Part::Guaranteed, Part::Fallible], 20),
        call(3, &[Part::Guaranteed, Part::Fallible], 30),
    ];
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
        input(2, Part::Guaranteed, 7, 2),
        input(2, Part::Fallible, 7, 3),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Guaranteed, 8, 0),
        output(1, Part::Fallible, 8, 1),
        output(2, Part::Guaranteed, 8, 2),
        output(2, Part::Fallible, 8, 3),
    ];
    tx.shielded_offers = vec![
        offer(1, Part::Fallible),
        offer(2, Part::Fallible),
        offer(3, Part::Fallible),
    ];
    tx.contract_events = ContractEvents::Read(vec![
        logged(0, Part::Guaranteed),
        logged(0, Part::Fallible),
        logged(1, Part::Guaranteed),
        logged(1, Part::Fallible),
        logged(2, Part::Guaranteed),
        logged(2, Part::Fallible),
    ]);

    // Guaranteed coins + segment 1's fallible coins appear; segment 2's fallible
    // coins are absent; segment 3 declares no unshielded coins.
    let tokens = unshielded_tokens(
        &[([7; 32], 0), ([7; 32], 2), ([7; 32], 1)],
        &[([8; 32], 0), ([8; 32], 2), ([8; 32], 1)],
    );
    let outcome = settle_events(
        &tx,
        &[tokens, tx_partial_success(HASH), extrinsic_success()],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(true)), (2, Some(false)), (3, None)])
    );
    assert_eq!(outcome.applied_segments(), vec![1]);
    assert_eq!(outcome.failed_segments(), vec![2]);
    assert_eq!(outcome.unsettled_segments(), vec![3]);
    assert_eq!(
        outcome.contract_actions,
        vec![Some(true), Some(false), None]
    );
    assert_eq!(
        outcome.unshielded_inputs,
        vec![Some(true), Some(true), Some(true), Some(false)]
    );
    assert_eq!(
        outcome.unshielded_outputs,
        vec![Some(true), Some(true), Some(true), Some(false)]
    );
    assert_eq!(outcome.shielded_offers, vec![Some(true), Some(false), None]);
    assert_eq!(
        outcome.contract_events,
        vec![
            Some(true),
            Some(true),
            Some(true),
            Some(false),
            Some(true),
            None,
        ]
    );
}

#[test]
fn multi_segment_output_only_and_input_only_fallible_segments_settle_independently() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
    ];
    tx.unshielded_outputs = vec![output(2, Part::Fallible, 8, 2)];

    let seg1_applied = settle_events(
        &tx,
        &[
            unshielded_tokens(&[([7; 32], 0), ([7; 32], 1)], &[]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );
    assert_eq!(seg1_applied.applied_segments(), vec![1]);
    assert_eq!(seg1_applied.failed_segments(), vec![2]);
    assert!(seg1_applied.unsettled_segments().is_empty());

    let seg2_applied = settle_events(
        &tx,
        &[
            unshielded_tokens(&[([7; 32], 0)], &[([8; 32], 2)]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );
    assert_eq!(seg2_applied.applied_segments(), vec![2]);
    assert_eq!(seg2_applied.failed_segments(), vec![1]);
    assert!(seg2_applied.unsettled_segments().is_empty());

    let both_failed = settle_events(
        &tx,
        &[
            unshielded_tokens(&[([7; 32], 0)], &[]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );
    assert!(both_failed.applied_segments().is_empty());
    assert_eq!(both_failed.failed_segments(), vec![1, 2]);
    assert!(both_failed.unsettled_segments().is_empty());
}

#[test]
fn multi_segment_all_unshielded_segments_absent_marks_all_failed() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Fallible, 7, 1),
        input(2, Part::Fallible, 7, 2),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Fallible, 8, 1),
        output(2, Part::Fallible, 8, 2),
    ];

    // Explicit empty UnshieldedTokens event with no guaranteed spends proves
    // neither fallible segment's declared coins moved.
    let outcome = settle_events(
        &tx,
        &[
            unshielded_tokens(&[], &[]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(false)), (2, Some(false))])
    );
    assert!(outcome.applied_segments().is_empty());
    assert_eq!(outcome.failed_segments(), vec![1, 2]);
    assert!(outcome.unsettled_segments().is_empty());
}

#[test]
fn multi_segment_shielded_only_and_contract_only_segments_remain_unsettled() {
    // Both segments lack unshielded coins.
    let mut tx_both = base_tx();
    tx_both.shielded_offers = vec![offer(1, Part::Fallible)];
    tx_both.contract_actions = vec![call(2, &[Part::Fallible], 20)];

    let outcome_both = settle_events(
        &tx_both,
        &[
            contract_call_event(HASH, [20; 32]),
            unshielded_tokens(&[], &[]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );
    assert_eq!(outcome_both.status, Status::PartlyApplied);
    assert_eq!(
        outcome_both.fallible_segments,
        BTreeMap::from([(1, None), (2, None)])
    );
    assert!(outcome_both.applied_segments().is_empty());
    assert!(outcome_both.failed_segments().is_empty());
    assert_eq!(outcome_both.unsettled_segments(), vec![1, 2]);

    // One segment has observed unshielded coins; the other is shielded/contract-only
    // and stays conservatively None.
    let mut tx_mixed = base_tx();
    tx_mixed.unshielded_inputs = vec![input(1, Part::Fallible, 7, 1)];
    tx_mixed.contract_actions = vec![call(2, &[Part::Fallible], 20)];
    tx_mixed.shielded_offers = vec![offer(2, Part::Fallible)];

    let outcome_mixed = settle_events(
        &tx_mixed,
        &[
            contract_call_event(HASH, [20; 32]),
            unshielded_tokens(&[([7; 32], 1)], &[]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );
    assert_eq!(outcome_mixed.status, Status::PartlyApplied);
    assert_eq!(
        outcome_mixed.fallible_segments,
        BTreeMap::from([(1, Some(true)), (2, None)])
    );
    assert_eq!(outcome_mixed.applied_segments(), vec![1]);
    assert!(outcome_mixed.failed_segments().is_empty());
    assert_eq!(outcome_mixed.unsettled_segments(), vec![2]);
}

#[test]
fn partially_matching_coins_within_a_segment_degrade_all_segments_to_unsettled() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
        input(1, Part::Fallible, 7, 2),
        input(2, Part::Fallible, 7, 3),
        input(3, Part::Fallible, 7, 4),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Fallible, 8, 1),
        output(1, Part::Fallible, 8, 2),
        output(2, Part::Fallible, 8, 3),
        output(3, Part::Fallible, 8, 4),
    ];

    // Segment 2 has none of its coins listed; segment 3 has all of its coins listed.
    // Segment 1 has only a subset of its declared fallible coins listed in each case,
    // which is contradictory and must degrade EVERY fallible segment to None.
    let cases = [
        (
            "one of two fallible inputs missing",
            unshielded_tokens(
                &[([7; 32], 0), ([7; 32], 1), ([7; 32], 4)],
                &[([8; 32], 1), ([8; 32], 2), ([8; 32], 4)],
            ),
        ),
        (
            "one of two fallible outputs missing",
            unshielded_tokens(
                &[([7; 32], 0), ([7; 32], 1), ([7; 32], 2), ([7; 32], 4)],
                &[([8; 32], 1), ([8; 32], 4)],
            ),
        ),
        (
            "inputs present but outputs missing",
            unshielded_tokens(
                &[([7; 32], 0), ([7; 32], 1), ([7; 32], 2), ([7; 32], 4)],
                &[([8; 32], 4)],
            ),
        ),
        (
            "outputs present but inputs missing",
            unshielded_tokens(
                &[([7; 32], 0), ([7; 32], 4)],
                &[([8; 32], 1), ([8; 32], 2), ([8; 32], 4)],
            ),
        ),
    ];

    for (label, tokens) in cases {
        let outcome = settle_events(
            &tx,
            &[tokens, tx_partial_success(HASH), extrinsic_success()],
        );

        assert_eq!(outcome.status, Status::PartlyApplied, "{label}");
        assert_eq!(
            outcome.fallible_segments,
            BTreeMap::from([(1, None), (2, None), (3, None)]),
            "{label}"
        );
        assert!(outcome.applied_segments().is_empty(), "{label}");
        assert!(outcome.failed_segments().is_empty(), "{label}");
        assert_eq!(outcome.unsettled_segments(), vec![1, 2, 3], "{label}");
        assert_eq!(outcome.unshielded_inputs[0], Some(true), "{label}");
        assert!(
            outcome.unshielded_inputs[1..].iter().all(Option::is_none),
            "{label}"
        );
        assert!(
            outcome.unshielded_outputs.iter().all(Option::is_none),
            "{label}"
        );
    }
}

#[test]
fn multi_segment_without_unshielded_tokens_event_leaves_all_segments_unsettled() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Fallible, 7, 1),
        input(2, Part::Fallible, 7, 2),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Fallible, 8, 1),
        output(2, Part::Fallible, 8, 2),
    ];

    // No Midnight.UnshieldedTokens event is present at all, even though there are
    // no guaranteed spends to check. Multi-segment fallible segments cannot be
    // marked failed without an UnshieldedTokens event.
    let outcome = settle_events(&tx, &[tx_partial_success(HASH), extrinsic_success()]);

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, None), (2, None)])
    );
    assert!(outcome.applied_segments().is_empty());
    assert!(outcome.failed_segments().is_empty());
    assert_eq!(outcome.unsettled_segments(), vec![1, 2]);
}

#[test]
fn multi_segment_missing_guaranteed_spend_leaves_all_segments_unsettled() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
        input(2, Part::Guaranteed, 7, 10),
        input(2, Part::Fallible, 7, 2),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Fallible, 8, 1),
        output(2, Part::Fallible, 8, 2),
    ];

    // Guaranteed spend (7, 10) is missing from UnshieldedTokens.
    let tokens = unshielded_tokens(&[([7; 32], 0), ([7; 32], 1)], &[([8; 32], 1)]);
    let outcome = settle_events(
        &tx,
        &[tokens, tx_partial_success(HASH), extrinsic_success()],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, None), (2, None)])
    );
    assert!(outcome.applied_segments().is_empty());
    assert!(outcome.failed_segments().is_empty());
    assert_eq!(outcome.unsettled_segments(), vec![1, 2]);
    assert_eq!(
        outcome.unshielded_inputs,
        vec![Some(true), None, Some(true), None]
    );
}

#[test]
fn multi_segment_all_fallible_segments_appearing_applied_degrades_to_unsettled() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
        input(2, Part::Fallible, 7, 2),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Fallible, 8, 1),
        output(2, Part::Fallible, 8, 2),
    ];

    let tokens = unshielded_tokens(
        &[([7; 32], 0), ([7; 32], 1), ([7; 32], 2)],
        &[([8; 32], 1), ([8; 32], 2)],
    );
    let outcome = settle_events(
        &tx,
        &[tokens, tx_partial_success(HASH), extrinsic_success()],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, None), (2, None)])
    );
    assert!(outcome.applied_segments().is_empty());
    assert!(outcome.failed_segments().is_empty());
    assert_eq!(outcome.unsettled_segments(), vec![1, 2]);
}

#[test]
fn spent_and_created_lists_and_coin_keys_do_not_cross_match() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 1, 1),
        input(2, Part::Fallible, 3, 3),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Fallible, 2, 2),
        output(2, Part::Fallible, 4, 4),
    ];

    // Segment 2's coins appear in the right lists. Segment 1's coin keys only appear
    // in the opposite list or with a mismatched intent_hash / output_no.
    let tokens = unshielded_tokens(
        &[
            ([7; 32], 0),
            ([3; 32], 3),
            ([2; 32], 2),
            ([1; 32], 99),
            ([99; 32], 1),
        ],
        &[([4; 32], 4), ([1; 32], 1), ([2; 32], 99), ([99; 32], 2)],
    );
    let outcome = settle_events(
        &tx,
        &[tokens, tx_partial_success(HASH), extrinsic_success()],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(false)), (2, Some(true))])
    );
    assert_eq!(outcome.failed_segments(), vec![1]);
    assert_eq!(outcome.applied_segments(), vec![2]);
}

#[test]
fn coins_split_across_multiple_unshielded_tokens_events_settle_normally() {
    let mut tx = base_tx();
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
        input(2, Part::Fallible, 7, 2),
    ];
    tx.unshielded_outputs = vec![
        output(1, Part::Fallible, 8, 1),
        output(2, Part::Fallible, 8, 2),
    ];

    let outcome = settle_events(
        &tx,
        &[
            unshielded_tokens(&[([7; 32], 0), ([7; 32], 1)], &[]),
            unshielded_tokens(&[], &[([8; 32], 1)]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(true)), (2, Some(false))])
    );
    assert_eq!(outcome.applied_segments(), vec![1]);
    assert_eq!(outcome.failed_segments(), vec![2]);
}

#[test]
fn contract_call_events_do_not_override_failed_or_unsettled_segments() {
    let mut tx = base_tx();
    tx.contract_actions = vec![
        call(1, &[Part::Guaranteed, Part::Fallible], 10),
        call(2, &[Part::Fallible], 20),
    ];
    tx.unshielded_inputs = vec![
        input(1, Part::Guaranteed, 7, 0),
        input(1, Part::Fallible, 7, 1),
    ];

    let outcome = settle_events(
        &tx,
        &[
            contract_call_event(HASH, [10; 32]),
            contract_call_event(HASH, [20; 32]),
            unshielded_tokens(&[([7; 32], 0)], &[]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(false)), (2, None)])
    );
    assert_eq!(outcome.failed_segments(), vec![1]);
    assert_eq!(outcome.unsettled_segments(), vec![2]);
    assert!(outcome.applied_segments().is_empty());
}

#[test]
fn single_segment_with_contract_call_event_still_marks_failed() {
    let mut tx = base_tx();
    tx.contract_actions = vec![call(1, &[Part::Guaranteed, Part::Fallible], 10)];

    let outcome = settle_events(
        &tx,
        &[
            contract_call_event(HASH, [10; 32]),
            tx_partial_success(HASH),
            extrinsic_success(),
        ],
    );

    assert_eq!(outcome.status, Status::PartlyApplied);
    assert_eq!(
        outcome.fallible_segments,
        BTreeMap::from([(1, Some(false))])
    );
    assert_eq!(outcome.failed_segments(), vec![1]);
    assert_eq!(outcome.contract_actions, vec![Some(false)]);
}
