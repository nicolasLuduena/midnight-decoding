#![cfg(feature = "block")]

use midnight_decoding::block::outcome::{
    EXTRINSIC_FAILED, EXTRINSIC_SUCCESS, SystemStatus, settle_system,
};
use midnight_decoding::block::{
    Event, MIDNIGHT_PALLET, MIDNIGHT_SYSTEM_PALLET, Phase, SYSTEM_PALLET,
};
use serde_json::{Value as Json, json};

fn event(pallet: &str, name: &str, fields: Json) -> Event {
    Event {
        phase: Phase::ApplyExtrinsic(2),
        pallet: pallet.into(),
        name: name.into(),
        fields: fields.as_object().unwrap().clone(),
        topics: vec![],
    }
}

fn dispatch_info() -> Json {
    json!({
        "class": "Normal",
        "pays_fee": "Yes",
        "weight": { "proof_size": "0", "ref_time": "1" },
    })
}

fn extrinsic_success() -> Event {
    event(
        SYSTEM_PALLET,
        EXTRINSIC_SUCCESS,
        json!({ "dispatch_info": dispatch_info() }),
    )
}

fn extrinsic_failed() -> Event {
    event(
        SYSTEM_PALLET,
        EXTRINSIC_FAILED,
        json!({
            "dispatch_error": { "Module": { "index": 6, "error": "01000000" } },
            "dispatch_info": dispatch_info(),
        }),
    )
}

fn midnight_system_event(name: &str) -> Event {
    event(MIDNIGHT_SYSTEM_PALLET, name, json!({ "0": {} }))
}

fn settle_slice(events: &[Event]) -> SystemStatus {
    let refs: Vec<&Event> = events.iter().collect();
    settle_system(Ok(&refs))
}

fn assert_unknown(status: SystemStatus, context: &str) {
    match status {
        SystemStatus::Unknown(reason) => {
            assert!(!reason.is_empty(), "{context}: expected non-empty reason");
        }
        other => panic!("{context}: expected SystemStatus::Unknown, got {other:?}"),
    }
}

#[test]
fn system_status_and_settle_system_match_public_signature_and_derives() {
    fn assert_traits<T: std::fmt::Debug + Clone + PartialEq + Eq>() {}
    assert_traits::<SystemStatus>();

    let f: fn(Result<&[&Event], &str>) -> SystemStatus = settle_system;
    let applied = SystemStatus::Applied;
    let failed = SystemStatus::Failed;
    let unknown = SystemStatus::Unknown("reason".into());

    assert_eq!(applied.clone(), SystemStatus::Applied);
    assert_eq!(failed.clone(), SystemStatus::Failed);
    assert_eq!(unknown.clone(), SystemStatus::Unknown("reason".into()));
    assert_ne!(applied, failed);
    assert_ne!(failed, unknown);
    assert!(!format!("{applied:?}{failed:?}{unknown:?}").is_empty());

    let ok = [extrinsic_success()];
    let refs: Vec<&Event> = ok.iter().collect();
    assert_eq!(f(Ok(&refs)), SystemStatus::Applied);
}

#[test]
fn single_extrinsic_success_settles_as_applied() {
    assert_eq!(settle_slice(&[extrinsic_success()]), SystemStatus::Applied);
}

#[test]
fn extrinsic_success_with_midnight_system_and_other_events_settles_as_applied() {
    let before = [
        midnight_system_event("SystemTransactionApplied"),
        event("Balances", "Deposit", json!({ "amount": "100" })),
        extrinsic_success(),
    ];
    assert_eq!(settle_slice(&before), SystemStatus::Applied);

    let after = [
        extrinsic_success(),
        midnight_system_event("SystemTransactionApplied"),
    ];
    assert_eq!(settle_slice(&after), SystemStatus::Applied);
}

#[test]
fn single_extrinsic_failed_settles_as_failed() {
    assert_eq!(settle_slice(&[extrinsic_failed()]), SystemStatus::Failed);
}

#[test]
fn extrinsic_failed_with_non_midnight_system_events_settles_as_failed() {
    let events = [
        event("TransactionPayment", "TransactionFeePaid", json!({})),
        event("Balances", "Withdraw", json!({ "amount": "5" })),
        extrinsic_failed(),
    ];
    assert_eq!(settle_slice(&events), SystemStatus::Failed);
}

#[test]
fn extrinsic_failed_with_midnight_system_event_is_contradictory_unknown() {
    let cases = [
        (
            "MidnightSystem event before ExtrinsicFailed",
            vec![
                midnight_system_event("SystemTransactionApplied"),
                extrinsic_failed(),
            ],
        ),
        (
            "MidnightSystem event after ExtrinsicFailed",
            vec![
                extrinsic_failed(),
                midnight_system_event("SystemTransactionApplied"),
            ],
        ),
        (
            "multiple MidnightSystem events with ExtrinsicFailed",
            vec![
                midnight_system_event("First"),
                midnight_system_event("Second"),
                extrinsic_failed(),
            ],
        ),
    ];

    for (label, events) in cases {
        assert_unknown(settle_slice(&events), label);
    }
}

#[test]
fn missing_system_outcome_events_settle_as_unknown() {
    let cases = [
        ("no events", vec![]),
        (
            "only MidnightSystem event",
            vec![midnight_system_event("SystemTransactionApplied")],
        ),
        (
            "unrelated System event",
            vec![event(SYSTEM_PALLET, "Remarked", json!({}))],
        ),
    ];

    for (label, events) in cases {
        assert_unknown(settle_slice(&events), label);
    }
}

#[test]
fn duplicate_or_conflicting_system_events_settle_as_unknown() {
    let cases = [
        (
            "duplicate ExtrinsicSuccess",
            vec![extrinsic_success(), extrinsic_success()],
        ),
        (
            "duplicate ExtrinsicFailed",
            vec![extrinsic_failed(), extrinsic_failed()],
        ),
        (
            "ExtrinsicSuccess then ExtrinsicFailed",
            vec![extrinsic_success(), extrinsic_failed()],
        ),
        (
            "ExtrinsicFailed then ExtrinsicSuccess",
            vec![extrinsic_failed(), extrinsic_success()],
        ),
        (
            "two successes and one failure",
            vec![extrinsic_success(), extrinsic_success(), extrinsic_failed()],
        ),
        (
            "one success and two failures",
            vec![extrinsic_success(), extrinsic_failed(), extrinsic_failed()],
        ),
    ];

    for (label, events) in cases {
        assert_unknown(settle_slice(&events), label);
    }
}

#[test]
fn err_reason_is_passed_through_verbatim_to_unknown() {
    for reason in [
        "the block's events are unreadable",
        "",
        "rpc timeout (block #42)",
    ] {
        assert_eq!(
            settle_system(Err(reason)),
            SystemStatus::Unknown(reason.to_string()),
            "reason: {reason:?}"
        );
    }
}

#[test]
fn spoofed_event_names_on_other_pallets_do_not_count_as_system_events() {
    assert_unknown(
        settle_slice(&[event("Other", EXTRINSIC_SUCCESS, json!({}))]),
        "Other.ExtrinsicSuccess alone",
    );
    assert_unknown(
        settle_slice(&[event(MIDNIGHT_SYSTEM_PALLET, EXTRINSIC_SUCCESS, json!({}))]),
        "MidnightSystem.ExtrinsicSuccess alone",
    );
    assert_unknown(
        settle_slice(&[event(MIDNIGHT_PALLET, EXTRINSIC_FAILED, json!({}))]),
        "Midnight.ExtrinsicFailed alone",
    );

    // Non-System events carrying those names must not conflict with real System events.
    assert_eq!(
        settle_slice(&[
            event("Other", EXTRINSIC_FAILED, json!({})),
            extrinsic_success(),
        ]),
        SystemStatus::Applied
    );
    assert_eq!(
        settle_slice(&[
            event("Other", EXTRINSIC_SUCCESS, json!({})),
            extrinsic_failed(),
        ]),
        SystemStatus::Failed
    );
}
