//! Constructed Ledger 9 transaction tests, built from the real Ledger 9
//! preprod transaction using the pinned Ledger 9 crates.

use std::time::Duration;

use midnight_base_crypto::fab::AlignedValue;
use midnight_base_crypto::signatures::SigningKey;
use midnight_coin_structure as coin_structure;
use midnight_decoding::{
    ActionKind, ContractAction, ContractEvent, ContractEvents, DEFAULT_MAX_TRANSACTION_SIZE,
    DEFAULT_MAX_TRANSCRIPT_OPS, EventType, LedgerVersion, Limits, MaintenanceChange,
    MaintenanceUpdate as ReadMaintenanceUpdate, Part, Transaction, read_transaction_with_limits,
};
use midnight_ledger_v9 as ledger;
use midnight_onchain_runtime as onchain_runtime;
use midnight_storage as storage;
use midnight_transient_crypto as transient_crypto;
use midnight_zswap as zswap;

use coin_structure::contract::ContractAddress;
use ledger::structure::{
    ContractOperationVersion, MaintenanceUpdate, SignatureVerifyingKey, SingleUpdate,
};
use onchain_runtime::ops::{Op, VersionedLogItem};
use onchain_runtime::state::{ContractState, StateValue};
use onchain_runtime::test_utilities::run_program;
use onchain_runtime::vm_value::{ValueStrength, VmValue};
use storage::DefaultDB;
use storage::arena::Sp;
use storage::storage::Array;

/// Signature type for Ledger 9 transactions (Schnorr or ECDSA).
type Signature = ledger::structure::Signature;

/// Ledger version expected from reading Ledger 9 transactions.
const LEDGER_VERSION: LedgerVersion = LedgerVersion::V9;

/// Segment of the real fixture's contract-calling intent.
const SEGMENT: u16 = 59864;

/// Number of contract calls made by that intent.
const CALLS: usize = 2;

/// Entry point of the first call in the fixture.
const ENTRY_POINT: &str = "submitNative";

/// Segment of the real fixture's Dust-spending intent.
const DUST_SEGMENT: u16 = 1;

/// Total item count in the real fixture: 2 intents, 2 calls, 1 Dust spend.
const REAL_ITEMS: usize = 5;

/// Dust fee offered by the real fixture's single Dust spend.
const REAL_FEE: u128 = 994745061203658;

/// Unreadable log count for an action with no unreadable logs.
const LOGS_OF_NONE: Option<u32> = Some(0);

/// Raw bytes of the real Ledger 9 preprod transaction.
fn real_bytes() -> Vec<u8> {
    crate::common::preprod_ledger_9_transaction()
}

/// Stand-in signing key for constructed unshielded coins and registrations.
fn key() -> SignatureVerifyingKey {
    SignatureVerifyingKey::Schnorr(SigningKey::from_bytes(&[1; 32]).unwrap().verifying_key())
}

/// Stand-in versioned verifier key for constructed maintenance updates.
fn dummy_verifier_key() -> ledger::structure::ContractOperationVersionedVerifierKey {
    use midnight_serialize::Deserializable;
    let vk = transient_crypto::proofs::VerifierKey::deserialize(&mut &[0u8][..], 0).unwrap();
    ledger::structure::ContractOperationVersionedVerifierKey::V4(vk)
}

/// Decodes `bytes` with the default typed Ledger 9 decoder and returns its
/// transaction hash.
fn decode_typed_hash(bytes: &[u8]) -> Result<[u8; 32], midnight_decoding::Error> {
    midnight_decoding::typed::v9::decode_transaction(bytes).map(|tx| tx.transaction_hash().0.0)
}

// Shared test body compiled once per ledger version.
#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

use shared::*;

#[test]
fn a_small_transaction_that_repeats_one_action_a_million_times_is_refused_quickly() {
    // 4,096 copies of the real first action in each of 256 intents: 1,048,576
    // actions in a few kilobytes via structural sharing.
    let actions = repeated(real_action(), 4096);
    let bytes = standard_bytes(with_intents(SEGMENT, 100..356, |intent| {
        intent.actions = actions.clone()
    }));
    assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());

    let (result, took) = timed_read(&bytes);

    assert!(
        refused(&result, TOO_MANY_ITEMS),
        "{:?}",
        result.map(|tx| tx.contract_actions.len())
    );
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

#[test]
fn a_ledger_9_maintenance_update_reports_ir_inserts_and_removals() {
    let maintain = MaintenanceUpdate {
        address: ContractAddress(hash(8)),
        updates: vec![
            SingleUpdate::IrRemove(b"old_ir".to_vec().into()),
            SingleUpdate::VerifierKeyInsert(b"vk_ep".to_vec().into(), dummy_verifier_key()),
            SingleUpdate::IrInsert(b"new_ir".to_vec().into(), vec![1u8, 2, 3].into()),
            SingleUpdate::IrInsert(vec![0xff, 0xfe].into(), vec![4u8].into()),
            SingleUpdate::IrRemove(b"bad\nname".to_vec().into()),
            SingleUpdate::IrInsert(b"second_ir".to_vec().into(), vec![5u8].into()),
        ]
        .into(),
        counter: 5,
        signatures: Array::new(),
    };

    let tx = read(with_intent(|intent| {
        intent.actions = Array::from(vec![Action::Maintain(maintain.clone())]);
    }))
    .unwrap();

    assert_eq!(
        tx.contract_actions,
        [ContractAction {
            segment: SEGMENT,
            parts: vec![Part::Fallible],
            kind: ActionKind::Maintain,
            contract: [8; 32],
            entry_point: None,
            unreadable_logs: LOGS_OF_NONE,
            initial_state: None,
            maintenance_update: Some(ReadMaintenanceUpdate {
                counter: 5,
                changes: vec![
                    MaintenanceChange::IrRemove {
                        entry_point: Some("old_ir".into()),
                    },
                    MaintenanceChange::VerifierKeyInsert {
                        entry_point: Some("vk_ep".into()),
                    },
                    MaintenanceChange::IrInsert {
                        entry_point: Some("new_ir".into()),
                    },
                    MaintenanceChange::IrInsert { entry_point: None },
                    MaintenanceChange::IrRemove { entry_point: None },
                    MaintenanceChange::IrInsert {
                        entry_point: Some("second_ir".into()),
                    },
                ],
            }),
        }]
    );
}

#[test]
fn a_ledger_9_maintenance_update_preserves_interleaved_ir_and_key_order() {
    let authority = || ContractState::<DefaultDB>::default().maintenance_authority;
    let maintain = MaintenanceUpdate {
        address: ContractAddress(hash(10)),
        updates: vec![
            SingleUpdate::VerifierKeyRemove(b"key_a".to_vec().into(), ContractOperationVersion::V3),
            SingleUpdate::IrRemove(b"ir_a".to_vec().into()),
            SingleUpdate::VerifierKeyInsert(b"key_b".to_vec().into(), dummy_verifier_key()),
            SingleUpdate::ReplaceAuthority(authority()),
            SingleUpdate::IrInsert(b"ir_b".to_vec().into(), vec![1u8, 2].into()),
            SingleUpdate::VerifierKeyRemove(b"key_c".to_vec().into(), ContractOperationVersion::V3),
            SingleUpdate::IrRemove(b"ir_c".to_vec().into()),
            SingleUpdate::ReplaceAuthority(authority()),
            SingleUpdate::IrInsert(b"ir_d".to_vec().into(), vec![3u8, 4].into()),
        ]
        .into(),
        counter: 8,
        signatures: Array::new(),
    };

    let tx = read(with_intent(|intent| {
        intent.actions = Array::from(vec![Action::Maintain(maintain.clone())]);
    }))
    .unwrap();

    assert_eq!(
        tx.contract_actions[0].maintenance_update,
        Some(ReadMaintenanceUpdate {
            counter: 8,
            changes: vec![
                MaintenanceChange::VerifierKeyRemove {
                    entry_point: Some("key_a".into()),
                },
                MaintenanceChange::IrRemove {
                    entry_point: Some("ir_a".into()),
                },
                MaintenanceChange::VerifierKeyInsert {
                    entry_point: Some("key_b".into()),
                },
                MaintenanceChange::ReplaceAuthority,
                MaintenanceChange::IrInsert {
                    entry_point: Some("ir_b".into()),
                },
                MaintenanceChange::VerifierKeyRemove {
                    entry_point: Some("key_c".into()),
                },
                MaintenanceChange::IrRemove {
                    entry_point: Some("ir_c".into()),
                },
                MaintenanceChange::ReplaceAuthority,
                MaintenanceChange::IrInsert {
                    entry_point: Some("ir_d".into()),
                },
            ],
        })
    );
}

#[test]
fn maintenance_ir_entry_point_names_repeated_past_the_size_cap_are_refused() {
    for (what, big_update) in [
        (
            "IrInsert",
            SingleUpdate::IrInsert(vec![b'i'; 1 << 20].into(), vec![1u8].into()),
        ),
        (
            "IrRemove",
            SingleUpdate::IrRemove(vec![b'r'; 1 << 20].into()),
        ),
    ] {
        let maintain = MaintenanceUpdate {
            address: ContractAddress(hash(8)),
            updates: repeated(big_update, 5),
            counter: 1,
            signatures: Array::new(),
        };

        let bytes = standard_bytes(with_intent(|intent| {
            intent.actions = Array::from(vec![Action::Maintain(maintain.clone())]);
        }));
        assert!(bytes.len() < DEFAULT_MAX_TRANSACTION_SIZE);

        let result = read_bytes(&bytes);

        assert!(
            refused(&result, "entry point names"),
            "{what}: {:?}",
            result.map(|_| ())
        );
    }
}

/// Builds a Ledger 9 log item array `[version, event_type, data]`.
fn log_item(version: u32, event_type: u8, data: Pushed) -> Pushed {
    StateValue::Array(vec![cell(version), cell(event_type), data].into())
}

/// Builds a version 1 `Misc` event named `name` with `payload`.
fn misc(name: &str, payload: &[u8]) -> Pushed {
    let mut data = name.as_bytes().to_vec();
    data.resize(32, 0);
    data.extend(payload);
    log_item(1, 10, cell(data))
}

/// Expected `ContractEvent` produced by `misc(name, payload)`.
fn misc_event(action: u32, part: Part, name: &str, payload: &[u8]) -> ContractEvent {
    let mut data = name.as_bytes().to_vec();
    data.resize(32, 0);
    data.extend(payload);

    ContractEvent {
        action,
        part,
        version: 1,
        event_type: EventType::Misc,
        data,
    }
}

/// Extracts read events or panics if events were not read.
fn events(tx: &Transaction) -> &[ContractEvent] {
    match &tx.contract_events {
        ContractEvents::Read(events) => events.as_slice(),
        other => panic!("expected events that were read, got {other:?}"),
    }
}

#[test]
fn constructed_events_come_in_the_order_the_chain_runs_them() {
    let first = call_running(
        Some([emit(misc("A1", &[1])), emit(misc("A2", &[2]))].concat()),
        Some(emit(misc("A3", &[3]))),
    );
    let second = call_running(Some(emit(misc("B1", &[4]))), Some(emit(misc("B2", &[5]))));

    let tx = read(with_intents(SEGMENT, [9, 4], |intent| {
        intent.actions = vec![first.clone(), second.clone()].into()
    }))
    .unwrap();

    use Part::{Fallible, Guaranteed};
    assert_eq!(
        events(&tx),
        [
            misc_event(0, Guaranteed, "A1", &[1]),
            misc_event(0, Guaranteed, "A2", &[2]),
            misc_event(1, Guaranteed, "B1", &[4]),
            misc_event(2, Guaranteed, "A1", &[1]),
            misc_event(2, Guaranteed, "A2", &[2]),
            misc_event(3, Guaranteed, "B1", &[4]),
            misc_event(0, Fallible, "A3", &[3]),
            misc_event(1, Fallible, "B2", &[5]),
            misc_event(2, Fallible, "A3", &[3]),
            misc_event(3, Fallible, "B2", &[5]),
        ]
    );
    let segments: Vec<_> = tx.contract_actions.iter().map(|a| a.segment).collect();
    assert_eq!(segments, [4, 4, 9, 9]);
    assert_eq!(tx.unreadable_logs(), Some(0));
}

#[test]
fn an_event_of_another_type_than_misc_is_given_its_data_as_it_is() {
    let mut data = vec![1u8];
    data.extend([0xaa; 32]);
    data.extend([0x00; 32]);
    data.extend([0xbb; 32]);
    data.extend(&1000u128.to_le_bytes()[..2]);

    let tx = read(with_calls(vec![call_running(
        Some(emit(log_item(1, 4, cell(data.clone())))),
        None,
    )]))
    .unwrap();

    let event = &events(&tx)[0];
    assert_eq!(event.event_type, EventType::UnshieldedSpend);
    assert_eq!(event.version, 1);
    assert_eq!(event.data, data);
    assert_eq!(event.name(), None);
}

#[test]
fn a_logged_value_is_read_as_the_ledger_reads_it() {
    let calls = vec![
        // Not a log item: wrapped as Misc version 0.
        cell(vec![7u8, 8]),
        // Unknown event type discriminant: wrapped as Misc version 0 array (not bytes).
        log_item(1, 11, cell(vec![1u8])),
        // Version overflowing u32: same.
        StateValue::Array(vec![cell(1u64 << 40), cell(10u8), cell(vec![1u8])].into()),
        // Data is an array rather than a single cell of bytes.
        log_item(1, 8, StateValue::Array(vec![cell(1u8)].into())),
        // Valid item with version 2.
        log_item(2, 9, cell(vec![3u8])),
    ]
    .into_iter()
    .map(|value| call_running(Some(emit(value)), None))
    .collect();

    let tx = read(with_calls(calls)).unwrap();

    let read_out: Vec<_> = events(&tx)
        .iter()
        .map(|event| {
            (
                event.action,
                event.event_type,
                event.version,
                event.data.clone(),
            )
        })
        .collect();
    assert_eq!(
        read_out,
        [
            (0, EventType::Misc, 0, vec![7, 8]),
            (4, EventType::Unpaused, 2, vec![3]),
        ]
    );

    let counted: Vec<_> = tx
        .contract_actions
        .iter()
        .map(|a| a.unreadable_logs)
        .collect();
    assert_eq!(counted, [Some(0), Some(1), Some(1), Some(1), Some(0)]);
    assert_eq!(tx.unreadable_logs(), Some(3));
}

#[test]
fn a_logged_value_the_ledger_keeps_no_event_for_gives_none() {
    let cells: Vec<_> = (0..16u8).map(|byte| cell(vec![byte + 1; 64])).collect();
    let wide = StateValue::Array(cells.into());

    let tx = read(with_calls(vec![
        call_running(Some(emit(log_item(1, 10, cell(vec![1u8; 2000])))), None),
        call_running(Some(emit(wide)), None),
    ]))
    .unwrap();

    assert_eq!(tx.contract_events, ContractEvents::Read(vec![]));
    assert_eq!(tx.unreadable_logs(), Some(0));
}

/// Builds a call named `name` whose transcript logs one byte `logs` times.
fn logging_call(name: &[u8], logs: usize) -> Action {
    let program: Vec<_> = (0..logs).flat_map(|_| emit(cell(vec![1u8]))).collect();

    match call_running(Some(program), None) {
        Action::Call(call) => {
            let mut call = (*call).clone();
            call.entry_point = name.to_vec().into();
            Action::Call(Sp::new(call))
        }
        other => panic!("expected a call, got {other:?}"),
    }
}

#[test]
fn many_events_of_a_call_name_its_entry_point_through_the_call() {
    let name = vec![b'e'; 1024];

    let (result, took) = timed_read(&standard_bytes(with_calls(vec![logging_call(&name, 2000)])));
    let tx = result.unwrap();

    assert_eq!(events(&tx).len(), 2000);
    assert!(
        events(&tx)
            .iter()
            .all(|event| event.action == 0 && event.data == [1])
    );
    let entry_point = tx.contract_actions[0].entry_point.as_deref();
    assert_eq!(entry_point.map(str::as_bytes), Some(&name[..]));
    assert!(took < Duration::from_secs(10), "took {took:?}");
}

#[test]
fn a_long_entry_point_name_logged_many_times_leaves_the_transaction_without_its_events() {
    let name = vec![b'e'; 3 << 20];
    let bytes = standard_bytes(with_calls(vec![logging_call(&name, 20_000)]));
    assert!(bytes.len() < 4 << 20, "{} bytes", bytes.len());

    let (result, took) = timed_read(&bytes);
    let tx = result.unwrap();

    assert_events_refused(
        &tx,
        "its events name entry points of more than 4194304 bytes",
    );
    let entry_point = tx.contract_actions[0].entry_point.as_deref();
    assert_eq!(entry_point.map(str::as_bytes), Some(&name[..]));
    assert!(took < Duration::from_secs(10), "took {took:?}");
}

#[test]
fn transcripts_past_the_operation_budget_leave_the_transaction_without_its_events() {
    let program = vec![Op::Noop { n: 0 }; DEFAULT_MAX_TRANSCRIPT_OPS / 256];
    let calls = repeated(call_running(Some(program), None), 257);
    let bytes = standard_bytes(with_intent(|intent| intent.actions = calls.clone()));
    assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());

    let (result, took) = timed_read(&bytes);
    let tx = result.unwrap();

    assert_events_refused(&tx, "operations, more than the 1048576 operation limit");
    assert_eq!(tx.contract_actions.len(), 257);
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

#[test]
fn caller_can_configure_max_transcript_ops_limit() {
    let program = [vec![Op::Noop { n: 0 }; 10], emit(misc("Ok", &[1]))].concat();
    let tx_bytes = standard_bytes(with_calls(vec![call_running(Some(program), None)]));

    // 12 operations exceed a limit of 11.
    let mut limits = Limits::default();
    limits.max_transcript_ops = 11;
    let refused_tx = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_events_refused(&refused_tx, "11 operation limit");

    // 12 operations fit a limit of 12.
    let mut limits = Limits::default();
    limits.max_transcript_ops = 12;
    let accepted_tx = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_eq!(
        events(&accepted_tx),
        [misc_event(0, Part::Guaranteed, "Ok", &[1])]
    );
}

#[test]
fn one_event_logged_past_the_byte_budget_leaves_the_transaction_without_its_events() {
    let tx = read_bytes(&logging_many_times(misc("Big", &[0xee; 868]))).unwrap();

    assert_events_refused(&tx, LOGGED_TOO_MUCH);
}

#[test]
fn a_value_the_ledger_keeps_no_event_for_logged_past_the_byte_budget_leaves_no_events() {
    let tx = read_bytes(&logging_many_times(log_item(1, 10, cell(vec![0xee; 2000])))).unwrap();

    assert_events_refused(&tx, LOGGED_TOO_MUCH);
}

#[test]
fn caller_can_configure_max_logged_bytes_limit() {
    let tx_bytes = standard_bytes(with_calls(vec![call_running(
        Some(emit(misc("Medium", &[0xaa; 200]))),
        None,
    )]));

    let mut limits = Limits::default();
    limits.max_logged_bytes = 100;
    let refused_tx = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_events_refused(&refused_tx, "100-byte limit");

    let mut limits = Limits::default();
    limits.max_logged_bytes = 10_000;
    let accepted_tx = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_eq!(
        events(&accepted_tx),
        [misc_event(0, Part::Guaranteed, "Medium", &[0xaa; 200])]
    );
}

/// Asserts that `tx`'s events were refused with a reason containing `why`
/// (and not mentioning Oura), while leaving unreadable log counts `None`.
fn assert_events_refused(tx: &Transaction, why: &str) {
    match &tx.contract_events {
        ContractEvents::Refused(reason) => {
            assert!(
                !reason.to_lowercase().contains("oura"),
                "refusal reason named Oura: {reason}"
            );
            assert!(reason.contains(why), "expected `{why}` in `{reason}`");
        }
        other => panic!("expected ContractEvents::Refused, got {other:?}"),
    }
    assert_eq!(tx.contract_events.events(), []);
    assert_eq!(tx.unreadable_logs(), None);
    assert!(
        tx.contract_actions
            .iter()
            .all(|a| a.unreadable_logs.is_none())
    );
}

/// Builds a transaction of ten calls that each log `value` 512 times.
fn logging_many_times(value: Pushed) -> Vec<u8> {
    let program: Vec<_> = (0..512).flat_map(|_| emit(value.clone())).collect();

    let bytes = standard_bytes(with_calls(vec![call_running(Some(program), None); 10]));
    assert!(bytes.len() < 1 << 20, "{} bytes", bytes.len());

    bytes
}

const LOGGED_TOO_MUCH: &str = "log take more than the 4194304-byte limit";

/// Extracts raw bytes from a single-atom cell value.
fn cell_bytes(data: &StateValue<DefaultDB>) -> Option<Vec<u8>> {
    match data {
        StateValue::Cell(cell) => match cell.value.0.as_slice() {
            [atom] => Some(atom.0.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// Formats VM-logged items as `(version, event_type_debug, cell_bytes)`.
fn vm_logged(items: &[VersionedLogItem<DefaultDB>]) -> Vec<(u32, String, Option<Vec<u8>>)> {
    items
        .iter()
        .map(|item| {
            (
                item.version,
                format!("{:?}", item.event_type),
                cell_bytes(&item.data),
            )
        })
        .collect()
}

/// Formats read events in the same representation as `vm_logged`.
fn read_logged(events: &[ContractEvent]) -> Vec<(u32, String, Option<Vec<u8>>)> {
    events
        .iter()
        .map(|event| {
            (
                event.version,
                format!("{:?}", event.event_type),
                Some(event.data.clone()),
            )
        })
        .collect()
}

#[test]
fn a_logged_value_is_read_as_the_ledger_s_own_vm_logs_it() {
    let wide: Vec<_> = (0..16u8).map(|byte| cell(vec![byte + 1; 64])).collect();
    let values = [
        misc("Named", &[1, 2, 3]),
        log_item(1, 4, cell(vec![1u8; 40])),
        log_item(1, 8, cell(Vec::<u8>::new())),
        cell(vec![7u8, 8]),
        log_item(1, 11, cell(vec![1u8])),
        StateValue::Array(vec![cell(1u64 << 40), cell(10u8), cell(vec![1u8])].into()),
        StateValue::Array(vec![cell(1u32), cell(10u8)].into()),
        log_item(1, 8, StateValue::Array(vec![cell(1u8)].into())),
        log_item(2, 9, cell(vec![3u8])),
        log_item(1, 10, cell(vec![1u8; 2000])),
        StateValue::Array(wide.into()),
    ];

    for value in values {
        let (_, logged): (_, Vec<VersionedLogItem<DefaultDB>>) =
            run_program(&[], &emit(value.clone())).unwrap();
        let logged = vm_logged(&logged);

        let tx = read(with_calls(vec![call_running(Some(emit(value)), None)])).unwrap();

        let given: Vec<_> = logged
            .iter()
            .filter(|item| item.2.is_some())
            .cloned()
            .collect();
        assert_eq!(read_logged(events(&tx)), given);
        assert_eq!(
            tx.unreadable_logs(),
            Some((logged.len() - given.len()) as u32)
        );
    }
}

#[test]
fn all_eleven_event_types_match_what_the_ledger_s_own_vm_logs() {
    let program: Vec<_> = (0u8..=10)
        .flat_map(|kind| emit(log_item(1, kind, cell(vec![kind + 1]))))
        .collect();

    let (_, logged): (_, Vec<VersionedLogItem<DefaultDB>>) = run_program(&[], &program).unwrap();
    let expected = vm_logged(&logged);

    let tx = read(with_calls(vec![call_running(Some(program), None)])).unwrap();
    let read_events = events(&tx);

    assert_eq!(expected.len(), 11);
    assert_eq!(read_logged(read_events), expected);
    assert_eq!(tx.unreadable_logs(), Some(0));

    let types: Vec<_> = read_events.iter().map(|event| event.event_type).collect();
    assert_eq!(
        types,
        [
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
        ]
    );
}

#[test]
fn the_real_event_is_what_the_ledger_s_own_vm_logs_running_the_real_transcript() {
    let call = match real_intent().actions.iter_deref().nth(1).unwrap().clone() {
        Action::Call(call) => call,
        other => panic!("expected a call, got {other:?}"),
    };
    let program = Vec::from(&call.guaranteed_transcript.as_ref().unwrap().program);

    let (_, logged): (_, Vec<VersionedLogItem<DefaultDB>>) = run_program(&[], &program).unwrap();
    let expected = vm_logged(&logged);

    let tx = read_bytes(&real_bytes()).unwrap();

    assert_eq!(expected.len(), 1);
    assert_eq!(read_logged(events(&tx)), expected);
}

/// Builds a strong VM stack value wrapping a cell.
fn on_stack(value: impl Into<AlignedValue>) -> VmValue<DefaultDB> {
    VmValue::new(
        ValueStrength::Strong,
        StateValue::Cell(Sp::new(value.into())),
    )
}

#[test]
fn an_event_is_read_only_when_the_vm_logs_it_on_every_path() {
    use Op::{Branch, Jmp, Log, Noop};

    let pushed = |name: &str| push(misc(name, &[]));
    let noop = || Noop { n: 0 };

    let cases: Vec<(&str, Vec<Operation>, Vec<&str>, u32)> = vec![
        ("no branch", vec![pushed("A"), Log], vec!["A"], 0),
        (
            "a branch that may skip the push and the log",
            vec![Branch { skip: 2 }, pushed("A"), Log],
            vec![],
            1,
        ),
        (
            "a branch that may skip the push only",
            vec![Branch { skip: 1 }, pushed("A"), Log],
            vec![],
            1,
        ),
        (
            "a branch that skips nothing",
            vec![Branch { skip: 0 }, pushed("A"), Log],
            vec!["A"],
            0,
        ),
        (
            "a branch that lands on the push",
            vec![Branch { skip: 1 }, noop(), pushed("A"), Log],
            vec!["A"],
            0,
        ),
        (
            "a branch after the log",
            vec![pushed("A"), Log, Branch { skip: 1 }, noop()],
            vec!["A"],
            0,
        ),
        (
            "a branch between two events",
            vec![pushed("A"), Log, Branch { skip: 2 }, pushed("B"), Log],
            vec!["A"],
            1,
        ),
        (
            "a branch that reaches past the first of two events",
            vec![Branch { skip: 2 }, pushed("A"), Log, pushed("B"), Log],
            vec!["B"],
            1,
        ),
        (
            "a jmp over the first of two events",
            vec![Jmp { skip: 2 }, pushed("A"), Log, pushed("B"), Log],
            vec!["B"],
            1,
        ),
        (
            "two branches, the first reaching further than the second",
            vec![
                Branch { skip: 4 },
                Branch { skip: 1 },
                pushed("A"),
                Log,
                pushed("B"),
                Log,
                pushed("C"),
                Log,
            ],
            vec!["C"],
            2,
        ),
        (
            "two branches, the second reaching further than the first",
            vec![
                Branch { skip: 1 },
                Branch { skip: 2 },
                pushed("A"),
                Log,
                pushed("B"),
                Log,
            ],
            vec!["B"],
            1,
        ),
    ];

    let calls = cases
        .iter()
        .map(|(_, program, ..)| call_running(Some(program.clone()), None))
        .collect();
    let tx = read(with_calls(calls)).unwrap();

    for (at, (case, program, names, counted)) in cases.iter().enumerate() {
        let read_out: Vec<_> = events(&tx)
            .iter()
            .filter(|event| event.action == at as u32)
            .cloned()
            .collect();

        let branches = program
            .iter()
            .filter(|op| matches!(op, Branch { .. }))
            .count();
        let paths: Vec<_> = (0..1u32 << branches)
            .map(|taken| {
                let mut stack = vec![on_stack(vec![0xf1u8])];
                stack.extend(
                    (0..branches)
                        .rev()
                        .map(|branch| on_stack(taken >> branch & 1 == 1)),
                );

                let (_, logged): (_, Vec<VersionedLogItem<DefaultDB>>) =
                    run_program(&stack, program).unwrap_or_else(|error| {
                        panic!("{case}: the VM failed on path {taken:b}: {error:?}")
                    });
                vm_logged(&logged)
            })
            .collect();

        for (taken, logged) in paths.iter().enumerate() {
            let mut rest = logged.iter();
            for event in read_logged(&read_out) {
                assert!(
                    rest.any(|item| *item == event),
                    "{case}: {event:?} is not logged on path {taken:b}: {logged:?}"
                );
            }
        }

        let count = tx.contract_actions[at].unreadable_logs;
        if paths.iter().any(|logged| *logged != paths[0]) {
            assert!(
                count > Some(0),
                "{case}: the paths differ, and nothing is counted"
            );
        }

        let read_names: Vec<_> = read_out.iter().filter_map(|event| event.name()).collect();
        assert_eq!(&read_names, names, "{case}");
        assert_eq!(count, Some(*counted), "{case}");
    }
}
