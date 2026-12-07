//! Constructed-transaction tests shared across compatible ledger versions.
//!
//! Included via `#[path = "shared.rs"]` by each version module (`v8` and
//! `v9`), which supplies crate aliases (`coin_structure`, `ledger`,
//! `onchain_runtime`, `storage`, `transient_crypto`, `zswap`), `Signature`,
//! `key`, `real_bytes`, and the constants describing its real fixture.

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use midnight_base_crypto::fab::AlignedValue;
use midnight_base_crypto::hash::HashOutput;
use midnight_base_crypto::time::Timestamp;
use midnight_decoding::{
    ActionKind, Claim, ClaimKind, ContractAction, DEFAULT_MAX_INTENT_HASH_BYTES, DEFAULT_MAX_ITEMS,
    DEFAULT_MAX_TRANSACTION_SIZE, DustActions as ReadDustActions,
    DustRegistration as ReadDustRegistration, DustSpend as ReadDustSpend, Error,
    Intent as ReadIntent, Limits, MaintenanceChange, MaintenanceUpdate as ReadMaintenanceUpdate,
    Part, ShieldedDelta, ShieldedInput, ShieldedOffer, ShieldedOutput, ShieldedTransient,
    Transaction, TransactionIdentifier, TransactionKind, UnshieldedInput, UnshieldedOutput,
    read_transaction, read_transaction_with_limits,
};
use midnight_serialize::{Serializable, tagged_deserialize, tagged_serialize};

use super::coin_structure::coin::{
    Commitment, Nonce, Nullifier, ShieldedTokenType, UnshieldedTokenType, UserAddress,
};
use super::coin_structure::contract::ContractAddress;
use super::ledger::dust::{
    DustActions, DustCommitment, DustNullifier, DustPublicKey, DustRegistration,
};
use super::ledger::semantics::{TransactionContext, TransactionResult};
use super::ledger::structure::{
    ClaimKind as LedgerClaimKind, ClaimRewardsTransaction, ContractAction as LedgerAction,
    ContractCall, ContractDeploy, ContractOperationVersion, Intent, IntentHash, LedgerState,
    MaintenanceUpdate, ProofMarker, SingleUpdate, StandardTransaction,
    Transaction as LedgerTransaction, UnshieldedOffer, UtxoOutput, UtxoSpend,
};
use super::ledger::verify::WellFormedStrictness;
use super::onchain_runtime::context::BlockContext;
use super::onchain_runtime::ops::Op;
use super::onchain_runtime::result_mode::ResultModeVerify;
use super::onchain_runtime::state::{AlignedValueChecked, ChargedState, ContractState, StateValue};
use super::onchain_runtime::transcript::Transcript;
use super::storage::arena::Sp;
use super::storage::storage::{Array, HashMap};
use super::storage::{DefaultDB, Storable};
use super::transient_crypto::commitment::{Pedersen, PedersenRandomness, PureGeneratorPedersen};
use super::transient_crypto::curve::Fr;
use super::transient_crypto::merkle_tree::MerkleTreeDigest;
use super::transient_crypto::proofs::Proof;
use super::zswap::{CoinCiphertext, Delta, Input, Offer as ShieldedCoins, Output, Transient};

use super::{
    CALLS, DUST_SEGMENT, ENTRY_POINT, LEDGER_VERSION, LOGS_OF_NONE, REAL_FEE, REAL_ITEMS, SEGMENT,
    Signature, dummy_verifier_key, key, real_bytes,
};

pub type Full = LedgerTransaction<Signature, ProofMarker, PureGeneratorPedersen, DefaultDB>;
pub type Standard = StandardTransaction<Signature, ProofMarker, PureGeneratorPedersen, DefaultDB>;
pub type LedgerIntent = Intent<Signature, ProofMarker, PureGeneratorPedersen, DefaultDB>;
pub type Action = LedgerAction<ProofMarker, DefaultDB>;
pub type LedgerDustActions = DustActions<Signature, ProofMarker, DefaultDB>;
pub type ReadResult = Result<Transaction, Error>;

/// Deserializes the real fixture transaction into upstream types.
pub fn real() -> Standard {
    match tagged_deserialize::<Full>(&mut &real_bytes()[..]).unwrap() {
        LedgerTransaction::Standard(standard) => standard,
        other => panic!("expected a standard transaction, got {other:?}"),
    }
}

/// Returns a clone of the real transaction's intent at `segment`.
pub fn intent_at(segment: u16) -> LedgerIntent {
    (*real().intents.get(&segment).unwrap()).clone()
}

/// Returns a clone of the real transaction's contract-calling intent.
pub fn real_intent() -> LedgerIntent {
    intent_at(SEGMENT)
}

/// Returns a clone of the real transaction's first contract action.
pub fn real_action() -> Action {
    real_intent().actions.iter_deref().next().unwrap().clone()
}

/// Returns a clone of the real transaction's first contract call.
pub fn real_call() -> ContractCall<ProofMarker, DefaultDB> {
    match real_action() {
        LedgerAction::Call(call) => (*call).clone(),
        other => panic!("expected a call, got {other:?}"),
    }
}

/// Serializes `transaction` using the upstream tagged serializer.
pub fn bytes(transaction: &Full) -> Vec<u8> {
    let mut out = vec![];
    tagged_serialize(transaction, &mut out).unwrap();
    out
}

/// Serializes `standard` using the upstream tagged serializer.
pub fn standard_bytes(standard: Standard) -> Vec<u8> {
    bytes(&LedgerTransaction::Standard(standard))
}

/// Reads `bytes` through the public `read_transaction` entry point.
pub fn read_bytes(bytes: &[u8]) -> ReadResult {
    read_transaction(bytes)
}

/// Serializes `standard` and reads it back through `read_transaction`.
pub fn read(standard: Standard) -> ReadResult {
    read_bytes(&standard_bytes(standard))
}

/// Reads `bytes` and returns both the result and elapsed wall time.
pub fn timed_read(bytes: &[u8]) -> (ReadResult, Duration) {
    let start = Instant::now();
    let result = read_bytes(bytes);
    (result, start.elapsed())
}

/// Checks whether `result` is `Err(Error::LimitExceeded(_))` whose message
/// contains `why`, is not retryable, and never mentions Oura.
pub fn refused(result: &ReadResult, why: &str) -> bool {
    match result {
        Err(err @ Error::LimitExceeded(reason)) => {
            assert!(!err.is_retryable(), "{err:?}");
            assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
            reason.contains(why)
        }
        _ => false,
    }
}

/// Checks whether `result` is `Err(Error::Malformed(_))` whose message
/// contains `why`, is not retryable, and never mentions Oura.
pub fn malformed(result: &ReadResult, why: &str) -> bool {
    match result {
        Err(err @ Error::Malformed(reason)) => {
            assert!(!err.is_retryable(), "{err:?}");
            assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
            reason.contains(why)
        }
        _ => false,
    }
}

/// Substring expected when a transaction exceeds the default item limit.
pub const TOO_MANY_ITEMS: &str = "more than 10000 intents";

/// Builds a ledger array of `count` shared copies of `item`.
pub fn repeated<T: Storable<DefaultDB>>(item: T, count: usize) -> Array<T, DefaultDB> {
    (0..count).fold(Array::new(), |array, _| array.push(item.clone()))
}

/// Clones the real transaction, mutates the intent at `from` with `change`,
/// and installs it under each segment in `segments`.
pub fn with_intents(
    from: u16,
    segments: impl IntoIterator<Item = u16>,
    change: impl Fn(&mut LedgerIntent),
) -> Standard {
    let mut standard = real();
    let mut intent = intent_at(from);
    change(&mut intent);

    standard.intents = standard.intents.remove(&from);
    for segment in segments {
        standard.intents = standard.intents.insert(segment, intent.clone());
    }

    standard
}

/// Clones the real transaction and mutates its contract-calling intent.
pub fn with_intent(change: impl Fn(&mut LedgerIntent)) -> Standard {
    with_intents(SEGMENT, [SEGMENT], change)
}

/// Clones the real transaction, mutates the Dust actions of its Dust intent,
/// and installs that intent under each segment in `segments`.
pub fn with_dust_intents(
    segments: impl IntoIterator<Item = u16>,
    change: impl Fn(&mut LedgerDustActions),
) -> Standard {
    with_intents(DUST_SEGMENT, segments, |intent| {
        let mut dust = (**intent.dust_actions.as_ref().unwrap()).clone();
        change(&mut dust);
        intent.dust_actions = Some(Sp::new(dust));
    })
}

/// Clones the real transaction and mutates its Dust actions.
pub fn with_dust(change: impl Fn(&mut LedgerDustActions)) -> Standard {
    with_dust_intents([DUST_SEGMENT], change)
}

pub fn hash(byte: u8) -> HashOutput {
    HashOutput([byte; 32])
}

/// Returns the user address derived from `key()`.
pub fn key_address() -> [u8; 32] {
    UserAddress::from(key()).0.0
}

pub fn spend(value: u128, output_no: u32) -> UtxoSpend {
    UtxoSpend {
        value,
        owner: key(),
        type_: UnshieldedTokenType(hash(2)),
        intent_hash: IntentHash(hash(3)),
        output_no,
    }
}

pub fn output(value: u128, owner: u8) -> UtxoOutput {
    UtxoOutput {
        value,
        owner: UserAddress(hash(owner)),
        type_: UnshieldedTokenType(hash(2)),
    }
}

pub fn unshielded(
    inputs: Array<UtxoSpend, DefaultDB>,
    outputs: Array<UtxoOutput, DefaultDB>,
) -> Option<Sp<UnshieldedOffer<Signature, DefaultDB>, DefaultDB>> {
    Some(Sp::new(UnshieldedOffer {
        inputs,
        outputs,
        signatures: Array::new(),
    }))
}

/// A valid Pedersen commitment borrowed from the real fixture intent.
pub fn commitment() -> Pedersen {
    real_intent().binding_commitment.commitment
}

pub fn proof() -> Arc<Proof> {
    Arc::new(Proof(vec![0xab; 8]))
}

pub fn shielded_input(byte: u8) -> Input<Proof, DefaultDB> {
    Input {
        nullifier: Nullifier(hash(byte)),
        value_commitment: commitment(),
        contract_address: None,
        merkle_tree_root: MerkleTreeDigest(Fr::from(7u64)),
        proof: proof(),
    }
}

pub fn shielded_output(byte: u8) -> Output<Proof, DefaultDB> {
    Output {
        coin_com: Commitment(hash(byte)),
        value_commitment: commitment(),
        contract_address: None,
        ciphertext: None,
        proof: proof(),
    }
}

pub fn shielded_transient(byte: u8) -> Transient<Proof, DefaultDB> {
    Transient {
        nullifier: Nullifier(hash(byte)),
        coin_com: Commitment(hash(byte)),
        value_commitment_input: commitment(),
        value_commitment_output: commitment(),
        contract_address: None,
        ciphertext: None,
        proof_input: proof(),
        proof_output: proof(),
    }
}

pub fn sample_ciphertext(seed: u64) -> CoinCiphertext {
    CoinCiphertext {
        c: commitment().0,
        ciph: std::array::from_fn(|i| Fr::from(seed + i as u64)),
    }
}

pub fn tagged_bytes<T: Serializable + midnight_serialize::Tagged>(value: &T) -> Vec<u8> {
    let mut out = vec![];
    tagged_serialize(value, &mut out).unwrap();
    out
}

pub fn shielded(
    inputs: Array<Input<Proof, DefaultDB>, DefaultDB>,
    outputs: Array<Output<Proof, DefaultDB>, DefaultDB>,
    transient: Array<Transient<Proof, DefaultDB>, DefaultDB>,
) -> ShieldedCoins<Proof, DefaultDB> {
    ShieldedCoins {
        inputs,
        outputs,
        transient,
        deltas: Array::new(),
    }
}

/// A transcript operation.
pub type Operation = Op<ResultModeVerify, DefaultDB>;

/// A value pushed by a transcript.
pub type Pushed = StateValue<DefaultDB, AlignedValueChecked>;

/// Builds a cell `StateValue` holding `value`.
pub fn cell(value: impl Into<AlignedValue>) -> Pushed {
    StateValue::Cell(Sp::new(
        AlignedValueChecked::try_from(value.into()).unwrap(),
    ))
}

pub fn push(value: Pushed) -> Operation {
    Op::Push {
        storage: false,
        value,
    }
}

/// Emits `[Op::Push(value), Op::Log]`, matching Compact's `emit` codegen.
pub fn emit(value: Pushed) -> Vec<Operation> {
    vec![push(value), Op::Log]
}

/// Builds a contract call running `guaranteed` and `fallible` programs.
pub fn call_running(
    guaranteed: Option<Vec<Operation>>,
    fallible: Option<Vec<Operation>>,
) -> Action {
    let real = real_call();
    let template = (*real.guaranteed_transcript.clone().unwrap()).clone();
    let transcript = |program: Option<Vec<Operation>>| {
        program.map(|program| {
            Sp::new(Transcript {
                program: program.into(),
                ..template.clone()
            })
        })
    };

    let mut call = real;
    call.guaranteed_transcript = transcript(guaranteed);
    call.fallible_transcript = transcript(fallible);
    Action::Call(Sp::new(call))
}

/// Replaces the real intent's actions with `calls`.
pub fn with_calls(calls: Vec<Action>) -> Standard {
    with_intent(|intent| intent.actions = calls.clone().into())
}

pub fn registration(allow_fee_payment: u128) -> DustRegistration<Signature, DefaultDB> {
    DustRegistration {
        night_key: key(),
        dust_address: None,
        allow_fee_payment,
        signature: None,
    }
}

#[test]
fn hash_matches_upstream_ledger_hash_for_constructed_standard_transaction() {
    let standard = with_intent(|intent| {
        intent.guaranteed_unshielded_offer =
            unshielded(vec![spend(1234, 1)].into(), vec![output(1000, 4)].into());
    });
    let full = LedgerTransaction::Standard(standard);
    let expected_hash = full.transaction_hash().0.0;

    let tx = read_bytes(&bytes(&full)).unwrap();

    assert_eq!(tx.hash, expected_hash);
    assert_eq!(tx.ledger_version, LEDGER_VERSION);
}

#[test]
fn constructed_unshielded_coins_are_read_with_their_part() {
    let standard = with_intent(|intent| {
        intent.guaranteed_unshielded_offer =
            unshielded(vec![spend(1500, 7)].into(), vec![output(1000, 4)].into());
        intent.fallible_unshielded_offer =
            unshielded(vec![spend(30, 2)].into(), vec![output(25, 5)].into());
    });
    let erased = standard
        .intents
        .get(&SEGMENT)
        .unwrap()
        .erase_proofs()
        .erase_signatures();
    let guaranteed_hash = erased.intent_hash(0).0.0;
    let fallible_hash = erased.intent_hash(SEGMENT).0.0;

    let tx = read(standard).unwrap();

    let input = |part, value, output_no| UnshieldedInput {
        segment: SEGMENT,
        part,
        owner: key_address(),
        token_type: [2; 32],
        value,
        intent_hash: [3; 32],
        output_no,
    };
    assert_eq!(
        tx.unshielded_inputs,
        [
            input(Part::Guaranteed, 1500, 7),
            input(Part::Fallible, 30, 2)
        ]
    );

    let output = |part, value, owner, intent_hash, output_no| UnshieldedOutput {
        segment: SEGMENT,
        part,
        owner: [owner; 32],
        token_type: [2; 32],
        value,
        intent_hash,
        output_no,
    };
    assert_eq!(
        tx.unshielded_outputs,
        [
            output(Part::Guaranteed, 1000, 4, guaranteed_hash, 0),
            output(Part::Fallible, 25, 5, fallible_hash, 0)
        ]
    );
    assert_eq!(tx.ledger_version, LEDGER_VERSION);
}

#[test]
fn created_unshielded_coin_identities_match_upstream_ledger_state_and_later_spends() {
    let tblock = Timestamp::from_secs(500);
    let block_context = BlockContext {
        tblock,
        tblock_err: 0,
        parent_block_hash: HashOutput([0; 32]),
        last_block_time: tblock,
    };
    let mut strictness = WellFormedStrictness::default();
    strictness.enforce_balancing = false;
    strictness.verify_native_proofs = false;
    strictness.verify_contract_proofs = false;
    strictness.verify_signatures = false;
    strictness.enforce_limits = false;

    let own_output = |value: u128| UtxoOutput {
        value,
        owner: UserAddress::from(key()),
        type_: UnshieldedTokenType(hash(2)),
    };
    let mut guaranteed_outputs = vec![own_output(1000), output(2000, 4)];
    guaranteed_outputs.sort();
    let mut fallible_outputs = vec![own_output(300), output(400, 5)];
    fallible_outputs.sort();

    let mut intent1 = real_intent();
    intent1.actions = Array::new();
    intent1.dust_actions = None;
    intent1.ttl = Timestamp::from_secs(1000);
    intent1.binding_commitment = PureGeneratorPedersen::largest_representable();
    intent1.guaranteed_unshielded_offer = unshielded(Array::new(), guaranteed_outputs.into());
    intent1.fallible_unshielded_offer = unshielded(Array::new(), fallible_outputs.into());

    let mut standard1 = real();
    standard1.guaranteed_coins = None;
    standard1.fallible_coins = HashMap::new();
    standard1.binding_randomness = PedersenRandomness::from(1u64);
    standard1.intents = HashMap::new().insert(5, intent1);
    let tx1 = LedgerTransaction::Standard(standard1.clone());

    let read1 = read_bytes(&bytes(&tx1)).unwrap();
    assert_eq!(read1.unshielded_outputs.len(), 4);

    let state0 = LedgerState::<DefaultDB>::new(&standard1.network_id);
    let verified1 = tx1
        .erase_proofs()
        .well_formed(&state0, strictness, tblock)
        .unwrap();
    let context1 = TransactionContext {
        ref_state: state0.clone(),
        block_context: block_context.clone(),
        whitelist: None,
    };
    let (state1, result1) = state0.apply(&verified1, &context1);
    assert!(
        matches!(result1, TransactionResult::Success(_)),
        "expected tx1 to apply cleanly, got {result1:?}"
    );

    let mut ledger_utxos: Vec<_> = state1
        .utxo
        .utxos
        .iter()
        .map(|entry| {
            let utxo = &entry.0;
            (
                utxo.owner.0.0,
                utxo.type_.0.0,
                utxo.value,
                utxo.intent_hash.0.0,
                utxo.output_no,
            )
        })
        .collect();
    ledger_utxos.sort();

    let mut read_utxos: Vec<_> = read1
        .unshielded_outputs
        .iter()
        .map(|out| {
            (
                out.owner,
                out.token_type,
                out.value,
                out.intent_hash,
                out.output_no,
            )
        })
        .collect();
    read_utxos.sort();

    assert_eq!(read_utxos, ledger_utxos);

    // Spend one guaranteed output and one fallible output created by tx1
    // using the identities returned by `read_transaction`.
    let spent_guaranteed = read1
        .unshielded_outputs
        .iter()
        .find(|o| o.part == Part::Guaranteed && o.owner == key_address())
        .unwrap();
    let spent_fallible = read1
        .unshielded_outputs
        .iter()
        .find(|o| o.part == Part::Fallible && o.owner == key_address())
        .unwrap();
    assert_ne!(spent_guaranteed.intent_hash, spent_fallible.intent_hash);

    let spend_of = |coin: &UnshieldedOutput| UtxoSpend {
        value: coin.value,
        owner: key(),
        type_: UnshieldedTokenType(HashOutput(coin.token_type)),
        intent_hash: IntentHash(HashOutput(coin.intent_hash)),
        output_no: coin.output_no,
    };

    let mut intent2 = real_intent();
    intent2.actions = Array::new();
    intent2.dust_actions = None;
    intent2.ttl = Timestamp::from_secs(1100);
    intent2.binding_commitment = PureGeneratorPedersen::largest_representable();
    intent2.guaranteed_unshielded_offer =
        unshielded(vec![spend_of(spent_guaranteed)].into(), Array::new());
    intent2.fallible_unshielded_offer =
        unshielded(vec![spend_of(spent_fallible)].into(), Array::new());

    let mut standard2 = standard1;
    standard2.binding_randomness = PedersenRandomness::from(1u64);
    standard2.intents = HashMap::new().insert(9, intent2);
    let tx2 = LedgerTransaction::Standard(standard2);

    // Verify the upstream ledger accepts spending those exact coin identities.
    let verified2 = tx2
        .erase_proofs()
        .well_formed(&state1, strictness, tblock)
        .unwrap();
    let context2 = TransactionContext {
        ref_state: state1.clone(),
        block_context,
        whitelist: None,
    };
    let (state2, result2) = state1.apply(&verified2, &context2);
    assert!(
        matches!(result2, TransactionResult::Success(_)),
        "expected tx2 to apply cleanly, got {result2:?}"
    );
    assert_eq!(state2.utxo.utxos.size(), 2);

    // Verify reading tx2 returns the exact same coin identities on its inputs.
    let read2 = read_bytes(&bytes(&tx2)).unwrap();
    assert_eq!(read2.unshielded_inputs.len(), 2);
    assert_eq!(
        (
            read2.unshielded_inputs[0].intent_hash,
            read2.unshielded_inputs[0].output_no,
        ),
        (spent_guaranteed.intent_hash, spent_guaranteed.output_no)
    );
    assert_eq!(
        (
            read2.unshielded_inputs[1].intent_hash,
            read2.unshielded_inputs[1].output_no,
        ),
        (spent_fallible.intent_hash, spent_fallible.output_no)
    );
}

#[test]
fn constructed_intents_are_read_in_segment_order_and_the_earliest_ttl_is_given() {
    let mut standard = real();
    let intent = real_intent();
    standard.intents = standard.intents.remove(&SEGMENT);

    for (segment, ttl, value) in [(9, 2000, 90), (4, 1000, 40), (6, 3000, 60)] {
        let mut intent = intent.clone();
        intent.ttl = Timestamp::from_secs(ttl);
        intent.guaranteed_unshielded_offer =
            unshielded(Array::new(), vec![output(value, 1)].into());
        standard.intents = standard.intents.insert(segment, intent);
    }

    let tx = read(standard.clone()).unwrap();

    let expected_intents: Vec<_> = {
        let mut pairs: Vec<_> = standard.intents().collect();
        pairs.sort_by_key(|(segment, _)| *segment);
        pairs
            .into_iter()
            .map(|(segment, intent)| ReadIntent {
                segment,
                hash: intent
                    .erase_proofs()
                    .erase_signatures()
                    .intent_hash(segment)
                    .0
                    .0,
                ttl: intent.ttl.to_secs(),
            })
            .collect()
    };
    assert_eq!(tx.intents, expected_intents);
    assert_eq!(
        tx.intents.iter().map(|i| i.segment).collect::<Vec<_>>(),
        [DUST_SEGMENT, 4, 6, 9]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );

    let outputs: Vec<_> = tx
        .unshielded_outputs
        .iter()
        .map(|output| (output.segment, output.value))
        .collect();
    assert_eq!(outputs, [(4, 40), (6, 60), (9, 90)]);
    assert_eq!(tx.ttl, Some(1000));

    let segments: Vec<_> = tx.contract_actions.iter().map(|a| a.segment).collect();
    let expected: Vec<u16> = [4, 6, 9]
        .into_iter()
        .flat_map(|segment| std::iter::repeat_n(segment, CALLS))
        .collect();
    assert_eq!(segments, expected);
}

#[test]
fn a_constructed_deployment_and_maintenance_update_name_their_contract() {
    let deploy_state = ContractState {
        data: ChargedState::new(StateValue::Cell(Sp::new(AlignedValue::from(vec![
            1u8, 2, 3,
        ])))),
        ..ContractState::default()
    };
    let deploy = ContractDeploy {
        initial_state: deploy_state.clone(),
        nonce: hash(5),
    };
    let deployed = deploy.address().0.0;
    let expected_state_bytes = tagged_bytes(&deploy_state);

    let maintain_with_changes = MaintenanceUpdate {
        address: ContractAddress(hash(6)),
        updates: vec![
            SingleUpdate::VerifierKeyRemove(
                b"old_entry".to_vec().into(),
                ContractOperationVersion::V3,
            ),
            SingleUpdate::VerifierKeyInsert(b"new_entry".to_vec().into(), dummy_verifier_key()),
            SingleUpdate::VerifierKeyInsert(vec![0xff, 0xfe].into(), dummy_verifier_key()),
            SingleUpdate::ReplaceAuthority(
                ContractState::<DefaultDB>::default().maintenance_authority,
            ),
        ]
        .into(),
        counter: 3,
        signatures: Array::new(),
    };

    let maintain_no_authority = MaintenanceUpdate {
        address: ContractAddress(hash(7)),
        updates: vec![SingleUpdate::VerifierKeyRemove(
            b"retired".to_vec().into(),
            ContractOperationVersion::V3,
        )]
        .into(),
        counter: 4,
        signatures: Array::new(),
    };

    let tx = read(with_intent(|intent| {
        intent.actions = Array::from(vec![
            Action::Deploy(Sp::new(deploy.clone())),
            Action::Maintain(maintain_with_changes.clone()),
            Action::Maintain(maintain_no_authority.clone()),
        ]);
    }))
    .unwrap();

    assert_eq!(
        tx.contract_actions,
        [
            ContractAction {
                segment: SEGMENT,
                parts: vec![Part::Fallible],
                kind: ActionKind::Deploy,
                contract: deployed,
                entry_point: None,
                unreadable_logs: LOGS_OF_NONE,
                initial_state: Some(expected_state_bytes),
                maintenance_update: None,
            },
            ContractAction {
                segment: SEGMENT,
                parts: vec![Part::Fallible],
                kind: ActionKind::Maintain,
                contract: [6; 32],
                entry_point: None,
                unreadable_logs: LOGS_OF_NONE,
                initial_state: None,
                maintenance_update: Some(ReadMaintenanceUpdate {
                    counter: 3,
                    changes: vec![
                        MaintenanceChange::VerifierKeyRemove {
                            entry_point: Some("old_entry".into()),
                        },
                        MaintenanceChange::VerifierKeyInsert {
                            entry_point: Some("new_entry".into()),
                        },
                        MaintenanceChange::VerifierKeyInsert { entry_point: None },
                        MaintenanceChange::ReplaceAuthority,
                    ],
                }),
            },
            ContractAction {
                segment: SEGMENT,
                parts: vec![Part::Fallible],
                kind: ActionKind::Maintain,
                contract: [7; 32],
                entry_point: None,
                unreadable_logs: LOGS_OF_NONE,
                initial_state: None,
                maintenance_update: Some(ReadMaintenanceUpdate {
                    counter: 4,
                    changes: vec![MaintenanceChange::VerifierKeyRemove {
                        entry_point: Some("retired".into()),
                    }],
                }),
            },
        ]
    );

    // Deployment initial_state round-trips back to the upstream ContractState.
    let decoded_state: ContractState<DefaultDB> =
        tagged_deserialize(&mut tx.contract_actions[0].initial_state.as_deref().unwrap()).unwrap();
    assert_eq!(decoded_state, deploy_state);
}

#[test]
fn a_maintenance_update_preserves_the_order_of_interleaved_changes() {
    let authority = || ContractState::<DefaultDB>::default().maintenance_authority;
    let maintain = MaintenanceUpdate {
        address: ContractAddress(hash(9)),
        updates: vec![
            SingleUpdate::VerifierKeyRemove(b"key_a".to_vec().into(), ContractOperationVersion::V3),
            SingleUpdate::VerifierKeyInsert(b"key_b".to_vec().into(), dummy_verifier_key()),
            SingleUpdate::ReplaceAuthority(authority()),
            SingleUpdate::VerifierKeyRemove(b"key_c".to_vec().into(), ContractOperationVersion::V3),
            SingleUpdate::ReplaceAuthority(authority()),
            SingleUpdate::VerifierKeyInsert(b"key_d".to_vec().into(), dummy_verifier_key()),
        ]
        .into(),
        counter: 7,
        signatures: Array::new(),
    };

    let tx = read(with_intent(|intent| {
        intent.actions = Array::from(vec![Action::Maintain(maintain.clone())]);
    }))
    .unwrap();

    assert_eq!(
        tx.contract_actions[0].maintenance_update,
        Some(ReadMaintenanceUpdate {
            counter: 7,
            changes: vec![
                MaintenanceChange::VerifierKeyRemove {
                    entry_point: Some("key_a".into()),
                },
                MaintenanceChange::VerifierKeyInsert {
                    entry_point: Some("key_b".into()),
                },
                MaintenanceChange::ReplaceAuthority,
                MaintenanceChange::VerifierKeyRemove {
                    entry_point: Some("key_c".into()),
                },
                MaintenanceChange::ReplaceAuthority,
                MaintenanceChange::VerifierKeyInsert {
                    entry_point: Some("key_d".into()),
                },
            ],
        })
    );
}

#[test]
fn a_constructed_call_runs_in_the_parts_it_has_a_transcript_for() {
    let real = real_call();
    let transcript = real.guaranteed_transcript.clone();
    assert!(transcript.is_some());

    let call = |guaranteed: bool, fallible: bool| {
        let mut call = real.clone();
        call.guaranteed_transcript = transcript.clone().filter(|_| guaranteed);
        call.fallible_transcript = transcript.clone().filter(|_| fallible);
        Action::Call(Sp::new(call))
    };

    let tx = read(with_intent(|intent| {
        intent.actions = Array::from(vec![
            call(false, true),
            call(true, true),
            call(false, false),
        ]);
    }))
    .unwrap();

    let parts: Vec<_> = tx
        .contract_actions
        .iter()
        .map(|a| a.parts.clone())
        .collect();
    assert_eq!(
        parts,
        [
            vec![Part::Fallible],
            vec![Part::Guaranteed, Part::Fallible],
            vec![],
        ]
    );
    assert!(
        tx.contract_actions
            .iter()
            .all(|a| a.entry_point.as_deref() == Some(ENTRY_POINT))
    );
}

#[test]
fn constructed_dust_spends_and_registrations_report_every_non_proof_field_and_totals() {
    let fr_bytes = |fr: Fr| -> [u8; 32] { fr.as_le_bytes().try_into().unwrap() };

    let old_nullifier = Fr::from(111u64);
    let new_commitment = Fr::from(222u64);
    let dust_pk = Fr::from(333u64);

    let tx = read(with_dust(|dust| {
        let mut spend = dust.spends.iter_deref().next().unwrap().clone();
        spend.v_fee = REAL_FEE;
        spend.old_nullifier = DustNullifier(old_nullifier);
        spend.new_commitment = DustCommitment(new_commitment);
        dust.spends = vec![spend].into();
        dust.ctime = Timestamp::from_secs(1_700_000_123);

        let mut delegate = registration(500);
        delegate.dust_address = Some(Sp::new(DustPublicKey(dust_pk)));
        let deregister = registration(250);
        dust.registrations = vec![delegate, deregister].into();
    }))
    .unwrap();

    assert_eq!(
        tx.dust_actions,
        ReadDustActions {
            spends: vec![ReadDustSpend {
                segment: DUST_SEGMENT,
                ctime: 1_700_000_123,
                v_fee: REAL_FEE,
                old_nullifier: fr_bytes(old_nullifier),
                new_commitment: fr_bytes(new_commitment),
            }],
            fee_offered_by_spends: REAL_FEE,
            registrations: vec![
                ReadDustRegistration {
                    segment: DUST_SEGMENT,
                    ctime: 1_700_000_123,
                    night_address: key_address(),
                    dust_address: Some(fr_bytes(dust_pk)),
                    allow_fee_payment: 500,
                },
                ReadDustRegistration {
                    segment: DUST_SEGMENT,
                    ctime: 1_700_000_123,
                    night_address: key_address(),
                    dust_address: None,
                    allow_fee_payment: 250,
                },
            ],
            fee_allowed_from_registrations: 750,
        }
    );
    assert_eq!(tx.dust_actions.spend_count(), 1);
    assert_eq!(tx.dust_actions.registration_count(), 2);
}

#[test]
fn constructed_dust_amounts_that_add_up_past_what_fits_are_malformed() {
    let result = read(with_dust(|dust| {
        dust.registrations = vec![registration(u128::MAX), registration(1)].into();
    }));

    assert!(malformed(&result, "add up"), "{result:?}");
}

#[test]
fn constructed_shielded_offers_are_counted_guaranteed_first_then_by_segment() {
    let ct_out = sample_ciphertext(10);
    let ct_transient = sample_ciphertext(20);

    let mut inp_with_contract = shielded_input(1);
    inp_with_contract.contract_address = Some(Sp::new(ContractAddress(hash(0xaa))));

    let mut out_with_ct = shielded_output(2);
    out_with_ct.ciphertext = Some(Sp::new(ct_out.clone()));

    let mut out_with_contract = shielded_output(3);
    out_with_contract.contract_address = Some(Sp::new(ContractAddress(hash(0xbb))));

    let mut transient = shielded_transient(4);
    transient.contract_address = Some(Sp::new(ContractAddress(hash(0xcc))));
    transient.ciphertext = Some(Sp::new(ct_transient.clone()));

    let mut guaranteed = shielded(
        vec![inp_with_contract].into(),
        vec![out_with_ct, out_with_contract].into(),
        Array::new(),
    );
    guaranteed.deltas = vec![
        Delta {
            token_type: ShieldedTokenType(hash(0x11)),
            value: 500,
        },
        Delta {
            token_type: ShieldedTokenType(hash(0x22)),
            value: -250,
        },
    ]
    .into();

    let mut standard = real();
    standard.guaranteed_coins = Some(Sp::new(guaranteed));
    standard.fallible_coins = standard
        .fallible_coins
        .insert(
            7,
            shielded(Array::new(), Array::new(), vec![transient].into()),
        )
        .insert(
            3,
            shielded(vec![shielded_input(5)].into(), Array::new(), Array::new()),
        );

    let tx = read(standard).unwrap();

    assert_eq!(
        tx.shielded_offers,
        [
            ShieldedOffer {
                segment: 0,
                part: Part::Guaranteed,
                inputs: vec![ShieldedInput {
                    nullifier: [1; 32],
                    contract: Some([0xaa; 32]),
                }],
                outputs: vec![
                    ShieldedOutput {
                        commitment: [2; 32],
                        contract: None,
                        ciphertext: Some(tagged_bytes(&ct_out)),
                    },
                    ShieldedOutput {
                        commitment: [3; 32],
                        contract: Some([0xbb; 32]),
                        ciphertext: None,
                    },
                ],
                transients: vec![],
                deltas: vec![
                    ShieldedDelta {
                        token_type: [0x11; 32],
                        value: 500,
                    },
                    ShieldedDelta {
                        token_type: [0x22; 32],
                        value: -250,
                    },
                ],
            },
            ShieldedOffer {
                segment: 3,
                part: Part::Fallible,
                inputs: vec![ShieldedInput {
                    nullifier: [5; 32],
                    contract: None,
                }],
                outputs: vec![],
                transients: vec![],
                deltas: vec![],
            },
            ShieldedOffer {
                segment: 7,
                part: Part::Fallible,
                inputs: vec![],
                outputs: vec![],
                transients: vec![ShieldedTransient {
                    nullifier: [4; 32],
                    commitment: [4; 32],
                    contract: Some([0xcc; 32]),
                    ciphertext: Some(tagged_bytes(&ct_transient)),
                }],
                deltas: vec![],
            },
        ]
    );

    // Counts the model previously exposed still hold.
    let counts: Vec<_> = tx
        .shielded_offers
        .iter()
        .map(|o| {
            (
                o.segment,
                o.part,
                o.input_count(),
                o.output_count(),
                o.transient_count(),
            )
        })
        .collect();
    assert_eq!(
        counts,
        [
            (0, Part::Guaranteed, 1, 2, 0),
            (3, Part::Fallible, 1, 0, 0),
            (7, Part::Fallible, 0, 0, 1),
        ]
    );

    // Serialized ciphertext bytes deserialize back into the upstream CoinCiphertext.
    let decoded_ct: CoinCiphertext = tagged_deserialize(
        &mut tx.shielded_offers[0].outputs[0]
            .ciphertext
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(decoded_ct, ct_out);
}

#[test]
fn a_constructed_claim_names_who_claims_what_and_matches_upstream_hash() {
    for (kind, expected) in [
        (LedgerClaimKind::Reward, ClaimKind::Reward),
        (LedgerClaimKind::CardanoBridge, ClaimKind::CardanoBridge),
    ] {
        let claim = ClaimRewardsTransaction {
            network_id: "preprod".into(),
            value: 5000,
            owner: key(),
            nonce: Nonce(hash(8)),
            signature: Signature::default(),
            kind,
        };
        let full = LedgerTransaction::ClaimRewards(claim);
        let expected_hash = full.transaction_hash().0.0;

        let tx = read_bytes(&bytes(&full)).unwrap();

        assert_eq!(tx.hash, expected_hash);
        assert_eq!(
            tx.kind,
            TransactionKind::ClaimRewards(Claim {
                kind: expected,
                owner: key_address(),
                value: 5000,
            })
        );
        assert_eq!(tx.ledger_version, LEDGER_VERSION);
        assert_eq!(tx.ttl, None);
        assert!(tx.intents.is_empty());
        assert!(tx.contract_actions.is_empty() && tx.shielded_offers.is_empty());
        assert_eq!(tx.dust_actions, ReadDustActions::default());

        let expected_ids: Vec<Vec<u8>> = full
            .identifiers()
            .map(|id| {
                let mut buf = vec![];
                Serializable::serialize(&id, &mut buf).unwrap();
                buf
            })
            .collect();
        assert_eq!(expected_ids.len(), 1);
        assert!(matches!(
            tx.identifiers.as_slice(),
            [TransactionIdentifier::Unique(_)]
        ));
        let got_ids: Vec<Vec<u8>> = tx
            .identifiers
            .iter()
            .map(|id| id.to_ledger_bytes().to_vec())
            .collect();
        assert_eq!(got_ids, expected_ids);
    }
}

#[test]
fn constructed_standard_transaction_identifiers_match_upstream_ledger() {
    let mut standard = real();
    standard.guaranteed_coins = Some(Sp::new(shielded(
        vec![shielded_input(1)].into(),
        vec![shielded_output(2)].into(),
        Array::new(),
    )));
    standard.fallible_coins = standard.fallible_coins.insert(
        7,
        shielded(
            Array::new(),
            Array::new(),
            vec![shielded_transient(4)].into(),
        ),
    );
    let full = LedgerTransaction::Standard(standard);

    let expected_ids: Vec<Vec<u8>> = full
        .identifiers()
        .map(|id| {
            let mut buf = vec![];
            Serializable::serialize(&id, &mut buf).unwrap();
            buf
        })
        .collect();
    // 1 input + 1 output + 2 (input & output) for 1 transient + 2 intents = 6 identifiers.
    assert_eq!(expected_ids.len(), 6);

    let tx = read_bytes(&bytes(&full)).unwrap();

    assert!(
        tx.identifiers
            .iter()
            .all(|id| matches!(id, TransactionIdentifier::Merged(_)))
    );
    let got_ids: Vec<Vec<u8>> = tx
        .identifiers
        .iter()
        .map(|id| id.to_ledger_bytes().to_vec())
        .collect();
    assert_eq!(got_ids, expected_ids);
}

/// Item copies per intent used in default item-limit tests (3 * 4096 = 12,288).
const COPIES: usize = 4096;
const SEGMENTS: std::ops::Range<u16> = 100..103;

#[test]
fn a_transaction_that_repeats_one_action_past_the_item_budget_is_refused() {
    let actions = repeated(real_action(), COPIES);
    let bytes = standard_bytes(with_intents(SEGMENT, SEGMENTS, |intent| {
        intent.actions = actions.clone()
    }));
    assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());

    let result = read_bytes(&bytes);

    assert!(
        refused(&result, TOO_MANY_ITEMS),
        "{:?}",
        result.map(|tx| tx.contract_actions.len())
    );
}

#[test]
fn coins_and_dust_actions_repeated_past_the_item_budget_are_refused() {
    let unshielded_inputs = with_intents(SEGMENT, SEGMENTS, |intent| {
        intent.guaranteed_unshielded_offer =
            unshielded(repeated(spend(1, 0), COPIES), Array::new());
    });
    let unshielded_outputs = with_intents(SEGMENT, SEGMENTS, |intent| {
        intent.fallible_unshielded_offer = unshielded(Array::new(), repeated(output(1, 1), COPIES));
    });
    let dust_spends = with_dust_intents(SEGMENTS, |dust| {
        let spend = dust.spends.iter_deref().next().unwrap().clone();
        dust.spends = repeated(spend, COPIES);
    });
    let dust_registrations = with_dust_intents(SEGMENTS, |dust| {
        dust.registrations = repeated(registration(1), COPIES);
    });
    let shielded_inputs = {
        let mut standard = real();
        let offer = shielded(
            repeated(shielded_input(1), COPIES),
            Array::new(),
            Array::new(),
        );
        for segment in SEGMENTS {
            standard.fallible_coins = standard.fallible_coins.insert(segment, offer.clone());
        }
        standard
    };
    let shielded_deltas = {
        let mut standard = real();
        let mut offer = shielded(Array::new(), Array::new(), Array::new());
        offer.deltas = repeated(
            Delta {
                token_type: ShieldedTokenType(hash(1)),
                value: 1,
            },
            COPIES,
        );
        for segment in SEGMENTS {
            standard.fallible_coins = standard.fallible_coins.insert(segment, offer.clone());
        }
        standard
    };

    let maintenance_updates = with_intents(SEGMENT, SEGMENTS, |intent| {
        let maintain = MaintenanceUpdate {
            address: ContractAddress(hash(6)),
            updates: repeated(
                SingleUpdate::VerifierKeyRemove(
                    b"ep".to_vec().into(),
                    ContractOperationVersion::V3,
                ),
                COPIES,
            ),
            counter: 1,
            signatures: Array::new(),
        };
        intent.actions = Array::from(vec![Action::Maintain(maintain)]);
    });

    for (what, standard) in [
        ("unshielded inputs", unshielded_inputs),
        ("unshielded outputs", unshielded_outputs),
        ("Dust spends", dust_spends),
        ("Dust registrations", dust_registrations),
        ("shielded inputs", shielded_inputs),
        ("shielded deltas", shielded_deltas),
        ("maintenance updates", maintenance_updates),
    ] {
        let result = read(standard);

        assert!(
            refused(&result, TOO_MANY_ITEMS),
            "{what}: {:?}",
            result.map(|_| ())
        );
    }
}

fn assert_refused_message(result: &ReadResult, why: &str, context: &str) {
    let err = match result {
        Err(err) => err,
        Ok(_) => panic!("{context}: expected refusal containing `{why}`, got Ok"),
    };
    let message = err.to_string();
    assert!(!message.to_lowercase().contains("oura"), "{context}: {err}");
    assert!(
        message.contains(why),
        "{context}: expected `{why}` in `{err:?}`"
    );
}

#[test]
fn shielded_outputs_repeated_past_the_item_budget_are_refused() {
    let mut standard = real();
    let offer = shielded(
        Array::new(),
        repeated(shielded_output(1), COPIES),
        Array::new(),
    );
    for segment in SEGMENTS {
        standard.fallible_coins = standard.fallible_coins.insert(segment, offer.clone());
    }

    let result = read(standard);
    assert_refused_message(&result, TOO_MANY_ITEMS, "shielded outputs");
}

#[test]
fn shielded_transients_repeated_past_the_item_budget_are_refused() {
    let mut standard = real();
    let offer = shielded(
        Array::new(),
        Array::new(),
        repeated(shielded_transient(1), COPIES),
    );
    for segment in SEGMENTS {
        standard.fallible_coins = standard.fallible_coins.insert(segment, offer.clone());
    }

    let result = read(standard);
    assert_refused_message(&result, TOO_MANY_ITEMS, "shielded transients");
}

#[test]
fn guaranteed_shielded_offer_past_the_item_budget_is_refused() {
    let mut standard = real();
    standard.guaranteed_coins = Some(Sp::new(shielded(
        repeated(shielded_input(1), DEFAULT_MAX_ITEMS + 1),
        Array::new(),
        Array::new(),
    )));

    let result = read(standard);
    assert_refused_message(&result, TOO_MANY_ITEMS, "guaranteed shielded offer");
}

#[test]
fn intents_past_the_item_budget_are_refused() {
    let mut empty_intent = real_intent();
    empty_intent.actions = Array::new();
    empty_intent.guaranteed_unshielded_offer = None;
    empty_intent.fallible_unshielded_offer = None;
    empty_intent.dust_actions = None;

    let mut standard = real();
    standard.guaranteed_coins = None;
    standard.fallible_coins = HashMap::new();
    standard.intents = (1u16..=10).fold(HashMap::new(), |map, segment| {
        map.insert(segment, empty_intent.clone())
    });
    let tx_bytes = standard_bytes(standard);

    let mut limits = Limits::default();
    limits.max_items = 9;
    let refused = read_transaction_with_limits(&tx_bytes, limits);
    assert_refused_message(
        &refused,
        "more than 9 intents, contract actions, coins, shielded offers and Dust actions",
        "intents",
    );

    let mut limits = Limits::default();
    limits.max_items = 10;
    let accepted = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_eq!(accepted.intents.len(), 10);
}

#[test]
fn empty_fallible_shielded_offers_count_against_the_item_budget() {
    let mut standard = real();
    let empty = shielded(Array::new(), Array::new(), Array::new());
    for segment in 100u16..110 {
        standard.fallible_coins = standard.fallible_coins.insert(segment, empty.clone());
    }
    let tx_bytes = standard_bytes(standard);

    let mut limits = Limits::default();
    limits.max_items = REAL_ITEMS + 9;
    let refused = read_transaction_with_limits(&tx_bytes, limits);
    assert_refused_message(
        &refused,
        &format!("more than {}", REAL_ITEMS + 9),
        "empty fallible shielded offers",
    );

    let mut limits = Limits::default();
    limits.max_items = REAL_ITEMS + 10;
    let accepted = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_eq!(accepted.shielded_offers.len(), 10);
}

#[test]
fn a_transaction_with_exactly_the_most_items_is_read_and_one_more_is_not() {
    let with_outputs = |count| {
        with_intent(|intent| {
            intent.guaranteed_unshielded_offer =
                unshielded(Array::new(), repeated(output(1, 1), count));
        })
    };

    let most = read(with_outputs(DEFAULT_MAX_ITEMS - REAL_ITEMS)).unwrap();
    assert_eq!(
        most.unshielded_outputs.len(),
        DEFAULT_MAX_ITEMS - REAL_ITEMS
    );

    let one_more = read(with_outputs(DEFAULT_MAX_ITEMS - REAL_ITEMS + 1));
    assert!(
        refused(&one_more, TOO_MANY_ITEMS),
        "{:?}",
        one_more.map(|_| ())
    );
}

#[test]
fn caller_can_configure_max_items_limit() {
    let tx_bytes = standard_bytes(with_intent(|intent| {
        intent.guaranteed_unshielded_offer = unshielded(Array::new(), repeated(output(1, 1), 20));
    }));

    // Lowering the limit refuses a transaction well within default limits.
    let mut limits = Limits::default();
    limits.max_items = REAL_ITEMS + 19;
    let too_tight = read_transaction_with_limits(&tx_bytes, limits);
    assert!(
        refused(&too_tight, &format!("more than {}", REAL_ITEMS + 19)),
        "{too_tight:?}"
    );

    // Matching the exact item count succeeds.
    let mut limits = Limits::default();
    limits.max_items = REAL_ITEMS + 20;
    let exact = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_eq!(exact.unshielded_outputs.len(), 20);
}

#[test]
fn entry_point_names_repeated_past_the_size_cap_are_refused() {
    let mut call = real_call();
    call.entry_point = vec![b'a'; 1 << 20].into();
    let calls = repeated(Action::Call(Sp::new(call)), 5);

    let bytes = standard_bytes(with_intent(|intent| {
        intent.actions = calls.clone();
    }));
    assert!(bytes.len() < DEFAULT_MAX_TRANSACTION_SIZE);

    let result = read_bytes(&bytes);

    assert!(
        refused(&result, "entry point names"),
        "{:?}",
        result.map(|_| ())
    );
}

#[test]
fn maintenance_entry_point_names_repeated_past_the_size_cap_are_refused() {
    let big_entry_point =
        SingleUpdate::VerifierKeyRemove(vec![b'm'; 1 << 20].into(), ContractOperationVersion::V3);
    let maintain = MaintenanceUpdate {
        address: ContractAddress(hash(6)),
        updates: repeated(big_entry_point, 5),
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
        "{:?}",
        result.map(|_| ())
    );
}

#[test]
fn real_fixture_intents_identifiers_and_dust_spend_match_upstream_ledger() {
    let standard = real();
    let full = LedgerTransaction::Standard(standard.clone());
    let tx = read_bytes(&real_bytes()).unwrap();

    // Intents match upstream intent_hash and ttl in segment order.
    let mut expected_intents: Vec<_> = standard
        .intents()
        .map(|(segment, intent)| ReadIntent {
            segment,
            hash: intent
                .erase_proofs()
                .erase_signatures()
                .intent_hash(segment)
                .0
                .0,
            ttl: intent.ttl.to_secs(),
        })
        .collect();
    expected_intents.sort_by_key(|i| i.segment);
    assert_eq!(tx.intents, expected_intents);

    // Identifiers match upstream Transaction::identifiers().
    let expected_ids: Vec<Vec<u8>> = full
        .identifiers()
        .map(|id| {
            let mut buf = vec![];
            Serializable::serialize(&id, &mut buf).unwrap();
            buf
        })
        .collect();
    let got_ids: Vec<Vec<u8>> = tx
        .identifiers
        .iter()
        .map(|id| id.to_ledger_bytes().to_vec())
        .collect();
    assert_eq!(got_ids, expected_ids);

    // Dust spend fields match upstream DustActions.
    let dust_intent = standard.intents.get(&DUST_SEGMENT).unwrap();
    let dust = dust_intent.dust_actions.as_ref().unwrap();
    let upstream_spend = dust.spends.iter_deref().next().unwrap();
    assert_eq!(
        tx.dust_actions.spends,
        [ReadDustSpend {
            segment: DUST_SEGMENT,
            ctime: dust.ctime.to_secs(),
            v_fee: upstream_spend.v_fee,
            old_nullifier: upstream_spend
                .old_nullifier
                .0
                .as_le_bytes()
                .try_into()
                .unwrap(),
            new_commitment: upstream_spend
                .new_commitment
                .0
                .as_le_bytes()
                .try_into()
                .unwrap(),
        }]
    );
}

/// Builds a contract state containing `cells` map entries of 30,000 bytes each.
pub fn large_state(cells: u8) -> ContractState<DefaultDB> {
    let map = (1..=cells).fold(HashMap::new(), |map, cell| {
        let value = StateValue::Cell(Sp::new(AlignedValue::from(vec![cell; 30_000])));
        map.insert(AlignedValue::from(vec![cell]), value)
    });

    ContractState {
        data: ChargedState::new(StateValue::Map(map)),
        ..ContractState::default()
    }
}

/// Builds a deployment of `state` made distinct by `nonce`.
pub fn deployment(state: &ContractState<DefaultDB>, nonce: u8) -> ContractDeploy<DefaultDB> {
    ContractDeploy {
        initial_state: state.clone(),
        nonce: hash(nonce),
    }
}

#[test]
fn a_deployment_with_a_large_state_is_given_its_address() {
    let deploy = deployment(&large_state(8), 5);

    let tx = read(with_intent(|intent| {
        intent.actions = Array::from(vec![Action::Deploy(Sp::new(deploy.clone()))]);
    }))
    .unwrap();

    let contracts: Vec<_> = tx.contract_actions.iter().map(|a| a.contract).collect();
    assert_eq!(contracts, [deploy.address().0.0]);
    assert_eq!(
        tx.contract_actions[0].initial_state,
        Some(tagged_bytes(&deploy.initial_state))
    );
}

#[test]
fn a_dense_contract_state_map_under_1_mib_with_over_65536_nodes_reads_with_defaults() {
    // 12,300 small map entries produce > 65,536 storage nodes inside the
    // chain's 1 MiB transaction limit (~15 bytes per node).
    let mut map: HashMap<AlignedValue, StateValue<DefaultDB>> = HashMap::new();
    for i in 0..12_300u16 {
        map = map.insert(
            AlignedValue::from(i),
            StateValue::Cell(Sp::new(AlignedValue::from(i))),
        );
    }
    let state = ContractState {
        data: ChargedState::new(StateValue::Map(map)),
        ..ContractState::default()
    };
    let deploy = deployment(&state, 7);

    let bytes = standard_bytes(with_intent(|intent| {
        intent.actions = Array::from(vec![Action::Deploy(Sp::new(deploy.clone()))]);
    }));
    assert!(
        bytes.len() <= (1 << 20),
        "expected <= 1 MiB, got {} bytes",
        bytes.len()
    );

    // Assert the raw node count exceeds the old 65,536 default so this
    // regression test cannot silently stop covering dense contract state maps.
    let second_colon = bytes
        .iter()
        .enumerate()
        .filter(|&(_, b)| *b == b':')
        .nth(1)
        .unwrap()
        .0;
    let mut body = &bytes[second_colon + 1..];
    let node_count =
        <u32 as midnight_serialize::Deserializable>::deserialize(&mut body, 0).unwrap();
    assert!(
        node_count > 65_536,
        "expected > 65,536 storage nodes, got {node_count}"
    );

    // One Read is enough: typed decode runs the same node-list guard, and the
    // deployment address is checked on a smaller state above. Decoding this
    // much state is slow in debug builds, so the test does it only once.
    let tx = read_transaction(&bytes).unwrap();
    assert_eq!(tx.ledger_version, LEDGER_VERSION);
    assert_eq!(tx.contract_actions.len(), 1);
    assert_eq!(tx.contract_actions[0].kind, ActionKind::Deploy);
}

#[test]
fn many_deployments_that_share_one_large_state_are_refused_quickly() {
    // 64 deployments sharing one 240 KB state (~15 MB total to hash).
    let state = large_state(8);
    let deployments: Vec<_> = (0..64)
        .map(|nonce| Action::Deploy(Sp::new(deployment(&state, nonce))))
        .collect();

    let bytes = standard_bytes(with_intent(|intent| {
        intent.actions = Array::from(deployments.clone());
    }));
    assert!(bytes.len() < 1 << 20, "{} bytes", bytes.len());

    let (result, took) = timed_read(&bytes);

    assert!(refused(&result, "to hash"), "{:?}", result.map(|_| ()));
    assert!(took < Duration::from_secs(10), "took {took:?}");
}

/// Builds a contract call whose guaranteed transcript pushes `cells` distinct
/// 30,000-byte cells onto the stack.
fn call_with_large_transcript(cells: u8) -> Action {
    let program: Vec<_> = (1..=cells)
        .map(|byte| push(cell(vec![byte; 30_000])))
        .collect();
    call_running(Some(program), None)
}

#[test]
fn many_intents_that_share_one_large_transcript_are_refused_quickly() {
    // 32 intents sharing one ~600 KB transcript (~19 MB total to hash across
    // all intents), while the serialized transaction stays well under 1 MiB.
    let call = call_with_large_transcript(20);
    let bytes = standard_bytes(with_intents(SEGMENT, 100..132, |intent| {
        intent.actions = Array::from(vec![call.clone()]);
    }));
    assert!(bytes.len() < 1 << 20, "{} bytes", bytes.len());

    let (result, took) = timed_read(&bytes);

    assert!(
        refused(
            &result,
            &format!(
                "intents take more than {} bytes to hash",
                DEFAULT_MAX_INTENT_HASH_BYTES
            )
        ),
        "{:?}",
        result.map(|tx| tx.intents.len())
    );
    assert!(took < Duration::from_secs(5), "took {took:?}");
}

#[test]
fn caller_can_configure_max_intent_hash_bytes_limit() {
    // One intent at non-zero SEGMENT carrying a ~60 KB transcript and a
    // guaranteed unshielded output. Reading hashes the erased intent twice:
    // once for `intent_hash(SEGMENT)` (~60 KB) and once for `intent_hash(0)`
    // (~60 KB), for ~120 KB total.
    let call = call_with_large_transcript(2);
    let standard = with_intent(|intent| {
        intent.actions = Array::from(vec![call.clone()]);
        intent.guaranteed_unshielded_offer = unshielded(Array::new(), vec![output(50, 1)].into());
    });
    let tx_bytes = standard_bytes(standard.clone());

    // Too tight even for the first intent hash.
    let mut limits = Limits::default();
    limits.max_intent_hash_bytes = 10_000;
    let too_tight = read_transaction_with_limits(&tx_bytes, limits);
    assert!(refused(&too_tight, "10000 bytes to hash"), "{too_tight:?}");

    // Enough for `intent_hash(SEGMENT)` (~60 KB) but not also for the
    // guaranteed-output `intent_hash(0)` (~120 KB total).
    let mut limits = Limits::default();
    limits.max_intent_hash_bytes = 80_000;
    let too_tight_for_second = read_transaction_with_limits(&tx_bytes, limits);
    assert!(
        refused(&too_tight_for_second, "80000 bytes to hash"),
        "{too_tight_for_second:?}"
    );

    // A generous limit accepts both intent hashes and matches upstream.
    let mut limits = Limits::default();
    limits.max_intent_hash_bytes = 200_000;
    let accepted = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    let erased = standard
        .intents
        .get(&SEGMENT)
        .unwrap()
        .erase_proofs()
        .erase_signatures();
    let read_intent = accepted
        .intents
        .iter()
        .find(|i| i.segment == SEGMENT)
        .unwrap();
    assert_eq!(read_intent.hash, erased.intent_hash(SEGMENT).0.0);
    assert_eq!(
        accepted.unshielded_outputs[0].intent_hash,
        erased.intent_hash(0).0.0
    );
}

#[test]
fn a_normal_transaction_with_several_intents_reads_within_intent_hash_limit() {
    let mut standard = real();
    let base = real_intent();
    standard.intents = standard.intents.remove(&SEGMENT);

    for (segment, amount) in [(10, 100), (20, 200), (30, 300), (40, 400), (50, 500)] {
        let mut intent = base.clone();
        intent.guaranteed_unshielded_offer =
            unshielded(Array::new(), vec![output(amount, 1)].into());
        intent.fallible_unshielded_offer =
            unshielded(Array::new(), vec![output(amount + 1, 2)].into());
        standard.intents = standard.intents.insert(segment, intent);
    }

    let tx = read(standard.clone()).unwrap();
    assert_eq!(tx.intents.len(), 6);
    assert_eq!(tx.unshielded_outputs.len(), 10);

    for (segment, intent) in standard.intents() {
        let erased = intent.erase_proofs().erase_signatures();
        let read_intent = tx.intents.iter().find(|i| i.segment == segment).unwrap();
        assert_eq!(read_intent.hash, erased.intent_hash(segment).0.0);

        if segment != DUST_SEGMENT {
            let guaranteed_out = tx
                .unshielded_outputs
                .iter()
                .find(|o| o.segment == segment && o.part == Part::Guaranteed)
                .unwrap();
            let fallible_out = tx
                .unshielded_outputs
                .iter()
                .find(|o| o.segment == segment && o.part == Part::Fallible)
                .unwrap();
            assert_eq!(guaranteed_out.intent_hash, erased.intent_hash(0).0.0);
            assert_eq!(fallible_out.intent_hash, erased.intent_hash(segment).0.0);
        }
    }
}

#[test]
fn caller_can_configure_max_hashed_bytes_limit() {
    let deploy = deployment(&large_state(2), 5);
    let deploy_size = tagged_bytes(&deploy).len();
    let tx_bytes = standard_bytes(with_intent(|intent| {
        intent.actions = Array::from(vec![Action::Deploy(Sp::new(deploy.clone()))]);
    }));

    // 2 cells of 30 KB exceed a 10 KB hashing limit.
    let mut limits = Limits::default();
    limits.max_hashed_bytes = 10_000;
    let too_tight = read_transaction_with_limits(&tx_bytes, limits);
    assert!(refused(&too_tight, "10000 bytes to hash"), "{too_tight:?}");

    // One byte under the deployment's serialized size is refused.
    let mut limits = Limits::default();
    limits.max_hashed_bytes = deploy_size - 1;
    let one_byte_short = read_transaction_with_limits(&tx_bytes, limits);
    assert!(
        refused(
            &one_byte_short,
            &format!("{} bytes to hash", deploy_size - 1)
        ),
        "{one_byte_short:?}"
    );

    // A limit matching the deployment's serialized size (and not double it)
    // accepts the deployment, proving initial_state is not charged a second
    // time against max_hashed_bytes.
    let mut limits = Limits::default();
    limits.max_hashed_bytes = deploy_size;
    let accepted = read_transaction_with_limits(&tx_bytes, limits).unwrap();
    assert_eq!(accepted.contract_actions[0].contract, deploy.address().0.0);
    assert_eq!(
        accepted.contract_actions[0].initial_state,
        Some(tagged_bytes(&deploy.initial_state))
    );
}

#[test]
fn deeply_nested_state_does_not_overflow_a_small_caller_stack() {
    let nested_deploy = |depth: u32, nonce: u8| {
        let nested = (0..depth).fold(
            StateValue::Cell(Sp::new(AlignedValue::from(1u8))),
            |inner, _| StateValue::Array(vec![inner].into()),
        );
        let state = ContractState {
            data: ChargedState::new(nested),
            ..ContractState::default()
        };
        let deploy = deployment(&state, nonce);
        let address = deploy.address().0.0;
        let tx_bytes = standard_bytes(with_intent(|intent| {
            intent.actions = Array::from(vec![Action::Deploy(Sp::new(deploy.clone()))]);
        }));
        (tx_bytes, address)
    };

    // Within the deserializer's recursion limit (50 in debug builds, where
    // each nested array layer adds several recursion frames): succeeds even
    // when called from a thread with a tiny stack (128 KiB), because decoding
    // runs on the dedicated 64 MiB reader thread.
    let (valid_bytes, expected_address) = nested_deploy(8, 9);
    let caller = thread::Builder::new()
        .name("small-caller-stack-valid".into())
        .stack_size(128 << 10)
        .spawn(move || read_bytes(&valid_bytes))
        .unwrap();
    let tx = caller.join().unwrap().unwrap();
    assert_eq!(tx.contract_actions[0].contract, expected_address);

    // Past the deserializer's recursion limit: returns Malformed rather than
    // overflowing the caller's stack.
    let (too_deep_bytes, _) = nested_deploy(midnight_serialize::RECURSION_LIMIT + 10, 10);
    let caller = thread::Builder::new()
        .name("small-caller-stack-too-deep".into())
        .stack_size(128 << 10)
        .spawn(move || read_bytes(&too_deep_bytes))
        .unwrap();
    let result = caller.join().unwrap();
    assert!(malformed(&result, "recursion"), "{result:?}");
}
