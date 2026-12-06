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
    ActionKind, Claim, ClaimKind, ContractAction, DEFAULT_MAX_ITEMS, DEFAULT_MAX_TRANSACTION_SIZE,
    DustActions as ReadDustActions, Error, Limits, Part, ShieldedOffer, Transaction,
    TransactionKind, UnshieldedInput, UnshieldedOutput, read_transaction,
    read_transaction_with_limits,
};
use midnight_serialize::{tagged_deserialize, tagged_serialize};

use super::coin_structure::coin::{Commitment, Nonce, Nullifier, UnshieldedTokenType, UserAddress};
use super::coin_structure::contract::ContractAddress;
use super::ledger::dust::{DustActions, DustRegistration};
use super::ledger::structure::{
    ClaimKind as LedgerClaimKind, ClaimRewardsTransaction, ContractAction as LedgerAction,
    ContractCall, ContractDeploy, Intent, IntentHash, MaintenanceUpdate, ProofMarker,
    StandardTransaction, Transaction as LedgerTransaction, UnshieldedOffer, UtxoOutput, UtxoSpend,
};
use super::onchain_runtime::ops::Op;
use super::onchain_runtime::result_mode::ResultModeVerify;
use super::onchain_runtime::state::{AlignedValueChecked, ChargedState, ContractState, StateValue};
use super::onchain_runtime::transcript::Transcript;
use super::storage::arena::Sp;
use super::storage::storage::{Array, HashMap};
use super::storage::{DefaultDB, Storable};
use super::transient_crypto::commitment::{Pedersen, PureGeneratorPedersen};
use super::transient_crypto::curve::Fr;
use super::transient_crypto::merkle_tree::MerkleTreeDigest;
use super::transient_crypto::proofs::Proof;
use super::zswap::{Input, Offer as ShieldedCoins, Output, Transient};

use super::{
    CALLS, DUST_SEGMENT, ENTRY_POINT, LEDGER_VERSION, LOGS_OF_NONE, REAL_FEE, REAL_ITEMS, SEGMENT,
    Signature, key, real_bytes,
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

/// Checks whether `result` is `Err(Error::Malformed(_))` whose message
/// contains `why` and never mentions Oura.
pub fn refused(result: &ReadResult, why: &str) -> bool {
    match result {
        Err(err @ Error::Malformed(reason)) => {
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
    let tx = read(with_intent(|intent| {
        intent.guaranteed_unshielded_offer =
            unshielded(vec![spend(1500, 7)].into(), vec![output(1000, 4)].into());
        intent.fallible_unshielded_offer =
            unshielded(vec![spend(30, 2)].into(), vec![output(25, 5)].into());
    }))
    .unwrap();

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

    let output = |part, value, owner| UnshieldedOutput {
        segment: SEGMENT,
        part,
        owner: [owner; 32],
        token_type: [2; 32],
        value,
    };
    assert_eq!(
        tx.unshielded_outputs,
        [
            output(Part::Guaranteed, 1000, 4),
            output(Part::Fallible, 25, 5)
        ]
    );
    assert_eq!(tx.ledger_version, LEDGER_VERSION);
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

    let tx = read(standard).unwrap();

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
    let deploy = ContractDeploy {
        initial_state: ContractState::<DefaultDB>::default(),
        nonce: hash(5),
    };
    let deployed = deploy.address().0.0;

    let maintain = MaintenanceUpdate {
        address: ContractAddress(hash(6)),
        updates: Array::new(),
        counter: 3,
        signatures: Array::new(),
    };

    let tx = read(with_intent(|intent| {
        intent.actions = Array::from(vec![
            Action::Deploy(Sp::new(deploy.clone())),
            Action::Maintain(maintain.clone()),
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
            },
            ContractAction {
                segment: SEGMENT,
                parts: vec![Part::Fallible],
                kind: ActionKind::Maintain,
                contract: [6; 32],
                entry_point: None,
                unreadable_logs: LOGS_OF_NONE,
            },
        ]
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
fn constructed_dust_registrations_say_what_fees_they_allow() {
    let tx = read(with_dust(|dust| {
        dust.registrations = vec![registration(500), registration(250)].into();
    }))
    .unwrap();

    assert_eq!(
        tx.dust_actions,
        ReadDustActions {
            spends: 1,
            fee_offered_by_spends: REAL_FEE,
            registrations: 2,
            fee_allowed_from_registrations: 750,
        }
    );
}

#[test]
fn constructed_dust_amounts_that_add_up_past_what_fits_are_malformed() {
    let result = read(with_dust(|dust| {
        dust.registrations = vec![registration(u128::MAX), registration(1)].into();
    }));

    assert!(refused(&result, "add up"), "{result:?}");
}

#[test]
fn constructed_shielded_offers_are_counted_guaranteed_first_then_by_segment() {
    let mut standard = real();
    standard.guaranteed_coins = Some(Sp::new(shielded(
        vec![shielded_input(1)].into(),
        vec![shielded_output(2), shielded_output(3)].into(),
        Array::new(),
    )));
    standard.fallible_coins = standard
        .fallible_coins
        .insert(
            7,
            shielded(
                Array::new(),
                Array::new(),
                vec![shielded_transient(4)].into(),
            ),
        )
        .insert(
            3,
            shielded(vec![shielded_input(5)].into(), Array::new(), Array::new()),
        );

    let tx = read(standard).unwrap();

    let offer = |segment, part, inputs, outputs, transients| ShieldedOffer {
        segment,
        part,
        inputs,
        outputs,
        transients,
    };
    assert_eq!(
        tx.shielded_offers,
        [
            offer(0, Part::Guaranteed, 1, 2, 0),
            offer(3, Part::Fallible, 1, 0, 0),
            offer(7, Part::Fallible, 0, 0, 1),
        ]
    );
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
        assert!(tx.contract_actions.is_empty() && tx.shielded_offers.is_empty());
        assert_eq!(tx.dust_actions, ReadDustActions::default());
    }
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

    for (what, standard) in [
        ("unshielded inputs", unshielded_inputs),
        ("unshielded outputs", unshielded_outputs),
        ("Dust spends", dust_spends),
        ("Dust registrations", dust_registrations),
        ("shielded inputs", shielded_inputs),
    ] {
        let result = read(standard);

        assert!(
            refused(&result, TOO_MANY_ITEMS),
            "{what}: {:?}",
            result.map(|_| ())
        );
    }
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
    let too_tight = read_transaction_with_limits(
        &tx_bytes,
        Limits {
            max_items: REAL_ITEMS + 19,
            ..Limits::default()
        },
    );
    assert!(
        refused(&too_tight, &format!("more than {}", REAL_ITEMS + 19)),
        "{too_tight:?}"
    );

    // Matching the exact item count succeeds.
    let exact = read_transaction_with_limits(
        &tx_bytes,
        Limits {
            max_items: REAL_ITEMS + 20,
            ..Limits::default()
        },
    )
    .unwrap();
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

#[test]
fn caller_can_configure_max_hashed_bytes_limit() {
    let deploy = deployment(&large_state(2), 5);
    let tx_bytes = standard_bytes(with_intent(|intent| {
        intent.actions = Array::from(vec![Action::Deploy(Sp::new(deploy.clone()))]);
    }));

    // 2 cells of 30 KB exceed a 10 KB hashing limit.
    let too_tight = read_transaction_with_limits(
        &tx_bytes,
        Limits {
            max_hashed_bytes: 10_000,
            ..Limits::default()
        },
    );
    assert!(refused(&too_tight, "10000 bytes to hash"), "{too_tight:?}");

    // A generous limit accepts the same deployment.
    let accepted = read_transaction_with_limits(
        &tx_bytes,
        Limits {
            max_hashed_bytes: 200_000,
            ..Limits::default()
        },
    )
    .unwrap();
    assert_eq!(accepted.contract_actions[0].contract, deploy.address().0.0);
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
    assert!(refused(&result, "recursion"), "{result:?}");
}
