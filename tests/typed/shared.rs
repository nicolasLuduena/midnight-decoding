//! Shared typed transaction decoding tests compiled once per ledger version.
//!
//! Each version module (`v8.rs` and `v9.rs`) provides `typed_version`,
//! `VERSION_NAME`, `OTHER_VERSION_NAME`, `OTHER_TAG`, `OWN_PREFIX`,
//! `EXPECTED_HASH`, `real_bytes()`, and `other_bytes()`.

use std::thread;

use midnight_decoding::typed::midnight_base_crypto::fab::AlignedValue;
use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
use midnight_decoding::typed::midnight_serialize::{RECURSION_LIMIT, Tagged, tagged_serialize};
use midnight_decoding::{
    DEFAULT_MAX_CHILD_REFS, DEFAULT_MAX_ITEMS, DEFAULT_MAX_NODES, DEFAULT_MAX_TRANSACTION_SIZE,
    Error, Limits, inspect, read_transaction,
};

use super::typed_version::{
    self, Transaction, midnight_coin_structure, midnight_ledger, midnight_onchain_runtime,
    midnight_onchain_state, midnight_onchain_vm, midnight_storage, midnight_transient_crypto,
    midnight_zswap,
};
use super::{
    EXPECTED_HASH, OTHER_TAG, OTHER_VERSION_NAME, OWN_PREFIX, VERSION_NAME, other_bytes, real_bytes,
};
use crate::common::assert_no_tool_name;
use crate::to_hex;

#[test]
fn real_fixture_decodes_to_upstream_transaction_and_computes_its_hash() {
    let bytes = real_bytes();
    let tx: Transaction = typed_version::decode_transaction(&bytes).unwrap();

    let hash: HashOutput = tx.transaction_hash().0;
    assert_eq!(to_hex(&hash.0), EXPECTED_HASH);
    assert_eq!(hash.0, inspect(&bytes).unwrap().hash);
    assert_eq!(hash.0, read_transaction(&bytes).unwrap().hash);
    assert!(matches!(
        tx,
        midnight_ledger::structure::Transaction::Standard(_)
    ));
}

#[test]
fn all_upstream_crates_for_this_version_are_re_exported() {
    let _tag = <Transaction as Tagged>::tag();
    let _addr = midnight_coin_structure::coin::UserAddress(HashOutput([0u8; 32]));
    let _val: midnight_onchain_runtime::state::StateValue<midnight_storage::DefaultDB> =
        midnight_onchain_runtime::state::StateValue::Null;
    let _state: midnight_onchain_state::state::StateValue<midnight_storage::DefaultDB> =
        midnight_onchain_state::state::StateValue::Null;
    let _cost = &midnight_onchain_vm::cost_model::INITIAL_COST_MODEL;
    let _proof_type = std::any::type_name::<midnight_transient_crypto::proofs::Proof>();
    let _offer_type = std::any::type_name::<
        midnight_zswap::Offer<
            midnight_transient_crypto::proofs::Proof,
            midnight_storage::DefaultDB,
        >,
    >();
    let _ledger_type = std::any::type_name::<
        midnight_ledger::structure::ContractDeploy<midnight_storage::DefaultDB>,
    >();
}

#[test]
fn decoding_other_version_bytes_names_the_tag_it_was_given() {
    let err = typed_version::decode_transaction(&other_bytes()).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::Malformed(reason)
                if reason.contains(OTHER_TAG)
                    && reason.contains(VERSION_NAME)
                    && reason.contains(OTHER_VERSION_NAME)
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn untagged_unknown_and_system_transaction_bytes_are_refused() {
    for bytes in [
        &b""[..],
        b"garbage",
        b"midnight:no closing colon",
        b"midnight::",
    ] {
        let err = typed_version::decode_transaction(bytes).unwrap_err();
        assert_eq!(err, Error::NotTagged, "{bytes:?}");
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }

    let unknown = b"midnight:transaction[v99](signature[v9],proof,pedersen-schnorr[v9]):\x01";
    let err = typed_version::decode_transaction(unknown).unwrap_err();
    assert_eq!(
        err,
        Error::UnsupportedVersion(
            "transaction[v99](signature[v9],proof,pedersen-schnorr[v9])".into()
        )
    );
    assert!(err.to_string().contains("transaction[v99]"), "{err}");
    assert_no_tool_name(&err);

    for (tag, bytes) in [
        (
            "system-transaction[v6]",
            &b"midnight:system-transaction[v6]:\x01\x02"[..],
        ),
        (
            "system-transaction[v9]",
            &b"midnight:system-transaction[v9]:\x01\x02"[..],
        ),
    ] {
        let err = typed_version::decode_transaction(bytes).unwrap_err();
        assert!(
            matches!(&err, Error::Malformed(reason) if reason.contains("system transaction") && reason.contains(tag)),
            "{err:?}"
        );
        assert_no_tool_name(&err);
    }
}

#[test]
fn oversized_and_custom_max_size_inputs_return_too_large() {
    let mut oversized = real_bytes();
    oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

    let err = typed_version::decode_transaction(&oversized).unwrap_err();
    assert_eq!(
        err,
        Error::TooLarge {
            size: DEFAULT_MAX_TRANSACTION_SIZE + 1,
            limit: DEFAULT_MAX_TRANSACTION_SIZE,
        }
    );
    assert!(
        err.to_string()
            .contains(&DEFAULT_MAX_TRANSACTION_SIZE.to_string()),
        "{err}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    let real = real_bytes();
    let err = typed_version::decode_transaction_with_max_size(&real, 100).unwrap_err();
    assert_eq!(
        err,
        Error::TooLarge {
            size: real.len(),
            limit: 100,
        }
    );
    assert!(err.to_string().contains("100"), "{err}");
    assert_no_tool_name(&err);
}

#[test]
fn truncated_and_garbage_bytes_are_malformed() {
    let real = real_bytes();
    let err = typed_version::decode_transaction(&real[..real.len() - 1]).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
    assert_no_tool_name(&err);

    // One node without children claiming a billion bytes of data: passes the
    // node-count guard and is refused as malformed.
    let mut garbage = OWN_PREFIX.as_bytes().to_vec();
    garbage.extend([0x04, 0x00, 0xfe, 0xff, 0xff, 0xff]);
    let err = typed_version::decode_transaction(&garbage).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
    assert_no_tool_name(&err);

    // A node-list prefix claiming roughly a billion nodes is refused before
    // decoding by the storage node count limit.
    let mut huge_nodes = OWN_PREFIX.as_bytes().to_vec();
    huge_nodes.extend([0xfe, 0xff, 0xff, 0xff]);
    let err = typed_version::decode_transaction(&huge_nodes).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason) if reason.contains(&DEFAULT_MAX_NODES.to_string())
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    // One node claiming roughly a billion child references is refused before
    // decoding by the child-reference limit.
    let mut huge_refs = OWN_PREFIX.as_bytes().to_vec();
    huge_refs.extend([0x04, 0xfe, 0xff, 0xff, 0xff]);
    let err = typed_version::decode_transaction(&huge_refs).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason) if reason.contains(&DEFAULT_MAX_CHILD_REFS.to_string())
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn decode_transaction_with_limits_enforces_size_and_node_limits_and_ignores_read_only_fields() {
    let real = real_bytes();

    // Byte size limit applies via Limits.
    let mut limits = Limits::default();
    limits.max_transaction_size = 100;
    let err = typed_version::decode_transaction_with_limits(&real, limits).unwrap_err();
    assert_eq!(
        err,
        Error::TooLarge {
            size: real.len(),
            limit: 100,
        }
    );

    // Read-only fields do not apply to typed decode.
    let mut limits = Limits::default();
    limits.max_items = 0;
    limits.max_hashed_bytes = 0;
    limits.max_intent_hash_bytes = 0;
    limits.max_transcript_ops = 0;
    limits.max_logged_bytes = 0;
    let decoded = typed_version::decode_transaction_with_limits(&real, limits).unwrap();
    assert_eq!(to_hex(&decoded.transaction_hash().0.0), EXPECTED_HASH);
}

#[test]
fn deeply_nested_state_does_not_overflow_a_small_caller_stack() {
    use midnight_ledger::structure::{
        ContractAction, ContractDeploy, Transaction as LedgerTransaction,
    };
    use midnight_onchain_runtime::state::{ChargedState, ContractState, StateValue};
    use midnight_storage::arena::Sp;
    use midnight_storage::storage::Array;

    let nested_tx = |depth: u32, nonce: u8| {
        let base = typed_version::decode_transaction(&real_bytes()).unwrap();
        let LedgerTransaction::Standard(mut standard) = base else {
            panic!("expected standard transaction");
        };
        let nested = (0..depth).fold(
            StateValue::Cell(Sp::new(AlignedValue::from(1u8))),
            |inner, _| StateValue::Array(vec![inner].into()),
        );
        let deploy = ContractDeploy {
            initial_state: ContractState {
                data: ChargedState::new(nested),
                ..ContractState::default()
            },
            nonce: HashOutput([nonce; 32]),
        };
        let segment = standard.intents.keys().next().unwrap();
        let mut intent = (*standard.intents.get(&segment).unwrap()).clone();
        intent.actions = Array::from(vec![ContractAction::Deploy(Sp::new(deploy))]);
        standard.intents = standard.intents.insert(segment, intent);
        let tx: Transaction = LedgerTransaction::Standard(standard);
        let expected_hash = tx.transaction_hash().0;
        let mut bytes = Vec::new();
        tagged_serialize(&tx, &mut bytes).unwrap();
        (bytes, expected_hash)
    };

    let (valid_bytes, expected_hash) = nested_tx(8, 9);
    let caller = thread::Builder::new()
        .name("typed-small-stack-valid".into())
        .stack_size(128 << 10)
        .spawn(move || typed_version::decode_transaction(&valid_bytes))
        .unwrap();
    let tx = caller.join().unwrap().unwrap();
    assert_eq!(tx.transaction_hash().0, expected_hash);

    let (too_deep_bytes, _) = nested_tx(RECURSION_LIMIT + 10, 10);
    let caller = thread::Builder::new()
        .name("typed-small-stack-too-deep".into())
        .stack_size(128 << 10)
        .spawn(move || typed_version::decode_transaction(&too_deep_bytes))
        .unwrap();
    let err = caller.join().unwrap().unwrap_err();
    assert!(
        matches!(&err, Error::Malformed(reason) if reason.contains("recursion")),
        "{err:?}"
    );
}

#[test]
fn read_item_limits_do_not_apply_to_typed_decode() {
    use midnight_coin_structure::coin::{UnshieldedTokenType, UserAddress};
    use midnight_ledger::structure::{
        Transaction as LedgerTransaction, UnshieldedOffer, UtxoOutput,
    };
    use midnight_storage::arena::Sp;
    use midnight_storage::storage::Array;

    let base = typed_version::decode_transaction(&real_bytes()).unwrap();
    let LedgerTransaction::Standard(mut standard) = base else {
        panic!("expected standard transaction");
    };
    let segment = standard.intents.keys().next().unwrap();
    let mut intent = (*standard.intents.get(&segment).unwrap()).clone();
    let output = UtxoOutput {
        value: 1,
        owner: UserAddress(HashOutput([1u8; 32])),
        type_: UnshieldedTokenType(HashOutput([2u8; 32])),
    };
    let count = DEFAULT_MAX_ITEMS + 1;
    let outputs: Array<UtxoOutput> = vec![output; count].into();
    intent.guaranteed_unshielded_offer = Some(Sp::new(UnshieldedOffer {
        inputs: Array::new(),
        outputs,
        signatures: Array::new(),
    }));
    standard.intents = standard.intents.insert(segment, intent);
    let tx: Transaction = LedgerTransaction::Standard(standard);
    let expected_hash = tx.transaction_hash().0;
    let mut bytes = Vec::new();
    tagged_serialize(&tx, &mut bytes).unwrap();

    // Read refuses it for exceeding DEFAULT_MAX_ITEMS.
    let read_err = read_transaction(&bytes).unwrap_err();
    assert!(
        matches!(&read_err, Error::LimitExceeded(reason) if reason.contains("more than")),
        "{read_err:?}"
    );
    assert!(!read_err.is_retryable());

    // Typed decode returns the upstream transaction; walking it is the
    // caller's responsibility.
    let decoded = typed_version::decode_transaction(&bytes).unwrap();
    assert_eq!(decoded.transaction_hash().0, expected_hash);
}
