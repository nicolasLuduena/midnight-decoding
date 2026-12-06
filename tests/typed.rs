//! Integration tests for typed Midnight transaction decoding through
//! `midnight_decoding::typed`.
//!
//! This test file depends only on `midnight_decoding` (and `std`): every
//! upstream type, trait, and crate is named strictly through
//! `midnight_decoding::typed` re-exports.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

use std::thread;

use midnight_decoding::{DEFAULT_MAX_TRANSACTION_SIZE, Error};

#[cfg(feature = "ledger-9")]
const LEDGER_8_TAG: &str = "transaction[v9](signature[v1],proof,pedersen-schnorr[v1])";
#[cfg(feature = "ledger-8")]
const LEDGER_9_TAG: &str = "transaction[v12](signature[v2],proof,pedersen-schnorr[v1])";
#[cfg(feature = "ledger-8")]
const LEDGER_8_PREFIX: &str = "midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):";
#[cfg(feature = "ledger-9")]
const LEDGER_9_PREFIX: &str =
    "midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):";

fn unhex(text: &str) -> Vec<u8> {
    let text = text.trim().as_bytes();
    assert!(text.len().is_multiple_of(2));
    text.chunks_exact(2)
        .map(|pair| {
            let hi = hex_nibble(pair[0]);
            let lo = hex_nibble(pair[1]);
            (hi << 4) | lo
        })
        .collect()
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        other => panic!("invalid hex byte: {other}"),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn preprod_ledger_8_transaction() -> Vec<u8> {
    unhex(include_str!("fixtures/preprod_transaction_ledger_8.hex"))
}

fn preprod_ledger_9_transaction() -> Vec<u8> {
    unhex(include_str!("fixtures/preprod_transaction_ledger_9.hex"))
}

fn assert_no_tool_name(err: &Error) {
    let msg = err.to_string().to_lowercase();
    assert!(!msg.contains("oura"), "error message named Oura: {err}");
}

#[test]
fn shared_upstream_crates_are_re_exported_once_under_typed() {
    use midnight_decoding::typed::{
        midnight_base_crypto, midnight_serialize, midnight_storage_core,
    };

    let zero = midnight_base_crypto::hash::HashOutput([0u8; 32]);
    assert_eq!(zero.0, [0u8; 32]);
    const { assert!(midnight_serialize::RECURSION_LIMIT > 0) };

    fn assert_db_trait<D: midnight_storage_core::db::DB>() {}
    let _ = assert_db_trait::<midnight_storage_core::db::InMemoryDB>;
}

#[cfg(feature = "ledger-8")]
mod ledger_8 {
    use midnight_decoding::typed::midnight_base_crypto::fab::AlignedValue;
    use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    use midnight_decoding::typed::midnight_serialize::{RECURSION_LIMIT, Tagged, tagged_serialize};
    use midnight_decoding::typed::v8::{
        self, Transaction, midnight_coin_structure, midnight_ledger, midnight_onchain_runtime,
        midnight_onchain_state, midnight_onchain_vm, midnight_storage, midnight_transient_crypto,
        midnight_zswap,
    };
    use midnight_decoding::{DEFAULT_MAX_ITEMS, inspect, read_transaction};

    use super::*;

    #[test]
    fn real_ledger_8_fixture_decodes_to_upstream_transaction_and_computes_its_hash() {
        let bytes = preprod_ledger_8_transaction();
        let tx: Transaction = v8::decode_transaction(&bytes).unwrap();

        let hash: HashOutput = tx.transaction_hash().0;
        assert_eq!(
            to_hex(&hash.0),
            "ab764653a595a0c67ada025c9cb89d1759bd111f0a5d717cb0aa69c56beafaf9"
        );
        assert_eq!(hash.0, inspect(&bytes).unwrap().hash);
        assert_eq!(hash.0, read_transaction(&bytes).unwrap().hash);
        assert!(matches!(
            tx,
            midnight_ledger::structure::Transaction::Standard(_)
        ));
    }

    #[test]
    fn all_ledger_8_upstream_crates_are_re_exported() {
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
    fn decoding_ledger_9_bytes_with_v8_typed_decode_names_the_tag_it_was_given() {
        let err = v8::decode_transaction(&preprod_ledger_9_transaction()).unwrap_err();
        assert!(
            matches!(&err, Error::Malformed(reason) if reason.contains(LEDGER_9_TAG) && reason.contains("Ledger 8") && reason.contains("Ledger 9")),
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
            let err = v8::decode_transaction(bytes).unwrap_err();
            assert_eq!(err, Error::NotTagged, "{bytes:?}");
            assert!(!err.is_retryable());
            assert_no_tool_name(&err);
        }

        let unknown = b"midnight:transaction[v99](signature[v9],proof,pedersen-schnorr[v9]):\x01";
        let err = v8::decode_transaction(unknown).unwrap_err();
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
            let err = v8::decode_transaction(bytes).unwrap_err();
            assert!(
                matches!(&err, Error::Malformed(reason) if reason.contains("system transaction") && reason.contains(tag)),
                "{err:?}"
            );
            assert_no_tool_name(&err);
        }
    }

    #[test]
    fn oversized_and_custom_max_size_inputs_return_too_large() {
        let mut oversized = preprod_ledger_8_transaction();
        oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

        let err = v8::decode_transaction(&oversized).unwrap_err();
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

        let real = preprod_ledger_8_transaction();
        let err = v8::decode_transaction_with_max_size(&real, 100).unwrap_err();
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
    fn truncated_and_garbage_ledger_8_bytes_are_malformed() {
        let real = preprod_ledger_8_transaction();
        let err = v8::decode_transaction(&real[..real.len() - 1]).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "{err:?}");
        assert_no_tool_name(&err);

        let mut garbage = LEDGER_8_PREFIX.as_bytes().to_vec();
        garbage.extend([0xfe, 0xff, 0xff, 0xff]);
        let err = v8::decode_transaction(&garbage).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "{err:?}");
        assert_no_tool_name(&err);
    }

    #[test]
    fn deeply_nested_state_does_not_overflow_a_small_caller_stack() {
        use midnight_decoding::typed::v8::midnight_ledger::structure::{
            ContractAction, ContractDeploy, Transaction as LedgerTransaction,
        };
        use midnight_decoding::typed::v8::midnight_onchain_runtime::state::{
            ChargedState, ContractState, StateValue,
        };
        use midnight_decoding::typed::v8::midnight_storage::arena::Sp;
        use midnight_decoding::typed::v8::midnight_storage::storage::Array;

        let nested_tx = |depth: u32, nonce: u8| {
            let base = v8::decode_transaction(&preprod_ledger_8_transaction()).unwrap();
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
            .name("v8-typed-small-stack-valid".into())
            .stack_size(128 << 10)
            .spawn(move || v8::decode_transaction(&valid_bytes))
            .unwrap();
        let tx = caller.join().unwrap().unwrap();
        assert_eq!(tx.transaction_hash().0, expected_hash);

        let (too_deep_bytes, _) = nested_tx(RECURSION_LIMIT + 10, 10);
        let caller = thread::Builder::new()
            .name("v8-typed-small-stack-too-deep".into())
            .stack_size(128 << 10)
            .spawn(move || v8::decode_transaction(&too_deep_bytes))
            .unwrap();
        let err = caller.join().unwrap().unwrap_err();
        assert!(
            matches!(&err, Error::Malformed(reason) if reason.contains("recursion")),
            "{err:?}"
        );
    }

    #[test]
    fn read_item_limits_do_not_apply_to_typed_decode() {
        use midnight_decoding::typed::v8::midnight_coin_structure::coin::{
            UnshieldedTokenType, UserAddress,
        };
        use midnight_decoding::typed::v8::midnight_ledger::structure::{
            Transaction as LedgerTransaction, UnshieldedOffer, UtxoOutput,
        };
        use midnight_decoding::typed::v8::midnight_storage::arena::Sp;
        use midnight_decoding::typed::v8::midnight_storage::storage::Array;

        let base = v8::decode_transaction(&preprod_ledger_8_transaction()).unwrap();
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
            matches!(&read_err, Error::Malformed(reason) if reason.contains("more than")),
            "{read_err:?}"
        );

        // Typed decode returns the upstream transaction; walking it is the
        // caller's responsibility.
        let decoded = v8::decode_transaction(&bytes).unwrap();
        assert_eq!(decoded.transaction_hash().0, expected_hash);
    }
}

#[cfg(feature = "ledger-9")]
mod ledger_9 {
    use midnight_decoding::typed::midnight_base_crypto::fab::AlignedValue;
    use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    use midnight_decoding::typed::midnight_serialize::{RECURSION_LIMIT, Tagged, tagged_serialize};
    use midnight_decoding::typed::v9::{
        self, Transaction, midnight_coin_structure, midnight_ledger, midnight_onchain_runtime,
        midnight_onchain_state, midnight_onchain_vm, midnight_storage, midnight_transient_crypto,
        midnight_zswap,
    };
    use midnight_decoding::{DEFAULT_MAX_ITEMS, inspect, read_transaction};

    use super::*;

    #[test]
    fn real_ledger_9_fixture_decodes_to_upstream_transaction_and_computes_its_hash() {
        let bytes = preprod_ledger_9_transaction();
        let tx: Transaction = v9::decode_transaction(&bytes).unwrap();

        let hash: HashOutput = tx.transaction_hash().0;
        assert_eq!(
            to_hex(&hash.0),
            "48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45"
        );
        assert_eq!(hash.0, inspect(&bytes).unwrap().hash);
        assert_eq!(hash.0, read_transaction(&bytes).unwrap().hash);
        assert!(matches!(
            tx,
            midnight_ledger::structure::Transaction::Standard(_)
        ));
    }

    #[test]
    fn all_ledger_9_upstream_crates_are_re_exported() {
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
    fn decoding_ledger_8_bytes_with_v9_typed_decode_names_the_tag_it_was_given() {
        let err = v9::decode_transaction(&preprod_ledger_8_transaction()).unwrap_err();
        assert!(
            matches!(&err, Error::Malformed(reason) if reason.contains(LEDGER_8_TAG) && reason.contains("Ledger 9") && reason.contains("Ledger 8")),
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
            let err = v9::decode_transaction(bytes).unwrap_err();
            assert_eq!(err, Error::NotTagged, "{bytes:?}");
            assert!(!err.is_retryable());
            assert_no_tool_name(&err);
        }

        let unknown = b"midnight:transaction[v99](signature[v9],proof,pedersen-schnorr[v9]):\x01";
        let err = v9::decode_transaction(unknown).unwrap_err();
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
            let err = v9::decode_transaction(bytes).unwrap_err();
            assert!(
                matches!(&err, Error::Malformed(reason) if reason.contains("system transaction") && reason.contains(tag)),
                "{err:?}"
            );
            assert_no_tool_name(&err);
        }
    }

    #[test]
    fn oversized_and_custom_max_size_inputs_return_too_large() {
        let mut oversized = preprod_ledger_9_transaction();
        oversized.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

        let err = v9::decode_transaction(&oversized).unwrap_err();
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

        let real = preprod_ledger_9_transaction();
        let err = v9::decode_transaction_with_max_size(&real, 100).unwrap_err();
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
    fn truncated_and_garbage_ledger_9_bytes_are_malformed() {
        let real = preprod_ledger_9_transaction();
        let err = v9::decode_transaction(&real[..real.len() - 1]).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "{err:?}");
        assert_no_tool_name(&err);

        let mut garbage = LEDGER_9_PREFIX.as_bytes().to_vec();
        garbage.extend([0xfe, 0xff, 0xff, 0xff]);
        let err = v9::decode_transaction(&garbage).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "{err:?}");
        assert_no_tool_name(&err);
    }

    #[test]
    fn deeply_nested_state_does_not_overflow_a_small_caller_stack() {
        use midnight_decoding::typed::v9::midnight_ledger::structure::{
            ContractAction, ContractDeploy, Transaction as LedgerTransaction,
        };
        use midnight_decoding::typed::v9::midnight_onchain_runtime::state::{
            ChargedState, ContractState, StateValue,
        };
        use midnight_decoding::typed::v9::midnight_storage::arena::Sp;
        use midnight_decoding::typed::v9::midnight_storage::storage::Array;

        let nested_tx = |depth: u32, nonce: u8| {
            let base = v9::decode_transaction(&preprod_ledger_9_transaction()).unwrap();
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
            .name("v9-typed-small-stack-valid".into())
            .stack_size(128 << 10)
            .spawn(move || v9::decode_transaction(&valid_bytes))
            .unwrap();
        let tx = caller.join().unwrap().unwrap();
        assert_eq!(tx.transaction_hash().0, expected_hash);

        let (too_deep_bytes, _) = nested_tx(RECURSION_LIMIT + 10, 10);
        let caller = thread::Builder::new()
            .name("v9-typed-small-stack-too-deep".into())
            .stack_size(128 << 10)
            .spawn(move || v9::decode_transaction(&too_deep_bytes))
            .unwrap();
        let err = caller.join().unwrap().unwrap_err();
        assert!(
            matches!(&err, Error::Malformed(reason) if reason.contains("recursion")),
            "{err:?}"
        );
    }

    #[test]
    fn read_item_limits_do_not_apply_to_typed_decode() {
        use midnight_decoding::typed::v9::midnight_coin_structure::coin::{
            UnshieldedTokenType, UserAddress,
        };
        use midnight_decoding::typed::v9::midnight_ledger::structure::{
            Transaction as LedgerTransaction, UnshieldedOffer, UtxoOutput,
        };
        use midnight_decoding::typed::v9::midnight_storage::arena::Sp;
        use midnight_decoding::typed::v9::midnight_storage::storage::Array;

        let base = v9::decode_transaction(&preprod_ledger_9_transaction()).unwrap();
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
            matches!(&read_err, Error::Malformed(reason) if reason.contains("more than")),
            "{read_err:?}"
        );

        // Typed decode returns the upstream transaction; walking it is the
        // caller's responsibility.
        let decoded = v9::decode_transaction(&bytes).unwrap();
        assert_eq!(decoded.transaction_hash().0, expected_hash);
    }
}
