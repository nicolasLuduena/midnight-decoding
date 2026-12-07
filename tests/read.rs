//! Integration tests for reading Midnight transactions through the public
//! `midnight_decoding::read_transaction` and
//! `midnight_decoding::read_transaction_with_limits` entry points.

use midnight_decoding::{
    DEFAULT_MAX_TRANSACTION_SIZE, Error, LedgerVersion, Limits, read_system_transaction,
    read_transaction, read_transaction_with_limits,
};

#[cfg(feature = "ledger-8")]
use midnight_decoding::ContractAction;
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
use midnight_decoding::{
    ActionKind, ContractEvents, DEFAULT_MAX_CHILD_REFS, DEFAULT_MAX_NODES, Part,
    TransactionIdentifier, TransactionKind, inspect,
};
#[cfg(feature = "ledger-9")]
use midnight_decoding::{ContractEvent, EventType};

const LEDGER_8_TAG: &str = "midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):";
const LEDGER_9_TAG: &str = "midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):";

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn many_childless_nodes(tag_prefix: &str, count: u32) -> Vec<u8> {
    use midnight_decoding::typed::midnight_serialize::Serializable;
    use midnight_decoding::typed::midnight_storage_core::arena::{TopoSortedNode, TopoSortedNodes};

    let nodes = TopoSortedNodes {
        nodes: (0..count)
            .map(|i: u32| TopoSortedNode {
                child_indices: vec![],
                data: i.to_le_bytes()[..3].to_vec(),
            })
            .collect(),
    };
    let mut bytes = tag_prefix.as_bytes().to_vec();
    nodes.serialize(&mut bytes).unwrap();
    bytes
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn many_tiny_nodes(tag_prefix: &str, count: usize) -> Vec<u8> {
    use midnight_decoding::typed::midnight_serialize::Serializable;
    use midnight_decoding::typed::midnight_storage_core::arena::{TopoSortedNode, TopoSortedNodes};

    let nodes = TopoSortedNodes {
        nodes: vec![TopoSortedNode::default(); count],
    };
    let mut bytes = tag_prefix.as_bytes().to_vec();
    nodes.serialize(&mut bytes).unwrap();
    bytes
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn fan_out_nodes(tag_prefix: &str, child_refs: usize) -> Vec<u8> {
    use midnight_decoding::typed::midnight_serialize::Serializable;
    use midnight_decoding::typed::midnight_storage_core::arena::{TopoSortedNode, TopoSortedNodes};

    let nodes = TopoSortedNodes {
        nodes: vec![
            TopoSortedNode {
                child_indices: vec![],
                data: vec![0],
            },
            TopoSortedNode {
                child_indices: vec![0; child_refs],
                data: vec![],
            },
        ],
    };
    let mut bytes = tag_prefix.as_bytes().to_vec();
    nodes.serialize(&mut bytes).unwrap();
    bytes
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn node_and_child_ref_counts(tag_prefix: &str, bytes: &[u8]) -> (usize, usize) {
    use midnight_decoding::typed::midnight_serialize::Deserializable;
    use midnight_decoding::typed::midnight_storage_core::arena::TopoSortedNodes;

    let mut body = &bytes[tag_prefix.len()..];
    let graph = TopoSortedNodes::deserialize(&mut body, 0).unwrap();
    let child_refs = graph.nodes.iter().map(|n| n.child_indices.len()).sum();
    (graph.nodes.len(), child_refs)
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn assert_cut_short_is_malformed(tag: &str, tx: &[u8]) {
    for len in (tag.len()..tx.len()).step_by(61).chain([tx.len() - 1]) {
        let err = read_transaction(&tx[..len]).unwrap_err();
        assert!(
            matches!(err, Error::Malformed(_)),
            "{tag} {len} bytes: {err:?}"
        );
        assert_no_tool_name(&err);
    }
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn assert_garbage_after_tag_is_malformed(tag: &str) {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut garbage = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    };

    for len in [1, 8, 64, 4096] {
        let mut bytes = tag.as_bytes().to_vec();
        bytes.extend(garbage(len));

        let err = read_transaction(&bytes).unwrap_err();
        // The node and child-reference limits are decided from the raw node
        // list before full validation. The 4096-byte input happens to claim
        // 859,337,110 child references, so it is refused as over a limit; the
        // shorter ones run out of bytes first and are malformed.
        if len == 4096 {
            assert!(
                matches!(err, Error::LimitExceeded(_)),
                "{tag} {len} bytes: {err:?}"
            );
        } else {
            assert!(
                matches!(err, Error::Malformed(_)),
                "{tag} {len} bytes: {err:?}"
            );
        }
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
fn assert_huge_length_prefix_is_refused(tag: &str) {
    let tag = tag.as_bytes();

    // A node list claiming roughly a billion nodes, followed by nothing:
    // refused before decoding by the storage node count limit.
    let mut nodes = tag.to_vec();
    nodes.extend([0xfe, 0xff, 0xff, 0xff]);
    let err = read_transaction(&nodes).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason) if reason.contains(&DEFAULT_MAX_NODES.to_string())
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    // One node claiming roughly a billion child references, followed by
    // nothing: refused before decoding by the child-reference limit.
    let mut child_refs = tag.to_vec();
    child_refs.extend([0x04, 0xfe, 0xff, 0xff, 0xff]);
    let err = read_transaction(&child_refs).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason) if reason.contains(&DEFAULT_MAX_CHILD_REFS.to_string())
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    // One node without children claiming roughly a billion bytes of data,
    // followed by 16 bytes: passes the node and child-ref limits and is malformed.
    let mut data = tag.to_vec();
    data.extend([0x04, 0x00, 0xfe, 0xff, 0xff, 0xff]);
    data.extend([0xab; 16]);
    let err = read_transaction(&data).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
    assert_no_tool_name(&err);
}

mod common;

use common::{assert_no_tool_name, preprod_ledger_8_transaction, preprod_ledger_9_transaction};

#[test]
fn bytes_without_a_serialization_tag_are_not_a_transaction() {
    for bytes in [
        &b"garbage"[..],
        b"",
        b"midnight:no second colon",
        b"midnight::",
    ] {
        let err = read_transaction(bytes).unwrap_err();
        assert_eq!(err, Error::NotTagged, "{bytes:?}");
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[test]
fn tags_that_are_not_printable_ascii_are_not_tagged() {
    let hostile: &[&[u8]] = &[
        b"midnight:\x1b[2J\x1b[31mforged entry:",
        b"midnight:transaction\nforged:",
        b"midnight:transaction\0hidden:",
        // U+202E (right-to-left override) and U+200B (zero-width space).
        b"midnight:transaction\xe2\x80\xaeforged:",
        b"midnight:transaction\xe2\x80\x8bv9:",
    ];

    for bytes in hostile {
        let tx_err = read_transaction(bytes).unwrap_err();
        assert_eq!(tx_err, Error::NotTagged, "transaction {bytes:?}");
        assert!(!tx_err.is_retryable());
        assert_no_tool_name(&tx_err);

        let sys_err = read_system_transaction(bytes).unwrap_err();
        assert_eq!(sys_err, Error::NotTagged, "system transaction {bytes:?}");
        assert!(!sys_err.is_retryable());
        assert_no_tool_name(&sys_err);
    }
}

#[test]
fn another_ledger_version_is_not_supported_and_named() {
    let mut other =
        b"midnight:transaction[v99](signature[v9],proof,pedersen-schnorr[v9]):".to_vec();
    other.extend([1, 2, 3]);

    let err = read_transaction(&other).unwrap_err();

    assert_eq!(
        err,
        Error::UnsupportedVersion(
            "transaction[v99](signature[v9],proof,pedersen-schnorr[v9])".into()
        )
    );
    assert!(err.to_string().contains("transaction[v99]"), "{err}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn a_tag_that_differs_from_ledger_8_s_after_the_version_is_not_supported() {
    // Ledger 8's `transaction[v9]` paired with Ledger 9's signature type.
    let mut other = b"midnight:transaction[v9](signature[v2],proof,pedersen-schnorr[v1]):".to_vec();
    other.extend(&preprod_ledger_8_transaction()[LEDGER_8_TAG.len()..]);

    let err = read_transaction(&other).unwrap_err();

    assert_eq!(
        err,
        Error::UnsupportedVersion(
            "transaction[v9](signature[v2],proof,pedersen-schnorr[v1])".into()
        )
    );
    assert!(err.to_string().contains("ledger version"), "{err}");
    assert_no_tool_name(&err);
}

#[test]
fn a_tag_that_differs_from_ledger_9_s_after_the_version_is_not_supported() {
    // Ledger 9's `transaction[v12]` paired with Ledger 8's signature type.
    let mut other =
        b"midnight:transaction[v12](signature[v1],proof,pedersen-schnorr[v1]):".to_vec();
    other.extend(&preprod_ledger_9_transaction()[LEDGER_9_TAG.len()..]);

    let err = read_transaction(&other).unwrap_err();
    assert_eq!(
        err,
        Error::UnsupportedVersion(
            "transaction[v12](signature[v1],proof,pedersen-schnorr[v1])".into()
        )
    );
    assert_no_tool_name(&err);
}

#[test]
fn system_transaction_tag_is_refused_by_transaction_reader() {
    for bytes in [
        &b"midnight:system-transaction[v6]:\x01\x02"[..],
        b"midnight:system-transaction[v9]:\x01\x02",
    ] {
        let err = read_transaction(bytes).unwrap_err();
        assert!(
            matches!(&err, Error::Malformed(reason) if reason.contains("system transaction")),
            "{err:?}"
        );
        assert_no_tool_name(&err);
    }
}

#[cfg(not(feature = "ledger-8"))]
#[test]
fn ledger_8_transaction_without_feature_returns_version_not_compiled_in() {
    let err = read_transaction(&preprod_ledger_8_transaction()).unwrap_err();
    assert_eq!(err, Error::VersionNotCompiledIn(LedgerVersion::V8));
    assert!(err.to_string().contains("Ledger 8"), "{err}");
    assert!(err.to_string().contains("ledger-8"), "{err}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[cfg(not(feature = "ledger-9"))]
#[test]
fn ledger_9_transaction_without_feature_returns_version_not_compiled_in() {
    let err = read_transaction(&preprod_ledger_9_transaction()).unwrap_err();
    assert_eq!(err, Error::VersionNotCompiledIn(LedgerVersion::V9));
    assert!(err.to_string().contains("Ledger 9"), "{err}");
    assert!(err.to_string().contains("ledger-9"), "{err}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn a_transaction_larger_than_the_default_cap_is_not_read() {
    for (mut bytes, tag) in [
        (preprod_ledger_8_transaction(), LEDGER_8_TAG),
        (preprod_ledger_9_transaction(), LEDGER_9_TAG),
    ] {
        bytes.resize(DEFAULT_MAX_TRANSACTION_SIZE + 1, 0);

        let err = read_transaction(&bytes).unwrap_err();
        assert_eq!(
            err,
            Error::TooLarge {
                size: DEFAULT_MAX_TRANSACTION_SIZE + 1,
                limit: DEFAULT_MAX_TRANSACTION_SIZE,
            },
            "{tag}"
        );
        assert!(
            err.to_string()
                .contains(&DEFAULT_MAX_TRANSACTION_SIZE.to_string()),
            "{err}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);
    }
}

#[test]
fn caller_can_pass_a_smaller_size_limit() {
    let bytes = preprod_ledger_9_transaction();
    let mut limits = Limits::default();
    limits.max_transaction_size = 100;

    let err = read_transaction_with_limits(&bytes, limits).unwrap_err();
    assert_eq!(
        err,
        Error::TooLarge {
            size: bytes.len(),
            limit: 100,
        }
    );
    assert!(err.to_string().contains("100"), "{err}");
    assert_no_tool_name(&err);
}

#[cfg(feature = "ledger-9")]
mod ledger_9 {
    use super::*;

    #[test]
    fn a_real_ledger_9_transaction_reads_to_its_hash() {
        let bytes = preprod_ledger_9_transaction();
        let tx = read_transaction(&bytes).unwrap();

        // The hash the chain's own `Midnight.TxApplied` event reports for it.
        assert_eq!(
            hex::encode(tx.hash),
            "48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45"
        );
        assert_eq!(tx.hash, inspect(&bytes).unwrap().hash);
        assert_eq!(tx.ledger_version, LedgerVersion::V9);
        assert_eq!(tx.ledger_version.as_u32(), 9);
        assert_eq!(tx.kind, TransactionKind::Standard);
    }

    #[test]
    fn a_real_ledger_9_transaction_names_the_contracts_it_calls_and_their_entry_points() {
        let tx = read_transaction(&preprod_ledger_9_transaction()).unwrap();

        let actions: Vec<_> = tx
            .contract_actions
            .iter()
            .map(|action| {
                (
                    action.kind,
                    hex::encode(action.contract),
                    action.entry_point.as_deref(),
                )
            })
            .collect();

        assert_eq!(
            actions,
            [
                (
                    ActionKind::Call,
                    "68fd36c0f59c3850185ffcf631e885a963f1931093b5497c9b01c0134843b7b7".to_string(),
                    Some("submitNative"),
                ),
                (
                    ActionKind::Call,
                    "798e602d58ca65bae159464f43091bd790b3ef23f10abb49d962bc0efeb00c5e".to_string(),
                    Some("signBidirectional"),
                ),
            ]
        );
    }

    #[test]
    fn a_real_ledger_9_transaction_says_what_its_dust_spends_offer_and_when_it_expires() {
        let tx = read_transaction(&preprod_ledger_9_transaction()).unwrap();

        assert_eq!(tx.dust_actions.spend_count(), 1);
        assert_eq!(tx.dust_actions.fee_offered_by_spends, 994745061203658);
        assert_eq!(tx.dust_actions.registration_count(), 0);
        assert_eq!(tx.dust_actions.fee_allowed_from_registrations, 0);
        assert_eq!(tx.dust_actions.spends[0].segment, 1);
        assert_eq!(tx.dust_actions.spends[0].v_fee, 994745061203658);
        assert_eq!(tx.ttl, Some(1794422618));
        assert_eq!(
            tx.intents.iter().map(|i| i.segment).collect::<Vec<_>>(),
            [1, 59864]
        );
        assert_eq!(tx.identifiers.len(), 2);
        assert!(
            tx.identifiers
                .iter()
                .all(|id| matches!(id, TransactionIdentifier::Merged(_)))
        );
    }

    #[test]
    fn a_real_ledger_9_transaction_without_coins_has_none() {
        let tx = read_transaction(&preprod_ledger_9_transaction()).unwrap();

        assert_eq!(tx.unshielded_inputs, []);
        assert_eq!(tx.unshielded_outputs, []);
        assert_eq!(tx.shielded_offers, []);
    }

    #[test]
    fn the_event_a_real_contract_call_emitted_is_read_off_its_transcript() {
        let tx = read_transaction(&preprod_ledger_9_transaction()).unwrap();

        let data = hex::decode(
            "5369676e4269646972656374696f6e616c4576656e7400000000000000000000\
             014d0e72c05dc8f269d6824639c349aa29a5f5db1fba30ff1b8308d0532c5546\
             00\
             68fd36c0f59c3850185ffcf631e885a963f1931093b5497c9b01c0134843b7b7\
             01",
        )
        .unwrap();

        let event = ContractEvent {
            action: 1,
            part: Part::Guaranteed,
            version: 1,
            event_type: EventType::Misc,
            data,
        };
        assert_eq!(
            tx.contract_events,
            ContractEvents::Read(vec![event.clone()])
        );
        assert_eq!(event.name(), Some("SignBidirectionalEvent"));

        let call = &tx.contract_actions[1];
        assert_eq!(
            hex::encode(call.contract),
            "798e602d58ca65bae159464f43091bd790b3ef23f10abb49d962bc0efeb00c5e"
        );
        assert_eq!(call.entry_point.as_deref(), Some("signBidirectional"));
        assert_eq!(call.segment, 59864);

        assert_eq!(tx.unreadable_logs(), Some(0));
        assert!(
            tx.contract_actions
                .iter()
                .all(|a| a.unreadable_logs == Some(0))
        );
    }

    #[test]
    fn a_cut_short_transaction_is_malformed() {
        assert_cut_short_is_malformed(LEDGER_9_TAG, &preprod_ledger_9_transaction());
    }

    #[test]
    fn garbage_after_a_valid_tag_is_malformed() {
        assert_garbage_after_tag_is_malformed(LEDGER_9_TAG);
    }

    #[test]
    fn a_huge_length_prefix_is_refused_appropriately() {
        assert_huge_length_prefix_is_refused(LEDGER_9_TAG);
    }

    #[test]
    fn eight_hundred_thousand_childless_nodes_are_refused_quickly() {
        use std::time::{Duration, Instant};

        let hostile = many_childless_nodes(LEDGER_9_TAG, 800_000);
        assert!(
            hostile.len() <= DEFAULT_MAX_TRANSACTION_SIZE,
            "{} bytes",
            hostile.len()
        );

        let start = Instant::now();
        let read_err = read_transaction(&hostile).unwrap_err();
        let read_took = start.elapsed();
        assert!(
            matches!(
                &read_err,
                Error::LimitExceeded(reason)
                    if reason.contains("800000")
                        && reason.contains(&DEFAULT_MAX_NODES.to_string())
            ),
            "{read_err:?}"
        );
        assert!(!read_err.is_retryable());
        assert!(read_took < Duration::from_secs(2), "took {read_took:?}");
        assert_no_tool_name(&read_err);

        let start = Instant::now();
        let typed_err = midnight_decoding::typed::v9::decode_transaction(&hostile).unwrap_err();
        let typed_took = start.elapsed();
        assert!(
            matches!(
                &typed_err,
                Error::LimitExceeded(reason)
                    if reason.contains("800000")
                        && reason.contains(&DEFAULT_MAX_NODES.to_string())
            ),
            "{typed_err:?}"
        );
        assert!(!typed_err.is_retryable());
        assert!(typed_took < Duration::from_secs(2), "took {typed_took:?}");
        assert_no_tool_name(&typed_err);

        let typed_custom_err =
            midnight_decoding::typed::v9::decode_transaction_with_max_size(&hostile, hostile.len())
                .unwrap_err();
        assert_eq!(typed_custom_err, typed_err);

        // Exact boundary: DEFAULT_MAX_NODES + 1 real 2-byte tiny nodes present
        // in the bytes is also refused on both paths.
        let over_nodes = DEFAULT_MAX_NODES + 1;
        let tiny_hostile = many_tiny_nodes(LEDGER_9_TAG, over_nodes);
        assert!(tiny_hostile.len() <= DEFAULT_MAX_TRANSACTION_SIZE);
        let read_tiny_err = read_transaction(&tiny_hostile).unwrap_err();
        assert!(
            matches!(
                &read_tiny_err,
                Error::LimitExceeded(reason)
                    if reason.contains(&over_nodes.to_string())
                        && reason.contains(&DEFAULT_MAX_NODES.to_string())
            ),
            "{read_tiny_err:?}"
        );
        let typed_tiny_err =
            midnight_decoding::typed::v9::decode_transaction(&tiny_hostile).unwrap_err();
        assert_eq!(typed_tiny_err, read_tiny_err);
    }

    #[test]
    fn hostile_fan_out_child_refs_are_refused_quickly_for_ledger_9() {
        use std::time::{Duration, Instant};

        let over_refs = DEFAULT_MAX_CHILD_REFS + 1;
        let hostile = fan_out_nodes(LEDGER_9_TAG, over_refs);
        assert!(
            hostile.len() <= DEFAULT_MAX_TRANSACTION_SIZE,
            "{} bytes",
            hostile.len()
        );

        let start = Instant::now();
        let read_err = read_transaction(&hostile).unwrap_err();
        let read_took = start.elapsed();
        assert!(
            matches!(
                &read_err,
                Error::LimitExceeded(reason)
                    if reason.contains(&over_refs.to_string())
                        && reason.contains(&DEFAULT_MAX_CHILD_REFS.to_string())
            ),
            "{read_err:?}"
        );
        assert!(!read_err.is_retryable());
        assert!(read_took < Duration::from_secs(2), "took {read_took:?}");
        assert_no_tool_name(&read_err);

        let start = Instant::now();
        let typed_err = midnight_decoding::typed::v9::decode_transaction(&hostile).unwrap_err();
        let typed_took = start.elapsed();
        assert_eq!(typed_err, read_err);
        assert!(typed_took < Duration::from_secs(2), "took {typed_took:?}");

        let typed_max_size_err =
            midnight_decoding::typed::v9::decode_transaction_with_max_size(&hostile, hostile.len())
                .unwrap_err();
        assert_eq!(typed_max_size_err, typed_err);

        let typed_limits_err = midnight_decoding::typed::v9::decode_transaction_with_limits(
            &hostile,
            Limits::default(),
        )
        .unwrap_err();
        assert_eq!(typed_limits_err, typed_err);
    }

    #[test]
    fn caller_can_configure_and_raise_max_nodes_for_ledger_9() {
        use midnight_decoding::typed::midnight_serialize::Serializable;

        let bytes = preprod_ledger_9_transaction();
        let (count, _) = node_and_child_ref_counts(LEDGER_9_TAG, &bytes);
        assert!(count > 10);

        let mut limits = Limits::default();
        limits.max_nodes = count - 1;
        let too_tight = read_transaction_with_limits(&bytes, limits).unwrap_err();
        assert!(
            matches!(
                &too_tight,
                Error::LimitExceeded(reason)
                    if reason.contains(&count.to_string())
                        && reason.contains(&(count - 1).to_string())
            ),
            "{too_tight:?}"
        );
        assert!(!too_tight.is_retryable());
        assert_no_tool_name(&too_tight);
        let typed_too_tight =
            midnight_decoding::typed::v9::decode_transaction_with_limits(&bytes, limits)
                .unwrap_err();
        assert_eq!(typed_too_tight, too_tight);

        let mut limits = Limits::default();
        limits.max_nodes = count;
        let exact = read_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(exact.ledger_version, LedgerVersion::V9);
        let typed_exact =
            midnight_decoding::typed::v9::decode_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(typed_exact.transaction_hash().0.0, exact.hash);

        // A payload claiming DEFAULT_MAX_NODES + 1 nodes is refused by default,
        // and passes the node check (failing as malformed on the truncated body)
        // when the caller raises max_nodes.
        let mut above_default = LEDGER_9_TAG.as_bytes().to_vec();
        ((DEFAULT_MAX_NODES + 1) as u32)
            .serialize(&mut above_default)
            .unwrap();
        let default_err = read_transaction(&above_default).unwrap_err();
        assert!(
            matches!(&default_err, Error::LimitExceeded(_)),
            "{default_err:?}"
        );
        let typed_default_err =
            midnight_decoding::typed::v9::decode_transaction(&above_default).unwrap_err();
        assert_eq!(typed_default_err, default_err);

        let mut limits = Limits::default();
        limits.max_nodes = DEFAULT_MAX_NODES + 1;
        let raised_err = read_transaction_with_limits(&above_default, limits).unwrap_err();
        assert!(matches!(&raised_err, Error::Malformed(_)), "{raised_err:?}");
        let typed_raised_err =
            midnight_decoding::typed::v9::decode_transaction_with_limits(&above_default, limits)
                .unwrap_err();
        assert!(
            matches!(&typed_raised_err, Error::Malformed(_)),
            "{typed_raised_err:?}"
        );
    }

    #[test]
    fn caller_can_configure_and_raise_max_child_refs_for_ledger_9() {
        use midnight_decoding::typed::midnight_serialize::Serializable;

        let bytes = preprod_ledger_9_transaction();
        let (_, refs) = node_and_child_ref_counts(LEDGER_9_TAG, &bytes);
        assert!(refs > 10);

        let mut limits = Limits::default();
        limits.max_child_refs = refs - 1;
        let too_tight = read_transaction_with_limits(&bytes, limits).unwrap_err();
        assert!(
            matches!(
                &too_tight,
                Error::LimitExceeded(reason)
                    if reason.contains(&refs.to_string())
                        && reason.contains(&(refs - 1).to_string())
            ),
            "{too_tight:?}"
        );
        assert!(!too_tight.is_retryable());
        assert_no_tool_name(&too_tight);
        let typed_too_tight =
            midnight_decoding::typed::v9::decode_transaction_with_limits(&bytes, limits)
                .unwrap_err();
        assert_eq!(typed_too_tight, too_tight);

        let mut limits = Limits::default();
        limits.max_child_refs = refs;
        let exact = read_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(exact.ledger_version, LedgerVersion::V9);
        let typed_exact =
            midnight_decoding::typed::v9::decode_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(typed_exact.transaction_hash().0.0, exact.hash);

        // Raising max_child_refs past DEFAULT_MAX_CHILD_REFS changes the
        // outcome from LimitExceeded to upstream's Malformed for both Read and
        // typed decode.
        let mut above_default = LEDGER_9_TAG.as_bytes().to_vec();
        1u32.serialize(&mut above_default).unwrap();
        ((DEFAULT_MAX_CHILD_REFS + 1) as u32)
            .serialize(&mut above_default)
            .unwrap();
        assert!(matches!(
            read_transaction(&above_default),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v9::decode_transaction(&above_default),
            Err(Error::LimitExceeded(_))
        ));

        let mut limits = Limits::default();
        limits.max_child_refs = DEFAULT_MAX_CHILD_REFS + 1;
        assert!(matches!(
            read_transaction_with_limits(&above_default, limits),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v9::decode_transaction_with_limits(&above_default, limits),
            Err(Error::Malformed(_))
        ));

        // Same on a complete 2-node fan-out graph when crossing a configured limit.
        let small_fan_out = fan_out_nodes(LEDGER_9_TAG, 16);
        let mut limits = Limits::default();
        limits.max_child_refs = 15;
        assert!(matches!(
            read_transaction_with_limits(&small_fan_out, limits),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v9::decode_transaction_with_limits(&small_fan_out, limits),
            Err(Error::LimitExceeded(_))
        ));
        limits.max_child_refs = 16;
        assert!(matches!(
            read_transaction_with_limits(&small_fan_out, limits),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v9::decode_transaction_with_limits(&small_fan_out, limits),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn caller_custom_limits_apply_to_real_ledger_9_transaction() {
        let bytes = preprod_ledger_9_transaction();

        // The real Ledger 9 transaction has 5 items: 2 intents, 2 calls, 1 Dust spend.
        let mut limits = Limits::default();
        limits.max_items = 4;
        let too_few_items = read_transaction_with_limits(&bytes, limits).unwrap_err();
        assert!(
            matches!(&too_few_items, Error::LimitExceeded(reason) if reason.contains("more than 4")),
            "{too_few_items:?}"
        );
        assert!(!too_few_items.is_retryable());
        assert_no_tool_name(&too_few_items);

        let mut limits = Limits::default();
        limits.max_items = 5;
        let exact_items = read_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(exact_items.contract_actions.len(), 2);

        // Tight transcript operation limit leaves events refused while returning
        // the rest of the transaction.
        let mut limits = Limits::default();
        limits.max_transcript_ops = 1;
        let refused_ops = read_transaction_with_limits(&bytes, limits).unwrap();
        assert!(
            matches!(&refused_ops.contract_events, ContractEvents::Refused(reason) if reason.contains("1 operation limit")),
            "{:?}",
            refused_ops.contract_events
        );
        assert_eq!(refused_ops.contract_actions.len(), 2);
        assert_eq!(refused_ops.unreadable_logs(), None);

        // Tight logged-bytes limit leaves events refused while returning the
        // rest of the transaction.
        let mut limits = Limits::default();
        limits.max_logged_bytes = 1;
        let refused_logged = read_transaction_with_limits(&bytes, limits).unwrap();
        assert!(
            matches!(&refused_logged.contract_events, ContractEvents::Refused(reason) if reason.contains("1-byte limit")),
            "{:?}",
            refused_logged.contract_events
        );
        assert_eq!(refused_logged.contract_actions.len(), 2);
        assert_eq!(refused_logged.unreadable_logs(), None);
    }
}

#[cfg(feature = "ledger-8")]
mod ledger_8 {
    use super::*;

    #[test]
    fn a_real_ledger_8_transaction_reads_to_its_hash() {
        let bytes = preprod_ledger_8_transaction();
        let tx = read_transaction(&bytes).unwrap();

        assert_eq!(
            hex::encode(tx.hash),
            "ab764653a595a0c67ada025c9cb89d1759bd111f0a5d717cb0aa69c56beafaf9"
        );
        assert_eq!(tx.hash, inspect(&bytes).unwrap().hash);
        assert_eq!(tx.ledger_version, LedgerVersion::V8);
        assert_eq!(tx.ledger_version.as_u32(), 8);
        assert_eq!(tx.kind, TransactionKind::Standard);
    }

    #[test]
    fn a_real_ledger_8_transaction_names_the_contract_it_calls_and_its_entry_point() {
        let tx = read_transaction(&preprod_ledger_8_transaction()).unwrap();

        assert_eq!(
            tx.contract_actions,
            [ContractAction {
                segment: 38404,
                parts: vec![Part::Guaranteed],
                kind: ActionKind::Call,
                contract: hex::decode(
                    "b7a3e8c3ec8b93abbaaa1520e6ca8f86aaa4f42cd6e9cc37114a3fe302c220ba"
                )
                .unwrap()
                .try_into()
                .unwrap(),
                entry_point: Some("attest".into()),
                unreadable_logs: None,
                initial_state: None,
                maintenance_update: None,
            }]
        );
    }

    #[test]
    fn a_real_ledger_8_transaction_says_what_its_dust_spend_offers_and_when_it_expires() {
        let tx = read_transaction(&preprod_ledger_8_transaction()).unwrap();

        assert_eq!(tx.dust_actions.spend_count(), 1);
        assert_eq!(tx.dust_actions.fee_offered_by_spends, 300000000000001);
        assert_eq!(tx.dust_actions.registration_count(), 0);
        assert_eq!(tx.dust_actions.fee_allowed_from_registrations, 0);
        assert_eq!(tx.dust_actions.spends[0].segment, 42116);
        assert_eq!(tx.dust_actions.spends[0].v_fee, 300000000000001);
        assert_eq!(tx.ttl, Some(1794226682));
        assert_eq!(
            tx.intents.iter().map(|i| i.segment).collect::<Vec<_>>(),
            [38404, 42116]
        );
        assert_eq!(tx.identifiers.len(), 2);
        assert!(
            tx.identifiers
                .iter()
                .all(|id| matches!(id, TransactionIdentifier::Merged(_)))
        );
        assert_eq!(tx.unshielded_inputs, []);
        assert_eq!(tx.unshielded_outputs, []);
        assert_eq!(tx.shielded_offers, []);
    }

    #[test]
    fn a_real_ledger_8_transaction_reports_its_logs_as_untyped() {
        let tx = read_transaction(&preprod_ledger_8_transaction()).unwrap();

        assert_eq!(tx.contract_events, ContractEvents::Untyped);
        assert_eq!(tx.contract_events.events(), []);
        assert_eq!(tx.unreadable_logs(), None);
    }

    #[test]
    fn a_cut_short_ledger_8_transaction_is_malformed() {
        assert_cut_short_is_malformed(LEDGER_8_TAG, &preprod_ledger_8_transaction());
    }

    #[test]
    fn garbage_after_a_valid_ledger_8_tag_is_malformed() {
        assert_garbage_after_tag_is_malformed(LEDGER_8_TAG);
    }

    #[test]
    fn a_huge_length_prefix_for_ledger_8_is_refused_appropriately() {
        assert_huge_length_prefix_is_refused(LEDGER_8_TAG);
    }

    #[test]
    fn eight_hundred_thousand_childless_nodes_are_refused_quickly() {
        use std::time::{Duration, Instant};

        let hostile = many_childless_nodes(LEDGER_8_TAG, 800_000);
        assert!(
            hostile.len() <= DEFAULT_MAX_TRANSACTION_SIZE,
            "{} bytes",
            hostile.len()
        );

        let start = Instant::now();
        let read_err = read_transaction(&hostile).unwrap_err();
        let read_took = start.elapsed();
        assert!(
            matches!(
                &read_err,
                Error::LimitExceeded(reason)
                    if reason.contains("800000")
                        && reason.contains(&DEFAULT_MAX_NODES.to_string())
            ),
            "{read_err:?}"
        );
        assert!(!read_err.is_retryable());
        assert!(read_took < Duration::from_secs(2), "took {read_took:?}");
        assert_no_tool_name(&read_err);

        let start = Instant::now();
        let typed_err = midnight_decoding::typed::v8::decode_transaction(&hostile).unwrap_err();
        let typed_took = start.elapsed();
        assert!(
            matches!(
                &typed_err,
                Error::LimitExceeded(reason)
                    if reason.contains("800000")
                        && reason.contains(&DEFAULT_MAX_NODES.to_string())
            ),
            "{typed_err:?}"
        );
        assert!(!typed_err.is_retryable());
        assert!(typed_took < Duration::from_secs(2), "took {typed_took:?}");
        assert_no_tool_name(&typed_err);

        let typed_custom_err =
            midnight_decoding::typed::v8::decode_transaction_with_max_size(&hostile, hostile.len())
                .unwrap_err();
        assert_eq!(typed_custom_err, typed_err);

        // Exact boundary: DEFAULT_MAX_NODES + 1 real 2-byte tiny nodes present
        // in the bytes is also refused on both paths.
        let over_nodes = DEFAULT_MAX_NODES + 1;
        let tiny_hostile = many_tiny_nodes(LEDGER_8_TAG, over_nodes);
        assert!(tiny_hostile.len() <= DEFAULT_MAX_TRANSACTION_SIZE);
        let read_tiny_err = read_transaction(&tiny_hostile).unwrap_err();
        assert!(
            matches!(
                &read_tiny_err,
                Error::LimitExceeded(reason)
                    if reason.contains(&over_nodes.to_string())
                        && reason.contains(&DEFAULT_MAX_NODES.to_string())
            ),
            "{read_tiny_err:?}"
        );
        let typed_tiny_err =
            midnight_decoding::typed::v8::decode_transaction(&tiny_hostile).unwrap_err();
        assert_eq!(typed_tiny_err, read_tiny_err);
    }

    #[test]
    fn hostile_fan_out_child_refs_are_refused_quickly_for_ledger_8() {
        use std::time::{Duration, Instant};

        let over_refs = DEFAULT_MAX_CHILD_REFS + 1;
        let hostile = fan_out_nodes(LEDGER_8_TAG, over_refs);
        assert!(
            hostile.len() <= DEFAULT_MAX_TRANSACTION_SIZE,
            "{} bytes",
            hostile.len()
        );

        let start = Instant::now();
        let read_err = read_transaction(&hostile).unwrap_err();
        let read_took = start.elapsed();
        assert!(
            matches!(
                &read_err,
                Error::LimitExceeded(reason)
                    if reason.contains(&over_refs.to_string())
                        && reason.contains(&DEFAULT_MAX_CHILD_REFS.to_string())
            ),
            "{read_err:?}"
        );
        assert!(!read_err.is_retryable());
        assert!(read_took < Duration::from_secs(2), "took {read_took:?}");
        assert_no_tool_name(&read_err);

        let start = Instant::now();
        let typed_err = midnight_decoding::typed::v8::decode_transaction(&hostile).unwrap_err();
        let typed_took = start.elapsed();
        assert_eq!(typed_err, read_err);
        assert!(typed_took < Duration::from_secs(2), "took {typed_took:?}");

        let typed_max_size_err =
            midnight_decoding::typed::v8::decode_transaction_with_max_size(&hostile, hostile.len())
                .unwrap_err();
        assert_eq!(typed_max_size_err, typed_err);

        let typed_limits_err = midnight_decoding::typed::v8::decode_transaction_with_limits(
            &hostile,
            Limits::default(),
        )
        .unwrap_err();
        assert_eq!(typed_limits_err, typed_err);
    }

    #[test]
    fn caller_can_configure_and_raise_max_nodes_for_ledger_8() {
        use midnight_decoding::typed::midnight_serialize::Serializable;

        let bytes = preprod_ledger_8_transaction();
        let (count, _) = node_and_child_ref_counts(LEDGER_8_TAG, &bytes);
        assert!(count > 10);

        let mut limits = Limits::default();
        limits.max_nodes = count - 1;
        let too_tight = read_transaction_with_limits(&bytes, limits).unwrap_err();
        assert!(
            matches!(
                &too_tight,
                Error::LimitExceeded(reason)
                    if reason.contains(&count.to_string())
                        && reason.contains(&(count - 1).to_string())
            ),
            "{too_tight:?}"
        );
        assert!(!too_tight.is_retryable());
        assert_no_tool_name(&too_tight);
        let typed_too_tight =
            midnight_decoding::typed::v8::decode_transaction_with_limits(&bytes, limits)
                .unwrap_err();
        assert_eq!(typed_too_tight, too_tight);

        let mut limits = Limits::default();
        limits.max_nodes = count;
        let exact = read_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(exact.ledger_version, LedgerVersion::V8);
        let typed_exact =
            midnight_decoding::typed::v8::decode_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(typed_exact.transaction_hash().0.0, exact.hash);

        // A payload claiming DEFAULT_MAX_NODES + 1 nodes is refused by default,
        // and passes the node check (failing as malformed on the truncated body)
        // when the caller raises max_nodes.
        let mut above_default = LEDGER_8_TAG.as_bytes().to_vec();
        ((DEFAULT_MAX_NODES + 1) as u32)
            .serialize(&mut above_default)
            .unwrap();
        let default_err = read_transaction(&above_default).unwrap_err();
        assert!(
            matches!(&default_err, Error::LimitExceeded(_)),
            "{default_err:?}"
        );
        let typed_default_err =
            midnight_decoding::typed::v8::decode_transaction(&above_default).unwrap_err();
        assert_eq!(typed_default_err, default_err);

        let mut limits = Limits::default();
        limits.max_nodes = DEFAULT_MAX_NODES + 1;
        let raised_err = read_transaction_with_limits(&above_default, limits).unwrap_err();
        assert!(matches!(&raised_err, Error::Malformed(_)), "{raised_err:?}");
        let typed_raised_err =
            midnight_decoding::typed::v8::decode_transaction_with_limits(&above_default, limits)
                .unwrap_err();
        assert!(
            matches!(&typed_raised_err, Error::Malformed(_)),
            "{typed_raised_err:?}"
        );
    }

    #[test]
    fn caller_can_configure_and_raise_max_child_refs_for_ledger_8() {
        use midnight_decoding::typed::midnight_serialize::Serializable;

        let bytes = preprod_ledger_8_transaction();
        let (_, refs) = node_and_child_ref_counts(LEDGER_8_TAG, &bytes);
        assert!(refs > 10);

        let mut limits = Limits::default();
        limits.max_child_refs = refs - 1;
        let too_tight = read_transaction_with_limits(&bytes, limits).unwrap_err();
        assert!(
            matches!(
                &too_tight,
                Error::LimitExceeded(reason)
                    if reason.contains(&refs.to_string())
                        && reason.contains(&(refs - 1).to_string())
            ),
            "{too_tight:?}"
        );
        assert!(!too_tight.is_retryable());
        assert_no_tool_name(&too_tight);
        let typed_too_tight =
            midnight_decoding::typed::v8::decode_transaction_with_limits(&bytes, limits)
                .unwrap_err();
        assert_eq!(typed_too_tight, too_tight);

        let mut limits = Limits::default();
        limits.max_child_refs = refs;
        let exact = read_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(exact.ledger_version, LedgerVersion::V8);
        let typed_exact =
            midnight_decoding::typed::v8::decode_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(typed_exact.transaction_hash().0.0, exact.hash);

        // Raising max_child_refs past DEFAULT_MAX_CHILD_REFS changes the
        // outcome from LimitExceeded to upstream's Malformed for both Read and
        // typed decode.
        let mut above_default = LEDGER_8_TAG.as_bytes().to_vec();
        1u32.serialize(&mut above_default).unwrap();
        ((DEFAULT_MAX_CHILD_REFS + 1) as u32)
            .serialize(&mut above_default)
            .unwrap();
        assert!(matches!(
            read_transaction(&above_default),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v8::decode_transaction(&above_default),
            Err(Error::LimitExceeded(_))
        ));

        let mut limits = Limits::default();
        limits.max_child_refs = DEFAULT_MAX_CHILD_REFS + 1;
        assert!(matches!(
            read_transaction_with_limits(&above_default, limits),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v8::decode_transaction_with_limits(&above_default, limits),
            Err(Error::Malformed(_))
        ));

        // Same on a complete 2-node fan-out graph when crossing a configured limit.
        let small_fan_out = fan_out_nodes(LEDGER_8_TAG, 16);
        let mut limits = Limits::default();
        limits.max_child_refs = 15;
        assert!(matches!(
            read_transaction_with_limits(&small_fan_out, limits),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v8::decode_transaction_with_limits(&small_fan_out, limits),
            Err(Error::LimitExceeded(_))
        ));
        limits.max_child_refs = 16;
        assert!(matches!(
            read_transaction_with_limits(&small_fan_out, limits),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            midnight_decoding::typed::v8::decode_transaction_with_limits(&small_fan_out, limits),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn caller_custom_limits_apply_to_real_ledger_8_transaction() {
        let bytes = preprod_ledger_8_transaction();

        // The real Ledger 8 transaction has 4 items: 2 intents, 1 call, 1 Dust spend.
        let mut limits = Limits::default();
        limits.max_items = 3;
        let too_few_items = read_transaction_with_limits(&bytes, limits).unwrap_err();
        assert!(
            matches!(&too_few_items, Error::LimitExceeded(reason) if reason.contains("more than 3")),
            "{too_few_items:?}"
        );
        assert!(!too_few_items.is_retryable());
        assert_no_tool_name(&too_few_items);

        let mut limits = Limits::default();
        limits.max_items = 4;
        let exact_items = read_transaction_with_limits(&bytes, limits).unwrap();
        assert_eq!(exact_items.contract_actions.len(), 1);
    }
}

#[cfg(all(feature = "ledger-8", feature = "ledger-9"))]
#[test]
fn each_ledger_version_is_read_by_the_crates_its_tag_names() {
    assert_eq!(
        read_transaction(&preprod_ledger_9_transaction())
            .unwrap()
            .ledger_version,
        LedgerVersion::V9
    );
    assert_eq!(
        read_transaction(&preprod_ledger_8_transaction())
            .unwrap()
            .ledger_version,
        LedgerVersion::V8
    );

    // The tag alone picks the crates. The Ledger 8 transaction's body,
    // which happens to be valid Ledger 9 too, reads as Ledger 9 under Ledger
    // 9's tag. The Ledger 9 transaction's body is not valid Ledger 8.
    let mut ledger_8_as_9 = LEDGER_9_TAG.as_bytes().to_vec();
    ledger_8_as_9.extend(&preprod_ledger_8_transaction()[LEDGER_8_TAG.len()..]);
    assert_eq!(
        read_transaction(&ledger_8_as_9).unwrap().ledger_version,
        LedgerVersion::V9
    );

    let mut ledger_9_as_8 = LEDGER_8_TAG.as_bytes().to_vec();
    ledger_9_as_8.extend(&preprod_ledger_9_transaction()[LEDGER_9_TAG.len()..]);
    let err = read_transaction(&ledger_9_as_8).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
    assert_no_tool_name(&err);
}
