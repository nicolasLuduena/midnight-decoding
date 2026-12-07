//! Typed Ledger 8 transaction decoding tests.

use midnight_decoding::typed::v8 as typed_version;

const VERSION_NAME: &str = "Ledger 8";
const OTHER_VERSION_NAME: &str = "Ledger 9";
const OTHER_TAG: &str = "transaction[v12](signature[v2],proof,pedersen-schnorr[v1])";
const OWN_PREFIX: &str = "midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):";
const EXPECTED_HASH: &str = "ab764653a595a0c67ada025c9cb89d1759bd111f0a5d717cb0aa69c56beafaf9";

fn real_bytes() -> Vec<u8> {
    crate::preprod_ledger_8_transaction()
}

fn other_bytes() -> Vec<u8> {
    crate::preprod_ledger_9_transaction()
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

#[test]
fn written_out_node_guard_returns_limit_exceeded() {
    use midnight_decoding::typed::midnight_serialize::Serializable;
    use midnight_decoding::typed::midnight_storage_core::arena::{TopoSortedNode, TopoSortedNodes};
    use midnight_decoding::{DEFAULT_MAX_WRITTEN_OUT_NODES, Error, Limits};

    // 25 nodes where each node references the previous one twice gives
    // 2^25 - 1 = 33,554,431 written-out nodes (> DEFAULT_MAX_WRITTEN_OUT_NODES)
    // in under 200 bytes.
    let mut nodes = vec![TopoSortedNode {
        child_indices: vec![],
        data: vec![0],
    }];
    for i in 0..24u64 {
        nodes.push(TopoSortedNode {
            child_indices: vec![i, i],
            data: vec![],
        });
    }
    let mut bytes = OWN_PREFIX.as_bytes().to_vec();
    TopoSortedNodes { nodes }.serialize(&mut bytes).unwrap();

    let err = typed_version::decode_transaction(&bytes).unwrap_err();
    assert!(
        matches!(
            &err,
            Error::LimitExceeded(reason)
                if reason.contains("written out in full")
                    && reason.contains(&DEFAULT_MAX_WRITTEN_OUT_NODES.to_string())
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
    crate::common::assert_no_tool_name(&err);

    // Raising max_written_out_nodes through decode_transaction_with_limits lets
    // the graph past the guard into upstream deserialization (where it fails as
    // malformed).
    let mut limits = Limits::default();
    limits.max_written_out_nodes = (1u64 << 25) - 1;
    let err = typed_version::decode_transaction_with_limits(&bytes, limits).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err:?}");
}
