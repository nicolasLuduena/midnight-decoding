//! Constructed Ledger 8 transaction tests, built from the real Ledger 8
//! preprod transaction using the pinned Ledger 8 crates.
//!
//! Besides the tests shared across ledger versions, Ledger 8 has its own
//! pre-decode guard tests verifying that storage node graphs with too many
//! written-out nodes are refused from the raw bytes before the Ledger 8
//! crates walk them.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use midnight_base_crypto::schnorr::{SigningKey, VerifyingKey};
use midnight_coin_structure_v8 as coin_structure;
use midnight_decoding::{
    ContractEvents, DEFAULT_MAX_WRITTEN_OUT_NODES, LedgerVersion, Limits,
    read_transaction_with_limits,
};
use midnight_ledger_v8 as ledger;
use midnight_onchain_runtime_v8 as onchain_runtime;
use midnight_serialize::{Deserializable, Serializable};
use midnight_storage_v8 as storage;
use midnight_transient_crypto_v8 as transient_crypto;
use midnight_zswap_v8 as zswap;

use ledger::structure::UtxoOutput;
use onchain_runtime::ops::Op;
use onchain_runtime::state::StateValue;
use storage::DefaultDB;
use storage::arena::{Sp, TopoSortedNode, TopoSortedNodes};
use storage::merkle_patricia_trie::Node;
use storage::storable::SizeAnn;
use storage::storage::Array;

const LEDGER_8_TAG: &str = "midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):";

/// Signature type for Ledger 8 transactions (Schnorr only).
type Signature = midnight_base_crypto::schnorr::Signature;

/// Ledger version expected from reading Ledger 8 transactions.
const LEDGER_VERSION: LedgerVersion = LedgerVersion::V8;

/// Segment of the real fixture's contract-calling intent.
const SEGMENT: u16 = 38404;

/// Number of contract calls made by that intent.
const CALLS: usize = 1;

/// Entry point of the call in the fixture.
const ENTRY_POINT: &str = "attest";

/// Segment of the real fixture's Dust-spending intent.
const DUST_SEGMENT: u16 = 42116;

/// Total item count in the real fixture: 2 intents, 1 call, 1 Dust spend.
const REAL_ITEMS: usize = 4;

/// Dust fee offered by the real fixture's single Dust spend.
const REAL_FEE: u128 = 300000000000001;

/// Unreadable log count for an action in Ledger 8 (`None`, because Ledger 8
/// logs are untyped).
const LOGS_OF_NONE: Option<u32> = None;

/// Raw bytes of the real Ledger 8 preprod transaction.
fn real_bytes() -> Vec<u8> {
    crate::common::preprod_ledger_8_transaction()
}

/// Stand-in signing key for constructed unshielded coins and registrations.
/// Ledger 8 uses Schnorr keys only.
fn key() -> VerifyingKey {
    SigningKey::from_bytes(&[1; 32]).unwrap().verifying_key()
}

/// Stand-in versioned verifier key for constructed maintenance updates.
fn dummy_verifier_key() -> ledger::structure::ContractOperationVersionedVerifierKey {
    let vk = transient_crypto::proofs::VerifierKey::deserialize(&mut &[0u8][..], 0).unwrap();
    ledger::structure::ContractOperationVersionedVerifierKey::V3(vk)
}

/// Decodes `bytes` with the default typed Ledger 8 decoder and returns its
/// transaction hash.
fn decode_typed_hash(bytes: &[u8]) -> Result<[u8; 32], midnight_decoding::Error> {
    midnight_decoding::typed::v8::decode_transaction(bytes).map(|tx| tx.transaction_hash().0.0)
}

// Shared test body compiled once per ledger version.
#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;

use shared::*;

/// Substring expected when a Ledger 8 transaction's written-out storage nodes
/// exceed the pre-decode guard limit.
const TOO_MANY_NODES: &str = "written out in full";

#[test]
fn a_small_transaction_that_repeats_one_action_a_million_times_is_refused_quickly() {
    // 4,096 copies of the real action in each of 256 intents: 1,048,576
    // actions in a few kilobytes via structural sharing. Written out in full,
    // they exceed the storage node guard and are refused before the Ledger 8
    // crates decode them.
    let actions = repeated(real_action(), 4096);
    let bytes = standard_bytes(with_intents(SEGMENT, 100..356, |intent| {
        intent.actions = actions.clone()
    }));
    assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());

    let (result, took) = timed_read(&bytes);

    assert!(refused(&result, TOO_MANY_NODES), "{:?}", result.map(|_| ()));
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

/// Content-addressed storage DAG where identical subtrees share one node id.
#[derive(Default)]
struct Graph {
    nodes: Vec<(Vec<u8>, Vec<usize>)>,
    ids: HashMap<(Vec<u8>, Vec<usize>), usize>,
}

impl Graph {
    fn node(&mut self, data: Vec<u8>, children: Vec<usize>) -> usize {
        let key = (data, children);
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        self.nodes.push(key.clone());
        self.ids.insert(key, self.nodes.len() - 1);
        self.nodes.len() - 1
    }

    /// Inserts all nodes of `list` and returns its root node id.
    fn add(&mut self, list: &TopoSortedNodes) -> usize {
        let mut ids = vec![];
        for node in &list.nodes {
            let children = node.child_indices.iter().map(|i| ids[*i as usize]);
            ids.push(self.node(node.data.clone(), children.collect()));
        }
        *ids.last().unwrap()
    }

    /// Replaces every occurrence of `from` with `to` in the subgraph under `at`.
    fn replace(&mut self, at: usize, from: usize, to: usize) -> usize {
        if at == from {
            return to;
        }
        let (data, children) = self.nodes[at].clone();
        let children = children
            .into_iter()
            .map(|child| self.replace(child, from, to))
            .collect();
        self.node(data, children)
    }

    /// Serializes the subgraph under `root` in the ledger's topological order
    /// (children before parents, root last).
    fn list(&self, root: usize) -> TopoSortedNodes {
        let mut incoming: HashMap<usize, usize> = HashMap::new();
        let mut seen = HashSet::new();
        let mut frontier = vec![root];
        while let Some(node) = frontier.pop() {
            if !seen.insert(node) {
                continue;
            }
            for child in &self.nodes[node].1 {
                *incoming.entry(*child).or_default() += 1;
                frontier.push(*child);
            }
        }

        let mut order: HashMap<usize, usize> = HashMap::new();
        let mut ready = vec![root];
        while let Some(node) = ready.pop() {
            if order.contains_key(&node) {
                continue;
            }
            order.insert(node, order.len());
            for child in &self.nodes[node].1 {
                let count = incoming.get_mut(child).unwrap();
                *count -= 1;
                if *count == 0 {
                    ready.push(*child);
                }
            }
        }

        let last = order.len() - 1;
        let mut nodes = vec![TopoSortedNode::default(); order.len()];
        for (node, at) in &order {
            nodes[last - at] = TopoSortedNode {
                child_indices: self.nodes[*node]
                    .1
                    .iter()
                    .map(|child| (last - order[child]) as u64)
                    .collect(),
                data: self.nodes[*node].0.clone(),
            };
        }
        TopoSortedNodes { nodes }
    }
}

type Trie = Sp<Node<UtxoOutput, DefaultDB, SizeAnn>, DefaultDB>;

/// A trie node paired with the number of copies it contains.
type Sized = (Trie, u64);

/// Builds a leaf (when no children are populated) or a branch holding `value`
/// and `children`.
fn holding(value: &Sp<UtxoOutput, DefaultDB>, children: [Sized; 16]) -> Sized {
    let under: u64 = children.iter().map(|(_, size)| size).sum();
    let filled = children.iter().filter(|(_, size)| *size > 0).count();
    assert_ne!(filled, 1, "a node with one child is not built here");

    let node = if under == 0 {
        Node::Leaf {
            ann: SizeAnn(1),
            value: value.clone(),
        }
    } else {
        Node::MidBranchLeaf {
            ann: SizeAnn(1 + under),
            value: value.clone(),
            child: Sp::new(Node::Branch {
                ann: SizeAnn(under),
                children: Box::new(children.map(|(child, _)| child)),
            }),
        }
    };

    (Sp::new(node), 1 + under)
}

/// Builds the trie for an `Array` of `count` copies of `item` directly,
/// sharing every distinct subtree so even 2^60 copies take only a few dozen
/// nodes. Counts that require a single-child node (such as 2 or 17) are not
/// supported.
fn copies_tree(item: &UtxoOutput, count: u64) -> Trie {
    let value = Sp::new(item.clone());
    let empty = || (Sp::new(Node::Empty), 0);

    let mut digits = vec![];
    let mut rest = count;
    while rest > 0 {
        digits.insert(0, (rest % 16) as usize);
        rest /= 16;
    }
    let length = digits.len();

    // `full[r]`: copies under a key plus every key extending it by up to
    // `r - 1` more base-16 digits.
    let mut full: Vec<Sized> = vec![empty()];
    for r in 1..=length {
        let below = full[r - 1].clone();
        full.push(holding(&value, std::array::from_fn(|_| below.clone())));
    }

    // Node at the first `at` digits of `count`, constructed bottom-up.
    let mut partial: Option<Sized> = None;
    for at in (0..length).rev() {
        let children = std::array::from_fn(|digit| {
            if at == 0 && digit == 0 {
                empty()
            } else if digit < digits[at] {
                full[length - at].clone()
            } else if digit == digits[at] {
                partial.clone().unwrap_or_else(empty)
            } else {
                full[length - at - 1].clone()
            }
        });
        partial = Some(holding(&value, children));
    }

    let (tree, size) = partial.unwrap_or_else(empty);
    assert_eq!(size, count);
    tree
}

/// Returns the root node id of `array`'s backing trie inside `graph`.
fn tree_root(graph: &mut Graph, array: &Array<UtxoOutput, DefaultDB>) -> usize {
    let array = graph.add(&Sp::new(array.clone()).serialize_to_node_list());
    let [root] = graph.nodes[array].1[..] else {
        panic!("an array has one child")
    };
    root
}

#[test]
fn the_tree_built_node_by_node_is_the_one_the_ledger_builds() {
    let item = output(1, 1);

    for count in [
        1,
        3,
        15,
        16,
        18,
        255,
        256,
        4096,
        4096 + 16 * 37,
        3 * 256 + 2,
    ] {
        let mut graph = Graph::default();
        let built = graph.add(&copies_tree(&item, count).serialize_to_node_list());
        let pushed = tree_root(&mut graph, &repeated(item.clone(), count as usize));

        assert_eq!(built, pushed, "{count} copies");
    }
}

/// Builds raw serialized bytes for the real transaction with `count` shared
/// copies of an unshielded output spliced into its node graph.
fn with_copies(count: u64) -> Vec<u8> {
    let item = output(1, 1);
    let outputs = repeated(item.clone(), 256);
    let real = standard_bytes(with_intent(|intent| {
        intent.guaranteed_unshielded_offer = unshielded(Array::new(), outputs.clone());
    }));

    let list = TopoSortedNodes::deserialize(&mut &real[LEDGER_8_TAG.len()..], 0).unwrap();

    let mut graph = Graph::default();
    let root = graph.add(&list);
    let small = tree_root(&mut graph, &outputs);
    let large = graph.add(&copies_tree(&item, count).serialize_to_node_list());
    let root = graph.replace(root, small, large);

    let mut bytes = LEDGER_8_TAG.as_bytes().to_vec();
    graph.list(root).serialize(&mut bytes).unwrap();
    bytes
}

#[test]
fn a_list_of_2_to_the_60_copies_of_one_coin_is_refused_quickly() {
    let hostile = with_copies(1 << 60);
    assert!(hostile.len() < 16 * 1024, "{} bytes", hostile.len());

    let (result, took) = timed_read(&hostile);

    assert!(refused(&result, TOO_MANY_NODES), "{:?}", result.map(|_| ()));
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

#[test]
fn typed_decode_refuses_a_list_of_2_to_the_60_copies_of_one_coin_quickly() {
    let hostile = with_copies(1 << 60);
    assert!(hostile.len() < 16 * 1024, "{} bytes", hostile.len());

    let start = Instant::now();
    let result = midnight_decoding::typed::v8::decode_transaction(&hostile);
    let took = start.elapsed();

    let err = result.unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("written-out node limit"),
        "expected written-out node limit error, got {err:?}"
    );
    assert!(!message.to_lowercase().contains("oura"), "{err}");
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

/// Maximum written-out storage nodes allowed before the Ledger 8 crates decode
/// a transaction: 1 Mi.
const MOST_WRITTEN_OUT: u64 = DEFAULT_MAX_WRITTEN_OUT_NODES;

/// Counts the total written-out storage nodes in `bytes`, counting each node
/// once for every place it appears.
fn written_out(bytes: &[u8]) -> u64 {
    let list = TopoSortedNodes::deserialize(&mut &bytes[LEDGER_8_TAG.len()..], 0).unwrap();

    let mut sizes: Vec<u64> = vec![];
    for node in &list.nodes {
        let children: u64 = node.child_indices.iter().map(|i| sizes[*i as usize]).sum();
        sizes.push(1 + children);
    }
    *sizes.last().unwrap()
}

#[test]
fn a_transaction_just_under_the_most_storage_nodes_is_decoded_and_one_just_over_is_not() {
    // Binary search for the largest multiple of 16 copies of an output whose
    // written-out storage node count stays within MOST_WRITTEN_OUT.
    let (mut within, mut past) = (0, MOST_WRITTEN_OUT / 16);
    while past - within > 1 {
        let sixteens = (within + past) / 2;
        if written_out(&with_copies(16 * sixteens)) <= MOST_WRITTEN_OUT {
            within = sixteens;
        } else {
            past = sixteens;
        }
    }

    let under = with_copies(16 * within);
    let over = with_copies(16 * past);
    assert!(written_out(&under) > MOST_WRITTEN_OUT - 64);
    assert!(written_out(&over) > MOST_WRITTEN_OUT);

    // Just under the storage-node limit: passes the pre-decode check, then
    // refused by the item-count budget.
    let result = read_bytes(&under);
    assert!(refused(&result, TOO_MANY_ITEMS), "{:?}", result.map(|_| ()));

    // Just over the storage-node limit: refused from the raw bytes before the
    // upstream Ledger 8 crates decode it.
    let result = read_bytes(&over);
    assert!(refused(&result, TOO_MANY_NODES), "{:?}", result.map(|_| ()));
}

#[test]
fn caller_can_configure_max_written_out_nodes_limit() {
    let bytes = real_bytes();
    let nodes = written_out(&bytes);
    assert!(nodes > 10);

    // Lowering the written-out node limit below the transaction's count refuses
    // it from the raw bytes and names the configured limit.
    let mut limits = Limits::default();
    limits.max_written_out_nodes = nodes - 1;
    let too_tight = read_transaction_with_limits(&bytes, limits);
    assert!(
        refused(&too_tight, TOO_MANY_NODES) && refused(&too_tight, &(nodes - 1).to_string()),
        "{too_tight:?}"
    );

    // Setting the limit to the exact written-out node count accepts it.
    let mut limits = Limits::default();
    limits.max_written_out_nodes = nodes;
    let exact = read_transaction_with_limits(&bytes, limits).unwrap();
    assert_eq!(exact.ledger_version, LedgerVersion::V8);
}

#[test]
fn a_ledger_8_call_that_logs_gives_no_event_and_no_count_of_its_logs() {
    let item = || {
        let data: Vec<u8> = b"Logged".to_vec();
        StateValue::Array(vec![cell(1u32), cell(10u8), cell(data)].into())
    };

    let tx = read(with_calls(vec![call_running(
        Some(emit(item())),
        Some([emit(item()), vec![Op::Log]].concat()),
    )]))
    .unwrap();

    assert_eq!(tx.contract_events, ContractEvents::Untyped);
    assert_eq!(tx.unreadable_logs(), None);
    assert_eq!(tx.contract_actions[0].unreadable_logs, None);
}

#[test]
fn transcripts_repeated_past_the_operation_budget_are_refused_by_their_storage_nodes() {
    // 257 copies of one call with a 4,096-op transcript share storage nodes
    // in a few kilobytes. Ledger 8 logs are untyped, so operations are not
    // walked, and the pre-decode node count refuses it before decoding.
    let program = vec![Op::Noop { n: 0 }; 4096];
    let calls = repeated(call_running(Some(program), None), 257);
    let bytes = standard_bytes(with_intent(|intent| intent.actions = calls.clone()));
    assert!(bytes.len() < 64 * 1024, "{} bytes", bytes.len());

    let (result, took) = timed_read(&bytes);

    assert!(refused(&result, TOO_MANY_NODES), "{:?}", result.map(|_| ()));
    assert!(took < Duration::from_secs(2), "took {took:?}");
}
