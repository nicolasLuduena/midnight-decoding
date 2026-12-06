//! Ledger 8 transaction reader, compiled with the pinned Ledger 8 crates.
//!
//! Ledger 8 transactions carry the serialization tag
//! `transaction[v9](signature[v1],proof,pedersen-schnorr[v1])`. A network
//! wrote them until its Ledger 9 fork. Typed contract events were introduced
//! in Ledger 9; Ledger 8 stores logged values without an event type, so this
//! reader reports [`crate::ContractEvents::Untyped`] (see [`LOGGED`]).
//!
//! The Ledger 8 crates share a single process-wide store with the Ledger 9
//! crates through their shared `midnight-storage-core` dependency. Because the
//! store keys entries by both hash and Rust type, and the two versions' types
//! are distinct Rust types, neither version reads the other's cached values.
//!
//! The Ledger 8 storage crate lacks one guard that Ledger 9 has. A transaction
//! is stored as a DAG of nodes in which identical subtrees are written once.
//! While decoding a list, the Ledger 8 crate validates the list by walking
//! every element and tree node once per occurrence rather than once per
//! distinct node, so a few hundred bytes can describe 2^60 shared copies that
//! would take millennia to walk. Before passing bytes to the Ledger 8 crates,
//! [`read`] counts the transaction's total written-out storage nodes from the
//! node list alone and refuses any graph over [`MAX_WRITTEN_OUT_NODES`].

use midnight_coin_structure_v8 as coin_structure;
use midnight_ledger_v8 as ledger;
use midnight_onchain_runtime_v8 as onchain_runtime;
use midnight_serialize::Deserializable;
use midnight_storage_v8 as storage;
use midnight_transient_crypto_v8 as transient_crypto;
use midnight_zswap_v8 as zswap;

use onchain_runtime::state::{AlignedValueChecked, StateValue};
use storage::DefaultDB;
use storage::arena::TopoSortedNodes;

use crate::events::Log;
use crate::{LedgerVersion, Limits, Transaction};

/// Signature type for Ledger 8 transactions (Schnorr only).
type Signature = midnight_base_crypto::schnorr::Signature;

/// A value pushed onto the transcript stack.
type Pushed = StateValue<DefaultDB, AlignedValueChecked>;

/// Ledger version produced by this module.
const LEDGER_VERSION: LedgerVersion = LedgerVersion::V8;

/// Contract log decoder for Ledger 8: `None`, because Ledger 8 logs are
/// untyped values rather than typed contract events.
const LOGGED: Option<fn(&Pushed) -> Log> = None;

/// Writes the exact byte stream Ledger 8 hashes to derive `intent.intent_hash(segment_id)`.
fn write_intent_hash_data(
    intent: &ledger::structure::ErasedIntent<DefaultDB>,
    segment_id: u16,
    writer: &mut impl std::io::Write,
) -> std::io::Result<()> {
    use midnight_serialize::Serializable;

    writer.write_all(b"midnight:hash-intent:")?;
    Serializable::serialize(&segment_id, writer)?;
    Serializable::serialize(&intent.guaranteed_unshielded_offer, writer)?;
    Serializable::serialize(&intent.fallible_unshielded_offer, writer)?;
    Serializable::serialize(&intent.actions, writer)?;
    Serializable::serialize(&intent.ttl, writer)?;
    Serializable::serialize(&intent.binding_commitment, writer)
}

/// Maximum written-out storage nodes allowed in a Ledger 8 transaction graph,
/// counting each node once for every place it appears: 1 Mi.
///
/// In a transaction where no node with children appears twice, the written-out
/// count is at most its nodes plus its child references, and each takes at
/// least one byte in the serialized node list. Any such transaction up to the
/// 1 MiB launch size limit stays within this bound.
const MAX_WRITTEN_OUT_NODES: u64 = 1 << 20;

// Shared reader body compiled once per compatible ledger version.
#[allow(clippy::duplicate_mod)]
#[path = "read.rs"]
mod read;

pub(crate) use read::Full;
#[cfg(test)]
pub(crate) use read::tag;

/// Full serialization tag reported by Ledger 8's `SystemTransaction` type.
#[cfg(test)]
pub(crate) fn system_transaction_tag() -> std::borrow::Cow<'static, str> {
    <ledger::structure::SystemTransaction as midnight_serialize::Tagged>::tag()
}

/// Deserializes a Ledger 8 transaction (including its tag) into the upstream
/// type, first checking from the raw storage node graph that expanding shared
/// subtrees stays within [`MAX_WRITTEN_OUT_NODES`].
pub(crate) fn decode(bytes: &[u8]) -> Result<Full, String> {
    within_written_out_size(bytes)?;
    read::decode(bytes)
}

/// Reads a Ledger 8 transaction (including its tag) within `limits`, first
/// checking from the raw storage node graph that expanding shared subtrees
/// stays within [`MAX_WRITTEN_OUT_NODES`].
pub(crate) fn read(bytes: &[u8], limits: Limits) -> Result<Transaction, String> {
    within_written_out_size(bytes)?;
    read::read(bytes, limits)
}

/// Checks that the storage node graph after the serialization tag in `bytes`
/// has at most [`MAX_WRITTEN_OUT_NODES`] nodes when written out in full.
///
/// Because `TopoSortedNodes` lists every node's children before the node
/// itself and places the root last, a single pass computes each node's
/// written-out size from its children's sizes.
fn within_written_out_size(bytes: &[u8]) -> Result<(), String> {
    let (_, mut graph) =
        crate::tags::split_tag_and_body(bytes).ok_or("the bytes do not start with a tag")?;

    let graph = TopoSortedNodes::deserialize(&mut graph, 0).map_err(|error| error.to_string())?;

    let mut written_out: Vec<u64> = Vec::with_capacity(graph.nodes.len());

    for (at, node) in graph.nodes.iter().enumerate() {
        let mut size = 1u64;

        for child in &node.child_indices {
            let child = usize::try_from(*child)
                .ok()
                .and_then(|child| written_out.get(child))
                .ok_or_else(|| format!("its node {at} has a child that does not come before it"))?;
            size = size.saturating_add(*child);
        }

        written_out.push(size);
    }

    match written_out.last() {
        Some(size) if *size > MAX_WRITTEN_OUT_NODES => Err(format!(
            "its storage nodes come to over {MAX_WRITTEN_OUT_NODES} written out in full, which no \
             transaction the ledger allows that repeats no subtree reaches"
        )),
        _ => Ok(()),
    }
}
