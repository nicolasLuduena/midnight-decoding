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
//! this module scans the raw node list once to enforce [`Limits::max_nodes`],
//! [`Limits::max_child_refs`], and [`Limits::max_written_out_nodes`].

use midnight_coin_structure_v8 as coin_structure;
use midnight_ledger_v8 as ledger;
use midnight_onchain_runtime_v8 as onchain_runtime;
use midnight_storage_v8 as storage;
use midnight_transient_crypto_v8 as transient_crypto;
use midnight_zswap_v8 as zswap;

use onchain_runtime::state::{AlignedValueChecked, StateValue};
use storage::DefaultDB;

use crate::contained::ReadError;
use crate::events::Log;
use crate::{LedgerVersion, Limits, MaintenanceChange};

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

/// Maps Ledger 8-specific maintenance sub-updates (none exist).
fn map_version_specific_update(
    _update: &ledger::structure::SingleUpdate,
    _take_name: impl FnMut(&[u8]) -> Result<Option<String>, ReadError>,
) -> Result<Option<MaintenanceChange>, ReadError> {
    Ok(None)
}

// Shared reader body compiled once per compatible ledger version.
#[allow(clippy::duplicate_mod)]
#[path = "read.rs"]
mod read;

pub(crate) use read::Full;
pub(crate) use read::decode;
pub(crate) use read::read;
#[cfg(test)]
pub(crate) use read::tag;

/// Full serialization tag reported by Ledger 8's `SystemTransaction` type.
#[cfg(test)]
pub(crate) fn system_transaction_tag() -> std::borrow::Cow<'static, str> {
    <ledger::structure::SystemTransaction as midnight_serialize::Tagged>::tag()
}

struct WrittenOutVisitor {
    written_out: Vec<u64>,
    current_size: u64,
}

impl read::NodeVisitor for WrittenOutVisitor {
    fn on_start(&mut self, capacity_hint: usize) {
        self.written_out.reserve(capacity_hint);
    }

    fn on_child(&mut self, node: usize, child: u64) -> Result<(), ReadError> {
        let child = usize::try_from(child)
            .ok()
            .and_then(|child| self.written_out.get(child))
            .ok_or_else(|| format!("its node {node} has a child that does not come before it"))?;
        self.current_size = self.current_size.saturating_add(*child);
        Ok(())
    }

    fn on_node_end(&mut self) {
        self.written_out.push(self.current_size);
        self.current_size = 1;
    }
}

/// Checks `limits.max_nodes`, `limits.max_child_refs`, and
/// `limits.max_written_out_nodes` in one pass over the raw `TopoSortedNodes`
/// list after the serialization tag in `bytes`.
///
/// Because `TopoSortedNodes` lists every node's children before the node
/// itself and places the root last, a single pass computes each node's
/// written-out size from its children's sizes using a vector bounded by
/// `limits.max_nodes`.
pub(crate) fn check_node_graph(bytes: &[u8], limits: Limits) -> Result<(), ReadError> {
    let mut visitor = WrittenOutVisitor {
        written_out: Vec::new(),
        current_size: 1,
    };

    let completed =
        read::scan_node_list(bytes, limits.max_nodes, limits.max_child_refs, &mut visitor)?;

    if !completed {
        return Ok(());
    }

    match visitor.written_out.last() {
        Some(size) if *size > limits.max_written_out_nodes => {
            Err(ReadError::LimitExceeded(format!(
                "its storage nodes come to {size} written out in full, more than the \
                 {} written-out node limit",
                limits.max_written_out_nodes
            )))
        }
        _ => Ok(()),
    }
}
