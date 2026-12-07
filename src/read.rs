//! Shared transaction reader body compiled once per compatible ledger version.
//!
//! Each ledger version module (`v8` and `v9`) includes this file with
//! `#[path = "read.rs"]` and provides its version's crate aliases
//! (`coin_structure`, `ledger`, `onchain_runtime`, `storage`,
//! `transient_crypto`, `zswap`), its `Signature` type, its `LEDGER_VERSION`,
//! its `LOGGED` callback (`Some(fn)` for versions with typed contract events,
//! `None` for versions with untyped logs), its `write_intent_hash_data`
//! function for bounded intent hashing, its `map_version_specific_update` hook,
//! and its `check_node_graph` pre-decode guard.

#[cfg(test)]
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;

use midnight_base_crypto::hash::PersistentHashWriter;
#[cfg(test)]
use midnight_serialize::Tagged;
use midnight_serialize::{Deserializable, Serializable, tagged_deserialize, tagged_serialize};

use super::coin_structure::coin::UserAddress;
use super::ledger::structure::{
    ClaimKind as LedgerClaimKind, ClaimRewardsTransaction, ContractAction as LedgerAction,
    ContractCall, ContractDeploy, ErasedIntent, MaintenanceUpdate as LedgerMaintenanceUpdate,
    ProofMarker, SingleUpdate, StandardTransaction, Transaction as LedgerTransaction,
    TransactionIdentifier as LedgerTransactionIdentifier, UnshieldedOffer,
};
use super::onchain_runtime::ops::Op;
use super::onchain_runtime::result_mode::ResultModeVerify;
use super::onchain_runtime::state::{AlignedValueChecked, StateValue};
use super::storage::DefaultDB;
use super::storage::arena::{ArenaHash, Sp};
use super::storage::db::DB;
use super::storage::storage::Array;
use super::transient_crypto::commitment::{Pedersen, PureGeneratorPedersen};
use super::transient_crypto::curve::Fr;
use super::transient_crypto::proofs::Proof;
use super::zswap::{CoinCiphertext, Offer as LedgerShieldedOffer};
use super::{
    LEDGER_VERSION, LOGGED, Signature, check_node_graph, map_version_specific_update,
    write_intent_hash_data,
};
use crate::contained::ReadError;
use crate::events::{Log, Logged};
use crate::model::{MaintenanceIrUpdate, entry_point_name};
use crate::{
    ActionKind, Claim, ClaimKind, ContractAction, ContractEvent, ContractEvents, DustActions,
    DustRegistration, DustSpend, Intent, Limits, MaintenanceUpdate, Part, ShieldedDelta,
    ShieldedInput, ShieldedOffer, ShieldedOutput, ShieldedTransient, Transaction,
    TransactionIdentifier, TransactionKind, UnshieldedInput, UnshieldedOutput,
};

/// A fully instantiated on-chain transaction for this ledger version.
pub(crate) type Full = LedgerTransaction<Signature, ProofMarker, PureGeneratorPedersen, DefaultDB>;
type Standard = StandardTransaction<Signature, ProofMarker, PureGeneratorPedersen, DefaultDB>;
type Offer = UnshieldedOffer<Signature, DefaultDB>;
type CoinOffer = LedgerShieldedOffer<Proof, DefaultDB>;
type Call = Sp<ContractCall<ProofMarker, DefaultDB>, DefaultDB>;
type Operation = Op<ResultModeVerify, DefaultDB>;
type Program = Array<Operation, DefaultDB>;
type Value = StateValue<DefaultDB, AlignedValueChecked>;
type Key = ArenaHash<<DefaultDB as DB>::Hasher>;

/// The full serialization tag this ledger version's `Transaction` reports.
#[cfg(test)]
pub(crate) fn tag() -> Cow<'static, str> {
    <Full as Tagged>::tag()
}

/// Observer invoked during [`scan_node_list`] for version-specific node-graph
/// checks without duplicating the `TopoSortedNodes` parser.
pub(crate) trait NodeVisitor {
    fn on_start(&mut self, _capacity_hint: usize) {}
    fn on_child(&mut self, _node: usize, _child: u64) -> Result<(), ReadError> {
        Ok(())
    }
    fn on_node_end(&mut self) {}
}

impl NodeVisitor for () {}

/// Walks the `TopoSortedNodes` byte stream after the serialization tag in
/// `bytes` once without allocating node storage, enforcing `max_nodes` and
/// `max_child_refs`.
///
/// A serialized user transaction body is a `TopoSortedNodes` value: a `Vec` of
/// nodes, each holding `child_indices: Vec<u64>` followed by `data: Vec<u8>`.
/// Vector lengths (`u32`) and child indices (`u64`) use `midnight-serialize`'s
/// SCALE encoding, and `data` is raw bytes. Parsing lengths and child indices
/// with the upstream `Deserializable` implementations keeps node boundaries
/// identical to upstream while skipping `data` bytes without copying.
///
/// Returns `Ok(true)` when the entire node list was scanned within limits, or
/// `Ok(false)` if the tag or node list is truncated or malformed before any
/// limit is exceeded so upstream produces its normal malformed error. Returning
/// `Ok(false)` on malformed bytes is safe because upstream's
/// `Arena::deserialize_sp` deserializes the full `TopoSortedNodes` list before
/// running its per-node hashing and indexing loop, so malformed node lists fail
/// before that expensive work.
pub(crate) fn scan_node_list(
    bytes: &[u8],
    max_nodes: usize,
    max_child_refs: usize,
    visitor: &mut impl NodeVisitor,
) -> Result<bool, ReadError> {
    let Some((_, mut body)) = crate::tags::split_tag_and_body(bytes) else {
        return Ok(false);
    };

    let Ok(node_count) = u32::deserialize(&mut body, 0) else {
        return Ok(false);
    };

    let max_nodes_u64 = u64::try_from(max_nodes).unwrap_or(u64::MAX);
    if u64::from(node_count) > max_nodes_u64 {
        return Err(ReadError::LimitExceeded(format!(
            "it holds {node_count} storage nodes, more than the {max_nodes} node limit"
        )));
    }

    let node_count = node_count as usize;
    // Each encoded node needs at least 2 bytes (`[0x00, 0x00]`), so cap any
    // caller pre-allocation by what can actually fit in the remaining bytes.
    visitor.on_start(node_count.min(body.len() / 2));

    let max_child_refs_u64 = u64::try_from(max_child_refs).unwrap_or(u64::MAX);
    let mut total_child_refs: u64 = 0;

    for at in 0..node_count {
        let Ok(child_count) = u32::deserialize(&mut body, 0) else {
            return Ok(false);
        };

        total_child_refs += u64::from(child_count);
        if total_child_refs > max_child_refs_u64 {
            return Err(ReadError::LimitExceeded(format!(
                "it holds {total_child_refs} storage node child references, more than the \
                 {max_child_refs} child-reference limit"
            )));
        }

        for _ in 0..child_count {
            let Ok(child) = u64::deserialize(&mut body, 0) else {
                return Ok(false);
            };
            visitor.on_child(at, child)?;
        }

        let Ok(data_len) = u32::deserialize(&mut body, 0) else {
            return Ok(false);
        };
        let Ok(data_len) = usize::try_from(data_len) else {
            return Ok(false);
        };
        let Some((_, rest)) = body.split_at_checked(data_len) else {
            return Ok(false);
        };
        body = rest;

        visitor.on_node_end();
    }

    Ok(true)
}

/// Deserializes a transaction of this ledger version (including its tag) into
/// the upstream ledger's own transaction type without applying Read's item
/// limits, after checking the pre-decode storage-node limits in `limits`.
pub(crate) fn decode(mut bytes: &[u8], limits: Limits) -> Result<Full, ReadError> {
    check_node_graph(bytes, limits)?;
    tagged_deserialize(&mut bytes).map_err(|error| ReadError::Malformed(error.to_string()))
}

/// Reads a transaction of this ledger version (including its tag) within
/// `limits`.
pub(crate) fn read(mut bytes: &[u8], limits: Limits) -> Result<Transaction, ReadError> {
    check_node_graph(bytes, limits)?;
    let transaction: Full = tagged_deserialize(&mut bytes).map_err(|error| error.to_string())?;

    if let LedgerTransaction::Standard(standard) = &transaction {
        within_budget(standard, limits.max_items)?;
    }

    let hash = transaction.transaction_hash().0.0;
    let identifiers = transaction_identifiers(&transaction)?;

    match &transaction {
        LedgerTransaction::Standard(standard) => {
            standard_transaction(hash, identifiers, standard, limits)
        }
        LedgerTransaction::ClaimRewards(claim) => {
            Ok(claim_transaction(hash, identifiers, claim, limits))
        }
    }
}

/// Converts every upstream identifier derived by `transaction.identifiers()`
/// into its neutral [`TransactionIdentifier`] representation.
fn transaction_identifiers(transaction: &Full) -> Result<Vec<TransactionIdentifier>, String> {
    transaction
        .identifiers()
        .map(|id| match id {
            LedgerTransactionIdentifier::Merged(pedersen) => {
                pedersen_bytes(&pedersen).map(TransactionIdentifier::Merged)
            }
            LedgerTransactionIdentifier::Unique(hash) => Ok(TransactionIdentifier::Unique(hash.0)),
        })
        .collect()
}

/// Serializes an upstream `Pedersen` commitment to its 32-byte compressed
/// curve point encoding.
fn pedersen_bytes(pedersen: &Pedersen) -> Result<[u8; 32], String> {
    let mut bytes = Vec::with_capacity(32);
    Serializable::serialize(pedersen, &mut bytes).map_err(|error| error.to_string())?;
    bytes
        .try_into()
        .map_err(|_| "unexpected Pedersen commitment byte length".to_string())
}

/// Converts a primary field element `Fr` into its 32-byte little-endian
/// encoding.
fn fr_bytes(fr: Fr) -> Result<[u8; 32], String> {
    fr.as_le_bytes()
        .try_into()
        .map_err(|_| "unexpected Fr byte length".to_string())
}

/// Remaining item allowance while checking a transaction against `max_items`.
struct Budget {
    remaining: usize,
    limit: usize,
}

impl Budget {
    fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            limit,
        }
    }

    /// Consumes `count` items from the budget, failing if the limit is
    /// exceeded.
    fn take(&mut self, count: usize) -> Result<(), ReadError> {
        self.remaining = self.remaining.checked_sub(count).ok_or_else(|| {
            ReadError::LimitExceeded(format!(
                "it holds more than {} intents, contract actions, coins, shielded offers \
                 and Dust actions",
                self.limit
            ))
        })?;

        Ok(())
    }
}

/// Verifies that `standard` holds at most `max_items` items by summing the
/// lengths stored with each list before walking any list's elements.
fn within_budget(standard: &Standard, max_items: usize) -> Result<(), ReadError> {
    let mut budget = Budget::new(max_items);

    budget.take(standard.intents.size())?;
    budget.take(standard.fallible_coins.size())?;

    // Both maps are within `max_items`, so iterating their entries is bounded.
    for (_, intent) in standard.intents() {
        budget.take(intent.actions.len())?;

        for action in intent.actions.iter_deref() {
            if let LedgerAction::Maintain(update) = action {
                budget.take(update.updates.len())?;
            }
        }

        let offers = [
            &intent.guaranteed_unshielded_offer,
            &intent.fallible_unshielded_offer,
        ];
        for offer in offers.into_iter().flatten() {
            budget.take(offer.inputs.len())?;
            budget.take(offer.outputs.len())?;
        }

        if let Some(dust) = &intent.dust_actions {
            budget.take(dust.spends.len())?;
            budget.take(dust.registrations.len())?;
        }
    }

    let coin_offers = standard
        .guaranteed_coins
        .iter()
        .cloned()
        .chain(standard.fallible_coins.iter().map(|entry| entry.1.clone()));

    for offer in coin_offers {
        budget.take(offer.inputs.len())?;
        budget.take(offer.outputs.len())?;
        budget.take(offer.transient.len())?;
        budget.take(offer.deltas.len())?;
    }

    Ok(())
}

/// Converts a list length into a `u32` count.
fn count(items: usize) -> Result<u32, String> {
    u32::try_from(items).map_err(|_| format!("it holds {items} items of one kind"))
}

fn claim_transaction(
    hash: [u8; 32],
    identifiers: Vec<TransactionIdentifier>,
    claim: &ClaimRewardsTransaction<Signature, DefaultDB>,
    limits: Limits,
) -> Transaction {
    let kind = match claim.kind {
        LedgerClaimKind::Reward => ClaimKind::Reward,
        LedgerClaimKind::CardanoBridge => ClaimKind::CardanoBridge,
    };

    Transaction {
        hash,
        ledger_version: LEDGER_VERSION,
        kind: TransactionKind::ClaimRewards(Claim {
            kind,
            owner: UserAddress::from(claim.owner.clone()).0.0,
            value: claim.value,
        }),
        ttl: None,
        intents: vec![],
        identifiers,
        contract_actions: vec![],
        unshielded_inputs: vec![],
        unshielded_outputs: vec![],
        shielded_offers: vec![],
        dust_actions: DustActions::default(),
        contract_events: contract_events(&mut Actions::new(limits), limits),
    }
}

fn standard_transaction(
    hash: [u8; 32],
    identifiers: Vec<TransactionIdentifier>,
    standard: &Standard,
    limits: Limits,
) -> Result<Transaction, ReadError> {
    let mut ttl: Option<u64> = None;
    let mut read_intents = vec![];
    let mut actions = Actions::new(limits);
    let mut intent_hash_bytes_left = limits.max_intent_hash_bytes;
    let mut unshielded_inputs = vec![];
    let mut unshielded_outputs = vec![];
    let mut dust_actions = DustActions::default();

    let mut intents: Vec<_> = standard.intents().collect();
    intents.sort_by_key(|(segment, _)| *segment);

    for (segment, intent) in &intents {
        let segment = *segment;

        let intent_ttl = intent.ttl.to_secs();
        ttl = Some(ttl.map_or(intent_ttl, |earliest| earliest.min(intent_ttl)));

        // Read contract actions first so deployment and entry-point byte limits
        // are enforced before erasing and hashing the intent.
        for action in intent.actions.iter_deref() {
            actions.push(segment, action)?;
        }

        let erased = intent.erase_proofs().erase_signatures();
        let intent_hash = hash_intent(
            &erased,
            segment,
            &mut intent_hash_bytes_left,
            limits.max_intent_hash_bytes,
        )?;
        read_intents.push(Intent {
            segment,
            hash: intent_hash,
            ttl: intent_ttl,
        });

        let offers = [
            (Part::Guaranteed, &intent.guaranteed_unshielded_offer),
            (Part::Fallible, &intent.fallible_unshielded_offer),
        ];

        for (part, offer) in offers {
            if let Some(offer) = offer {
                let output_intent_hash = match part {
                    Part::Guaranteed if !offer.outputs.is_empty() => {
                        if segment == 0 {
                            intent_hash
                        } else {
                            hash_intent(
                                &erased,
                                0,
                                &mut intent_hash_bytes_left,
                                limits.max_intent_hash_bytes,
                            )?
                        }
                    }
                    Part::Guaranteed => [0u8; 32],
                    Part::Fallible => intent_hash,
                };
                unshielded(
                    segment,
                    part,
                    output_intent_hash,
                    offer,
                    &mut unshielded_inputs,
                    &mut unshielded_outputs,
                )?;
            }
        }

        if let Some(dust) = &intent.dust_actions {
            let ctime = dust.ctime.to_secs();

            for spend in dust.spends.iter_deref() {
                dust_actions.fee_offered_by_spends = dust_actions
                    .fee_offered_by_spends
                    .checked_add(spend.v_fee)
                    .ok_or("the fees its Dust spends offer add up past 2^128")?;

                dust_actions.spends.push(DustSpend {
                    segment,
                    ctime,
                    v_fee: spend.v_fee,
                    old_nullifier: fr_bytes(spend.old_nullifier.0)?,
                    new_commitment: fr_bytes(spend.new_commitment.0)?,
                });
            }

            for registration in dust.registrations.iter_deref() {
                dust_actions.fee_allowed_from_registrations = dust_actions
                    .fee_allowed_from_registrations
                    .checked_add(registration.allow_fee_payment)
                    .ok_or("the fees its Dust registrations allow add up past 2^128")?;

                dust_actions.registrations.push(DustRegistration {
                    segment,
                    ctime,
                    night_address: UserAddress::from(registration.night_key.clone()).0.0,
                    dust_address: registration
                        .dust_address
                        .as_ref()
                        .map(|pk| fr_bytes(pk.0))
                        .transpose()?,
                    allow_fee_payment: registration.allow_fee_payment,
                });
            }
        }
    }

    let mut shielded_offers = vec![];

    if let Some(offer) = &standard.guaranteed_coins {
        shielded_offers.push(shielded_offer(0, Part::Guaranteed, offer)?);
    }

    let mut fallible = standard
        .fallible_coins
        .iter()
        .map(|entry| {
            let (segment, offer) = &*entry;
            shielded_offer(**segment, Part::Fallible, offer)
        })
        .collect::<Result<Vec<_>, _>>()?;
    fallible.sort_by_key(|offer| offer.segment);
    shielded_offers.extend(fallible);

    let contract_events = contract_events(&mut actions, limits);

    Ok(Transaction {
        hash,
        ledger_version: LEDGER_VERSION,
        kind: TransactionKind::Standard,
        ttl,
        intents: read_intents,
        identifiers,
        contract_actions: actions.read,
        unshielded_inputs,
        unshielded_outputs,
        shielded_offers,
        dust_actions,
        contract_events,
    })
}

/// Computes the ledger intent hash of `erased` at `segment` while charging the
/// serialized bytes written against `bytes_left`.
fn hash_intent(
    erased: &ErasedIntent<DefaultDB>,
    segment: u16,
    bytes_left: &mut usize,
    max_bytes: usize,
) -> Result<[u8; 32], ReadError> {
    let mut writer = BoundedWriter::new(PersistentHashWriter::new(), bytes_left);

    write_intent_hash_data(erased, segment, &mut writer).map_err(|error| {
        if writer.exceeded {
            ReadError::LimitExceeded(format!(
                "its intents take more than {max_bytes} bytes to hash"
            ))
        } else {
            ReadError::Malformed(error.to_string())
        }
    })?;

    Ok(writer.inner.finalize().0)
}

/// Reads the shielded coins and declared value deltas of `offer` at `segment`
/// and `part`.
fn shielded_offer(segment: u16, part: Part, offer: &CoinOffer) -> Result<ShieldedOffer, String> {
    let inputs = offer
        .inputs
        .iter_deref()
        .map(|input| ShieldedInput {
            nullifier: input.nullifier.0.0,
            contract: input.contract_address.as_ref().map(|addr| addr.0.0),
        })
        .collect();

    let outputs = offer
        .outputs
        .iter_deref()
        .map(|output| {
            Ok(ShieldedOutput {
                commitment: output.coin_com.0.0,
                contract: output.contract_address.as_ref().map(|addr| addr.0.0),
                ciphertext: output
                    .ciphertext
                    .as_ref()
                    .map(|ct| ciphertext_bytes(ct))
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let transients = offer
        .transient
        .iter_deref()
        .map(|transient| {
            Ok(ShieldedTransient {
                nullifier: transient.nullifier.0.0,
                commitment: transient.coin_com.0.0,
                contract: transient.contract_address.as_ref().map(|addr| addr.0.0),
                ciphertext: transient
                    .ciphertext
                    .as_ref()
                    .map(|ct| ciphertext_bytes(ct))
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let deltas = offer
        .deltas
        .iter_deref()
        .map(|delta| ShieldedDelta {
            token_type: delta.token_type.0.0,
            value: delta.value,
        })
        .collect();

    Ok(ShieldedOffer {
        segment,
        part,
        inputs,
        outputs,
        transients,
        deltas,
    })
}

/// Serializes an upstream `CoinCiphertext` in the ledger's canonical tagged
/// format.
fn ciphertext_bytes(ct: &CoinCiphertext) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    tagged_serialize(ct, &mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes)
}

fn unshielded(
    segment: u16,
    part: Part,
    output_intent_hash: [u8; 32],
    offer: &Offer,
    inputs: &mut Vec<UnshieldedInput>,
    outputs: &mut Vec<UnshieldedOutput>,
) -> Result<(), String> {
    for spend in offer.inputs.iter_deref() {
        inputs.push(UnshieldedInput {
            segment,
            part,
            owner: UserAddress::from(spend.owner.clone()).0.0,
            token_type: spend.type_.0.0,
            value: spend.value,
            intent_hash: spend.intent_hash.0.0,
            output_no: spend.output_no,
        });
    }

    for (output_no, output) in offer.outputs.iter_deref().enumerate() {
        outputs.push(UnshieldedOutput {
            segment,
            part,
            owner: output.owner.0.0,
            token_type: output.type_.0.0,
            value: output.value,
            intent_hash: output_intent_hash,
            output_no: count(output_no)?,
        });
    }

    Ok(())
}

/// Accumulates contract actions while enforcing entry-point name, deployment
/// hashing, and initial-state serialization byte limits.
struct Actions {
    read: Vec<ContractAction>,
    /// Contract calls paired with their index in `read`.
    calls: Vec<(usize, Call)>,
    /// Remaining bytes of entry point names that may be copied.
    name_bytes_left: usize,
    max_name_bytes: usize,
    /// Remaining bytes that may be hashed to compute deployment addresses.
    hash_bytes_left: usize,
    /// Remaining bytes that may be written when serializing deployment initial
    /// states, tracked independently of `hash_bytes_left` so each deployment's
    /// state is not charged twice against `max_hashed_bytes`.
    state_bytes_left: usize,
    max_hashed_bytes: usize,
}

impl Actions {
    fn new(limits: Limits) -> Self {
        Self {
            read: vec![],
            calls: vec![],
            name_bytes_left: limits.max_transaction_size,
            max_name_bytes: limits.max_transaction_size,
            hash_bytes_left: limits.max_hashed_bytes,
            state_bytes_left: limits.max_hashed_bytes,
            max_hashed_bytes: limits.max_hashed_bytes,
        }
    }

    /// Reads one contract action belonging to the intent at `segment`.
    fn push(
        &mut self,
        segment: u16,
        action: &LedgerAction<ProofMarker, DefaultDB>,
    ) -> Result<(), ReadError> {
        let action = match action {
            LedgerAction::Call(call) => {
                let entry_point = self.take_entry_point_name(call.entry_point.as_ref())?;

                let [guaranteed, fallible] = transcripts(call);
                let parts = [
                    (Part::Guaranteed, guaranteed.is_some()),
                    (Part::Fallible, fallible.is_some()),
                ];
                self.calls.push((self.read.len(), call.clone()));

                ContractAction {
                    segment,
                    parts: parts
                        .into_iter()
                        .filter_map(|(part, runs)| runs.then_some(part))
                        .collect(),
                    kind: ActionKind::Call,
                    contract: call.address.0.0,
                    entry_point,
                    unreadable_logs: Some(0),
                    initial_state: None,
                    maintenance_update: None,
                }
            }
            LedgerAction::Deploy(deploy) => {
                let contract = self.address(deploy)?;
                let initial_state = self.initial_state(deploy)?;
                ContractAction {
                    segment,
                    parts: vec![Part::Fallible],
                    kind: ActionKind::Deploy,
                    contract,
                    entry_point: None,
                    unreadable_logs: Some(0),
                    initial_state: Some(initial_state),
                    maintenance_update: None,
                }
            }
            LedgerAction::Maintain(update) => {
                let maintenance_update = self.maintenance_update(update)?;
                ContractAction {
                    segment,
                    parts: vec![Part::Fallible],
                    kind: ActionKind::Maintain,
                    contract: update.address.0.0,
                    entry_point: None,
                    unreadable_logs: Some(0),
                    initial_state: None,
                    maintenance_update: Some(maintenance_update),
                }
            }
        };

        self.read.push(action);

        Ok(())
    }

    /// Deducts `name.len()` from the entry-point name byte budget and converts
    /// `name` into a string when it is valid UTF-8 without control characters.
    fn take_entry_point_name(&mut self, name: &[u8]) -> Result<Option<String>, ReadError> {
        self.name_bytes_left = self
            .name_bytes_left
            .checked_sub(name.len())
            .ok_or_else(|| {
                ReadError::LimitExceeded(format!(
                    "its entry point names take more than {} bytes",
                    self.max_name_bytes
                ))
            })?;

        Ok(entry_point_name(name))
    }

    /// Reads the authority, verifier-key, and IR changes declared in `update`.
    fn maintenance_update(
        &mut self,
        update: &LedgerMaintenanceUpdate<DefaultDB>,
    ) -> Result<MaintenanceUpdate, ReadError> {
        let mut replaces_authority = false;
        let mut verifier_keys_inserted = vec![];
        let mut verifier_keys_removed = vec![];
        let mut ir_inserted = vec![];
        let mut ir_removed = vec![];
        let mut unknown_updates = 0u32;

        for single in update.updates.iter_deref() {
            match single {
                SingleUpdate::ReplaceAuthority(_) => replaces_authority = true,
                SingleUpdate::VerifierKeyInsert(entry_point, _) => {
                    verifier_keys_inserted.push(self.take_entry_point_name(entry_point.as_ref())?);
                }
                SingleUpdate::VerifierKeyRemove(entry_point, _) => {
                    verifier_keys_removed.push(self.take_entry_point_name(entry_point.as_ref())?);
                }
                #[allow(unreachable_patterns)]
                other => match map_version_specific_update(other) {
                    Some(MaintenanceIrUpdate::Insert(entry_point)) => {
                        ir_inserted.push(self.take_entry_point_name(entry_point)?);
                    }
                    Some(MaintenanceIrUpdate::Remove(entry_point)) => {
                        ir_removed.push(self.take_entry_point_name(entry_point)?);
                    }
                    None => unknown_updates = unknown_updates.saturating_add(1),
                },
            }
        }

        Ok(MaintenanceUpdate {
            counter: update.counter,
            replaces_authority,
            verifier_keys_inserted,
            verifier_keys_removed,
            ir_inserted,
            ir_removed,
            unknown_updates,
        })
    }

    /// Computes the deployed contract's address the same way the upstream
    /// ledger does (SHA-256 of the full tagged serialization of `deploy`),
    /// bounded by `hash_bytes_left`.
    fn address(&mut self, deploy: &ContractDeploy<DefaultDB>) -> Result<[u8; 32], ReadError> {
        let mut writer = BoundedWriter::new(PersistentHashWriter::new(), &mut self.hash_bytes_left);

        tagged_serialize(deploy, &mut writer).map_err(|error| {
            if writer.exceeded {
                ReadError::LimitExceeded(format!(
                    "its deployments take more than {} bytes to hash",
                    self.max_hashed_bytes
                ))
            } else {
                ReadError::Malformed(error.to_string())
            }
        })?;

        Ok(writer.inner.finalize().0)
    }

    /// Serializes `deploy.initial_state` in the ledger's canonical tagged
    /// format, bounded by its own `state_bytes_left` budget so the deployment's
    /// state is not counted twice against `max_hashed_bytes`.
    fn initial_state(&mut self, deploy: &ContractDeploy<DefaultDB>) -> Result<Vec<u8>, ReadError> {
        let mut writer = BoundedWriter::new(Vec::new(), &mut self.state_bytes_left);

        tagged_serialize(&deploy.initial_state, &mut writer).map_err(|error| {
            if writer.exceeded {
                ReadError::LimitExceeded(format!(
                    "its deployments' initial states take more than {} bytes to serialize",
                    self.max_hashed_bytes
                ))
            } else {
                ReadError::Malformed(error.to_string())
            }
        })?;

        Ok(writer.inner)
    }
}

/// Returns the guaranteed and fallible transcript programs of `call`.
fn transcripts(call: &Call) -> [Option<&Program>; 2] {
    [&call.guaranteed_transcript, &call.fallible_transcript]
        .map(|transcript| transcript.as_ref().map(|transcript| &transcript.program))
}

/// Reads contract events for `actions` using `LOGGED`, updating each call's
/// `unreadable_logs` count (or clearing all counts to `None` when events are
/// untyped or refused).
fn contract_events(actions: &mut Actions, limits: Limits) -> ContractEvents {
    let Some(logged) = LOGGED else {
        actions
            .read
            .iter_mut()
            .for_each(|action| action.unreadable_logs = None);
        return ContractEvents::Untyped;
    };

    match read_events(actions, logged, limits) {
        Ok((events, counts)) => {
            for (position, count) in counts {
                actions.read[position].unreadable_logs = Some(count);
            }
            ContractEvents::Read(events)
        }
        Err(why) => {
            actions
                .read
                .iter_mut()
                .for_each(|action| action.unreadable_logs = None);
            ContractEvents::Refused(why)
        }
    }
}

/// Extracts contract events in execution order (guaranteed parts first, then
/// fallible parts) while enforcing transcript operation, logged byte, and
/// event entry-point name budgets.
#[allow(clippy::type_complexity)]
fn read_events(
    actions: &Actions,
    logged: fn(&Value) -> Log,
    limits: Limits,
) -> Result<(Vec<ContractEvent>, BTreeMap<usize, u32>), String> {
    let ops = actions
        .calls
        .iter()
        .flat_map(|(_, call)| transcripts(call))
        .flatten()
        .fold(0usize, |ops, program| ops.saturating_add(program.len()));

    if ops > limits.max_transcript_ops {
        return Err(format!(
            "its contract calls' transcripts hold {ops} operations, more than the \
             {} operation limit",
            limits.max_transcript_ops
        ));
    }

    let mut events = vec![];
    let mut counts: BTreeMap<usize, u32> = BTreeMap::new();
    let mut bytes_left = limits.max_logged_bytes;
    let mut named_left = limits.max_transaction_size;
    let mut read: BTreeMap<Key, Log> = BTreeMap::new();

    for (at, part) in [Part::Guaranteed, Part::Fallible].into_iter().enumerate() {
        for (position, call) in &actions.calls {
            let Some(program) = transcripts(call)[at] else {
                continue;
            };
            let action = u32::try_from(*position).map_err(|_| "too many contract actions")?;
            let named = actions.read[*position]
                .entry_point
                .as_ref()
                .map_or(0, String::len);
            let count = counts.entry(*position).or_default();

            for pushed in logs(program) {
                let Some((key, value)) = pushed else {
                    *count = count.saturating_add(1);
                    continue;
                };

                let log = read.entry(key).or_insert_with(|| logged(&value));

                bytes_left = bytes_left.checked_sub(log.size).ok_or_else(|| {
                    format!(
                        "the values its contract calls log take more than the \
                         {}-byte limit",
                        limits.max_logged_bytes
                    )
                })?;

                match &log.logged {
                    Logged::Event {
                        version,
                        event_type,
                        data,
                    } => {
                        named_left = named_left.checked_sub(named).ok_or_else(|| {
                            format!(
                                "its events name entry points of more than \
                                 {} bytes in all",
                                limits.max_transaction_size
                            )
                        })?;

                        events.push(ContractEvent {
                            action,
                            part,
                            version: *version,
                            event_type: *event_type,
                            data: data.clone(),
                        });
                    }
                    Logged::NotBytes => *count = count.saturating_add(1),
                    Logged::Nothing => {}
                }
            }
        }
    }

    Ok((events, counts))
}

/// Yields each `Op::Log` in `program` in order: `Some((key, value))` when the
/// immediately preceding operation is an `Op::Push` that no earlier `Branch`
/// or `Jmp` can skip, or `None` when the logged value cannot be determined
/// statically.
fn logs(program: &Program) -> impl Iterator<Item = Option<(Key, Value)>> + '_ {
    // Furthest operation index that an earlier `Branch` or `Jmp` may skip.
    let mut reach: Option<u64> = None;
    let mut pushed = None;

    program.iter().enumerate().filter_map(move |(at, op)| {
        let at = at as u64;
        let log = matches!(*op, Op::Log).then(|| pushed.take());

        if let Op::Branch { skip } | Op::Jmp { skip } = *op {
            let end = at + u64::from(skip);
            reach = Some(reach.map_or(end, |reach| reach.max(end)));
        }

        let surely_runs = reach.is_none_or(|reach| at > reach);
        pushed = match &*op {
            Op::Push { value, .. } if surely_runs => Some((op.hash(), value.clone())),
            _ => None,
        };

        log
    })
}

/// Writes bytes to `inner` up to `left` bytes, failing with an I/O error and
/// setting `exceeded` if more bytes are written.
struct BoundedWriter<'a, W> {
    inner: W,
    left: &'a mut usize,
    exceeded: bool,
}

impl<'a, W> BoundedWriter<'a, W> {
    fn new(inner: W, left: &'a mut usize) -> Self {
        Self {
            inner,
            left,
            exceeded: false,
        }
    }
}

impl<W: io::Write> io::Write for BoundedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.left.checked_sub(bytes.len()) {
            Some(remaining) => {
                *self.left = remaining;
                self.inner.write(bytes)
            }
            None => {
                self.exceeded = true;
                Err(io::Error::other("byte budget exceeded"))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use midnight_base_crypto::hash::HashOutput;

    use super::*;
    use crate::contained::ReadError;

    #[test]
    fn initial_state_byte_limit_returns_limit_exceeded() {
        let deploy = ContractDeploy::<DefaultDB> {
            initial_state: super::super::onchain_runtime::state::ContractState::default(),
            nonce: HashOutput([0u8; 32]),
        };
        let mut actions = Actions::new(Limits {
            max_hashed_bytes: 1,
            ..Limits::default()
        });

        let err = actions.initial_state(&deploy).unwrap_err();
        assert!(
            matches!(
                &err,
                ReadError::LimitExceeded(reason)
                    if reason.contains("initial states take more than 1 bytes to serialize")
            ),
            "{err:?}"
        );
    }
}
