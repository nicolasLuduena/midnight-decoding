//! Shared transaction reader body compiled once per compatible ledger version.
//!
//! Each ledger version module (`v8` and `v9`) includes this file with
//! `#[path = "read.rs"]` and provides its version's crate aliases
//! (`coin_structure`, `ledger`, `onchain_runtime`, `storage`,
//! `transient_crypto`, `zswap`), its `Signature` type, its `LEDGER_VERSION`,
//! and its `LOGGED` callback (`Some(fn)` for versions with typed contract
//! events, `None` for versions with untyped logs).

#[cfg(test)]
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;

use midnight_base_crypto::hash::PersistentHashWriter;
#[cfg(test)]
use midnight_serialize::Tagged;
use midnight_serialize::{tagged_deserialize, tagged_serialize};

use super::coin_structure::coin::UserAddress;
use super::ledger::structure::{
    ClaimKind as LedgerClaimKind, ClaimRewardsTransaction, ContractAction as LedgerAction,
    ContractCall, ContractDeploy, ProofMarker, StandardTransaction,
    Transaction as LedgerTransaction, UnshieldedOffer,
};
use super::onchain_runtime::ops::Op;
use super::onchain_runtime::result_mode::ResultModeVerify;
use super::onchain_runtime::state::{AlignedValueChecked, StateValue};
use super::storage::DefaultDB;
use super::storage::arena::{ArenaHash, Sp};
use super::storage::db::DB;
use super::storage::storage::Array;
use super::transient_crypto::commitment::PureGeneratorPedersen;
use super::transient_crypto::proofs::Proof;
use super::zswap::Offer as LedgerShieldedOffer;
use super::{LEDGER_VERSION, LOGGED, Signature};
use crate::events::{Log, Logged};
use crate::model::entry_point_name;
use crate::{
    ActionKind, Claim, ClaimKind, ContractAction, ContractEvent, ContractEvents, DustActions,
    Limits, Part, ShieldedOffer, Transaction, TransactionKind, UnshieldedInput, UnshieldedOutput,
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

/// Deserializes a transaction of this ledger version (including its tag) into
/// the upstream ledger's own transaction type without applying Read's item
/// limits.
pub(crate) fn decode(mut bytes: &[u8]) -> Result<Full, String> {
    tagged_deserialize(&mut bytes).map_err(|error| error.to_string())
}

/// Reads a transaction of this ledger version (including its tag) within
/// `limits`.
pub(crate) fn read(mut bytes: &[u8], limits: Limits) -> Result<Transaction, String> {
    let transaction: Full = tagged_deserialize(&mut bytes).map_err(|error| error.to_string())?;

    if let LedgerTransaction::Standard(standard) = &transaction {
        within_budget(standard, limits.max_items)?;
    }

    let hash = transaction.transaction_hash().0.0;

    match &transaction {
        LedgerTransaction::Standard(standard) => standard_transaction(hash, standard, limits),
        LedgerTransaction::ClaimRewards(claim) => Ok(claim_transaction(hash, claim, limits)),
    }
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
    fn take(&mut self, count: usize) -> Result<(), String> {
        self.remaining = self.remaining.checked_sub(count).ok_or_else(|| {
            format!(
                "it holds more than {} intents, contract actions, coins, shielded offers \
                 and Dust actions",
                self.limit
            )
        })?;

        Ok(())
    }
}

/// Verifies that `standard` holds at most `max_items` items by summing the
/// lengths stored with each list before walking any list's elements.
fn within_budget(standard: &Standard, max_items: usize) -> Result<(), String> {
    let mut budget = Budget::new(max_items);

    budget.take(standard.intents.size())?;
    budget.take(standard.fallible_coins.size())?;

    // Both maps are within `max_items`, so iterating their entries is bounded.
    for (_, intent) in standard.intents() {
        budget.take(intent.actions.len())?;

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
    }

    Ok(())
}

/// Converts a list length into a `u32` count.
fn count(items: usize) -> Result<u32, String> {
    u32::try_from(items).map_err(|_| format!("it holds {items} items of one kind"))
}

fn claim_transaction(
    hash: [u8; 32],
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
    standard: &Standard,
    limits: Limits,
) -> Result<Transaction, String> {
    let mut ttl: Option<u64> = None;
    let mut actions = Actions::new(limits);
    let mut unshielded_inputs = vec![];
    let mut unshielded_outputs = vec![];
    let mut dust_actions = DustActions::default();

    let mut intents: Vec<_> = standard.intents().collect();
    intents.sort_by_key(|(segment, _)| *segment);

    for (segment, intent) in &intents {
        let segment = *segment;

        let intent_ttl = intent.ttl.to_secs();
        ttl = Some(ttl.map_or(intent_ttl, |earliest| earliest.min(intent_ttl)));

        let offers = [
            (Part::Guaranteed, &intent.guaranteed_unshielded_offer),
            (Part::Fallible, &intent.fallible_unshielded_offer),
        ];

        for (part, offer) in offers {
            if let Some(offer) = offer {
                unshielded(
                    segment,
                    part,
                    offer,
                    &mut unshielded_inputs,
                    &mut unshielded_outputs,
                );
            }
        }

        for action in intent.actions.iter_deref() {
            actions.push(segment, action)?;
        }

        if let Some(dust) = &intent.dust_actions {
            dust_actions.spends = dust_actions
                .spends
                .checked_add(count(dust.spends.len())?)
                .ok_or("its Dust spends are too many to count")?;
            dust_actions.registrations = dust_actions
                .registrations
                .checked_add(count(dust.registrations.len())?)
                .ok_or("its Dust registrations are too many to count")?;

            for spend in dust.spends.iter_deref() {
                dust_actions.fee_offered_by_spends = dust_actions
                    .fee_offered_by_spends
                    .checked_add(spend.v_fee)
                    .ok_or("the fees its Dust spends offer add up past 2^128")?;
            }

            for registration in dust.registrations.iter_deref() {
                dust_actions.fee_allowed_from_registrations = dust_actions
                    .fee_allowed_from_registrations
                    .checked_add(registration.allow_fee_payment)
                    .ok_or("the fees its Dust registrations allow add up past 2^128")?;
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
        contract_actions: actions.read,
        unshielded_inputs,
        unshielded_outputs,
        shielded_offers,
        dust_actions,
        contract_events,
    })
}

/// Counts shielded coins touched by `offer` at `segment` and `part`.
fn shielded_offer(segment: u16, part: Part, offer: &CoinOffer) -> Result<ShieldedOffer, String> {
    Ok(ShieldedOffer {
        segment,
        part,
        inputs: count(offer.inputs.len())?,
        outputs: count(offer.outputs.len())?,
        transients: count(offer.transient.len())?,
    })
}

fn unshielded(
    segment: u16,
    part: Part,
    offer: &Offer,
    inputs: &mut Vec<UnshieldedInput>,
    outputs: &mut Vec<UnshieldedOutput>,
) {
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

    for output in offer.outputs.iter_deref() {
        outputs.push(UnshieldedOutput {
            segment,
            part,
            owner: output.owner.0.0,
            token_type: output.type_.0.0,
            value: output.value,
        });
    }
}

/// Accumulates contract actions while enforcing entry-point name and
/// deployment hashing byte limits.
struct Actions {
    read: Vec<ContractAction>,
    /// Contract calls paired with their index in `read`.
    calls: Vec<(usize, Call)>,
    /// Remaining bytes of entry point names that may be copied.
    name_bytes_left: usize,
    max_name_bytes: usize,
    /// Remaining bytes that may be hashed to compute deployment addresses.
    hash_bytes_left: usize,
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
            max_hashed_bytes: limits.max_hashed_bytes,
        }
    }

    /// Reads one contract action belonging to the intent at `segment`.
    fn push(
        &mut self,
        segment: u16,
        action: &LedgerAction<ProofMarker, DefaultDB>,
    ) -> Result<(), String> {
        let action = match action {
            LedgerAction::Call(call) => {
                let name: &[u8] = call.entry_point.as_ref();
                self.name_bytes_left =
                    self.name_bytes_left
                        .checked_sub(name.len())
                        .ok_or_else(|| {
                            format!(
                                "its entry point names take more than {} bytes",
                                self.max_name_bytes
                            )
                        })?;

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
                    entry_point: entry_point_name(name),
                    unreadable_logs: Some(0),
                }
            }
            LedgerAction::Deploy(deploy) => ContractAction {
                segment,
                parts: vec![Part::Fallible],
                kind: ActionKind::Deploy,
                contract: self.address(deploy)?,
                entry_point: None,
                unreadable_logs: Some(0),
            },
            LedgerAction::Maintain(update) => ContractAction {
                segment,
                parts: vec![Part::Fallible],
                kind: ActionKind::Maintain,
                contract: update.address.0.0,
                entry_point: None,
                unreadable_logs: Some(0),
            },
        };

        self.read.push(action);

        Ok(())
    }

    /// Computes the deployed contract's address the same way the upstream
    /// ledger does (SHA-256 of the full tagged serialization of `deploy`),
    /// bounded by `hash_bytes_left`.
    fn address(&mut self, deploy: &ContractDeploy<DefaultDB>) -> Result<[u8; 32], String> {
        let mut hasher = BoundedHasher {
            hasher: PersistentHashWriter::new(),
            left: &mut self.hash_bytes_left,
        };

        tagged_serialize(deploy, &mut hasher).map_err(|_| {
            format!(
                "its deployments take more than {} bytes to hash",
                self.max_hashed_bytes
            )
        })?;

        Ok(hasher.hasher.finalize().0)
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

/// Hashes written bytes up to `left` bytes, failing with an I/O error if more
/// bytes are written.
struct BoundedHasher<'a> {
    hasher: PersistentHashWriter,
    left: &'a mut usize,
}

impl io::Write for BoundedHasher<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        *self.left = self
            .left
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("too many bytes to hash"))?;

        io::Write::write(&mut self.hasher, bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
