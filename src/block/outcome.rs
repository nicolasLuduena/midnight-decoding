//! How a Midnight transaction fared, as the runtime events of the extrinsic
//! that carries it report.
//!
//! A transaction's bytes say what it tries to do, not what the chain did with
//! it. The node's runtime records what happened as runtime events while it
//! applies the extrinsic carrying the transaction. [`settle`] reads those
//! events against the transaction's description and returns the transaction's
//! [`Status`], the hash the node reported, which fallible segments took
//! effect, and for each item in the transaction whether it took effect.
//!
//! The events read from the runtime:
//!
//! - `Midnight.TxApplied` when every part of the transaction took effect, and
//!   `Midnight.TxPartialSuccess` when the guaranteed part took effect and at
//!   least one fallible segment did not. Each names the transaction by hash.
//! - `System.ExtrinsicSuccess` when the extrinsic went through, and
//!   `System.ExtrinsicFailed` when it did not. The Midnight pallet has no
//!   failure event of its own: when the ledger refuses a transaction, the
//!   extrinsic fails, the runtime reverts all of its events, and records only
//!   `System.ExtrinsicFailed`.
//! - `Midnight.UnshieldedTokens`, the unshielded coins the transaction spent
//!   and created. The node lists the coins of the guaranteed part and of each
//!   fallible segment that took effect, omitting those of segments that
//!   failed.
//!
//! Under `TxPartialSuccess`, a fallible segment is proven to have taken effect
//! when every unshielded coin it declares is listed, and proven to have failed
//! when none is listed (in events that list coins and account for every
//! guaranteed spend) or when it is the transaction's only fallible segment. A
//! segment with some of its coins listed and some not contradicts the rule and
//! leaves every segment unsettled, and a segment that declares no unshielded
//! coins, among several, stays unsettled.
//!
//! [`settle_system`] reads the `System` events of the extrinsic carrying a
//! Midnight system transaction and returns its [`SystemStatus`].

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value as Json};

use super::{Event, MIDNIGHT_PALLET, MIDNIGHT_SYSTEM_PALLET, SYSTEM_PALLET, parse_hash};
use crate::{Part, Transaction};

/// The Midnight pallet's event for a transaction that took effect in full.
pub const TX_APPLIED: &str = "TxApplied";
/// The Midnight pallet's event for a transaction whose guaranteed part took
/// effect and at least one of whose fallible segments did not.
pub const TX_PARTIAL_SUCCESS: &str = "TxPartialSuccess";
/// The Midnight pallet's event that lists the unshielded coins a transaction
/// spent and created.
pub const UNSHIELDED_TOKENS: &str = "UnshieldedTokens";
/// The System pallet's event for an extrinsic that went through.
pub const EXTRINSIC_SUCCESS: &str = "ExtrinsicSuccess";
/// The System pallet's event for an extrinsic that failed.
pub const EXTRINSIC_FAILED: &str = "ExtrinsicFailed";

const TX_HASH: &str = "tx_hash";
const SPENT: &str = "spent";
const CREATED: &str = "created";
const INTENT_HASH: &str = "intent_hash";
const OUTPUT_NO: &str = "output_no";

/// How a transaction fared on chain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Status {
    /// Every part of the transaction took effect.
    Applied,
    /// Its guaranteed part took effect, and at least one of its fallible
    /// segments did not.
    PartlyApplied,
    /// The extrinsic is in its block, and nothing of the transaction took
    /// effect.
    Failed,
    /// The events do not settle the transaction, with the reason.
    Unknown(String),
}

/// How a transaction fared, and whether each fallible segment and declared
/// item took effect.
///
/// For each list field (`contract_actions`, `unshielded_inputs`,
/// `unshielded_outputs`, `shielded_offers`, `contract_events`), entries align
/// 1-to-1 with the corresponding list on [`Transaction`]: `Some(true)` if the
/// item took effect, `Some(false)` if it did not, or `None` when the events do
/// not settle it. When `transaction` was `None` (e.g. unreadable bytes), the
/// item lists and `fallible_segments` are empty while [`Outcome::status`] and
/// [`Outcome::reported_hash`] are still populated from the events.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Outcome {
    /// Overall status of the transaction.
    pub status: Status,
    /// The transaction's hash as the node reports it: the hash named by its
    /// extrinsic's single `Midnight.TxApplied` or `Midnight.TxPartialSuccess`
    /// event. `None` when no such event (or more than one) names a readable
    /// hash, or when no events are available.
    pub reported_hash: Option<[u8; 32]>,
    /// Per-fallible-segment settlement for every fallible segment present in
    /// the transaction: `Some(true)` if proven applied, `Some(false)` if
    /// failed, or `None` if unsettled by the runtime events.
    pub fallible_segments: BTreeMap<u16, Option<bool>>,
    /// Whether each contract action took effect: `Some(true)` when every part
    /// it runs in did, `Some(false)` when one of them did not, `None`
    /// otherwise. An action that runs in no part counts as guaranteed.
    pub contract_actions: Vec<Option<bool>>,
    /// Whether each unshielded input took effect.
    pub unshielded_inputs: Vec<Option<bool>>,
    /// Whether each unshielded output took effect.
    pub unshielded_outputs: Vec<Option<bool>>,
    /// Whether each shielded offer took effect.
    pub shielded_offers: Vec<Option<bool>>,
    /// Whether each contract event happened (whether the part of its call
    /// that logged it took effect).
    pub contract_events: Vec<Option<bool>>,
}

impl Outcome {
    /// Returns the fallible segment numbers known to have taken effect, in
    /// ascending order.
    pub fn applied_segments(&self) -> Vec<u16> {
        self.fallible_segments
            .iter()
            .filter_map(|(&seg, &fate)| (fate == Some(true)).then_some(seg))
            .collect()
    }

    /// Returns the fallible segment numbers known not to have taken effect, in
    /// ascending order.
    pub fn failed_segments(&self) -> Vec<u16> {
        self.fallible_segments
            .iter()
            .filter_map(|(&seg, &fate)| (fate == Some(false)).then_some(seg))
            .collect()
    }

    /// Returns the fallible segment numbers not settled by the runtime events,
    /// in ascending order.
    pub fn unsettled_segments(&self) -> Vec<u16> {
        self.fallible_segments
            .iter()
            .filter_map(|(&seg, &fate)| fate.is_none().then_some(seg))
            .collect()
    }
}

/// Determines how `transaction` fared from the runtime events of the extrinsic
/// that carries it, in the order the chain recorded them.
///
/// Pass `Err(reason)` when the block's events are unavailable or unreadable to
/// obtain [`Status::Unknown`] carrying `reason`. Pass `transaction = None` for
/// a transaction whose bytes could not be decoded: its status and reported
/// hash are still extracted from the events, though its hash cannot be checked
/// against the bytes.
pub fn settle(transaction: Option<&Transaction>, events: Result<&[&Event], &str>) -> Outcome {
    let status = match events {
        Ok(events) => status(transaction.map(|tx| tx.hash), events),
        Err(why) => Status::Unknown(why.to_string()),
    };
    let reported_hash = events.ok().and_then(reported_hash);

    let Some(tx) = transaction else {
        return Outcome {
            status,
            reported_hash,
            fallible_segments: BTreeMap::new(),
            contract_actions: vec![],
            unshielded_inputs: vec![],
            unshielded_outputs: vec![],
            shielded_offers: vec![],
            contract_events: vec![],
        };
    };

    let (guaranteed, segments) = match (&status, events) {
        (Status::Applied, Ok(events)) => (Some(true), applied_segments(tx, events)),
        (Status::PartlyApplied, Ok(events)) => (Some(true), partly_applied_segments(tx, events)),
        (Status::Failed, _) => (Some(false), Segments::All(false)),
        _ => (None, Segments::Unknown),
    };

    let part = |segment: u16, part: Part| match part {
        Part::Guaranteed => guaranteed,
        Part::Fallible => segments.fate(segment),
    };

    let fallible_segment_map: BTreeMap<u16, Option<bool>> = fallible_segments(tx)
        .into_iter()
        .map(|segment| (segment, segments.fate(segment)))
        .collect();

    let action = |position: usize| {
        let action = tx.contract_actions.get(position)?;
        let parts = match action.parts.as_slice() {
            [] => &[Part::Guaranteed][..],
            parts => parts,
        };
        every(parts.iter().map(|&each| part(action.segment, each)))
    };

    Outcome {
        fallible_segments: fallible_segment_map,
        contract_actions: (0..tx.contract_actions.len()).map(action).collect(),
        unshielded_inputs: tx
            .unshielded_inputs
            .iter()
            .map(|input| part(input.segment, input.part))
            .collect(),
        unshielded_outputs: tx
            .unshielded_outputs
            .iter()
            .map(|output| part(output.segment, output.part))
            .collect(),
        shielded_offers: tx
            .shielded_offers
            .iter()
            .map(|offer| part(offer.segment, offer.part))
            .collect(),
        contract_events: tx
            .contract_events
            .events()
            .iter()
            .map(|event| {
                let position = usize::try_from(event.action).ok()?;
                let action = tx.contract_actions.get(position)?;
                part(action.segment, event.part)
            })
            .collect(),
        status,
        reported_hash,
    }
}

/// How a Midnight system transaction fared on chain.
///
/// A system transaction takes effect in full or not at all, so it has no
/// partial outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SystemStatus {
    /// The extrinsic carrying the system transaction went through.
    Applied,
    /// The extrinsic is in its block, and the system transaction took no
    /// effect.
    Failed,
    /// The events do not settle the system transaction, with the reason.
    Unknown(String),
}

/// Determines how a system transaction fared from the runtime events of the
/// extrinsic that carries it (`MidnightSystem.send_mn_system_transaction`).
///
/// The extrinsic went through when it has a single `System.ExtrinsicSuccess`
/// event, and failed when it has a single `System.ExtrinsicFailed` event. A
/// failed extrinsic's events are taken back, so one that still carries events
/// of the `MidnightSystem` (or `Midnight`) pallet is contradictory and settles
/// as [`SystemStatus::Unknown`], as do events with neither, both, or several of
/// the `System` events. Pass `Err(reason)` when the block's events are
/// unavailable or unreadable to obtain [`SystemStatus::Unknown`] carrying
/// `reason`.
pub fn settle_system(events: Result<&[&Event], &str>) -> SystemStatus {
    let events = match events {
        Ok(events) => events,
        Err(why) => return SystemStatus::Unknown(why.to_string()),
    };

    match went_through(events, &[MIDNIGHT_SYSTEM_PALLET, MIDNIGHT_PALLET]) {
        Ok(true) => SystemStatus::Applied,
        Ok(false) => SystemStatus::Failed,
        Err(why) => SystemStatus::Unknown(why),
    }
}

/// Whether the extrinsic whose events are `events` went through: `Ok(true)`
/// for a single `System.ExtrinsicSuccess`, `Ok(false)` for a single
/// `System.ExtrinsicFailed` with no event of the `taken_back` pallets (whose
/// events a failed extrinsic takes back), and otherwise the reason the events
/// do not say.
fn went_through(events: &[&Event], taken_back: &[&str]) -> Result<bool, String> {
    let count = |name: &str| {
        events
            .iter()
            .filter(|event| is(event, SYSTEM_PALLET, name))
            .count()
    };

    match (count(EXTRINSIC_SUCCESS), count(EXTRINSIC_FAILED)) {
        (1, 0) => Ok(true),
        (0, 1) => match events
            .iter()
            .find(|event| taken_back.contains(&event.pallet.as_str()))
        {
            Some(event) => Err(format!(
                "its extrinsic failed, yet has events of the {} pallet, which a failed \
                 extrinsic takes back",
                event.pallet
            )),
            None => Ok(false),
        },
        (0, 0) => Err(format!(
            "its extrinsic has neither a {SYSTEM_PALLET}.{EXTRINSIC_SUCCESS} nor a \
             {SYSTEM_PALLET}.{EXTRINSIC_FAILED} event"
        )),
        (success, failure) => Err(format!(
            "its extrinsic has {success} {SYSTEM_PALLET}.{EXTRINSIC_SUCCESS} and {failure} \
             {SYSTEM_PALLET}.{EXTRINSIC_FAILED} events, where one of them is expected"
        )),
    }
}

/// The hash named by the single `Midnight.TxApplied` or `TxPartialSuccess`
/// event of `events`, or `None` when none or more than one names a readable
/// hash.
fn reported_hash(events: &[&Event]) -> Option<[u8; 32]> {
    let mut named = events
        .iter()
        .filter(|event| {
            is(event, MIDNIGHT_PALLET, TX_APPLIED) || is(event, MIDNIGHT_PALLET, TX_PARTIAL_SUCCESS)
        })
        .filter_map(|event| details(event)?.get(TX_HASH));

    match (named.next(), named.next()) {
        (Some(hash), None) => parse_hash(hash.as_str()?),
        _ => None,
    }
}

/// Whether every one of `fates` took effect: `Some(false)` when one did not,
/// `Some(true)` when each did, `None` otherwise.
fn every(fates: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut all = Some(true);
    for fate in fates {
        match fate {
            Some(false) => return Some(false),
            None => all = None,
            Some(true) => {}
        }
    }
    all
}

/// Whether each fallible segment of a transaction took effect.
enum Segments {
    /// Every one did, or none did.
    All(bool),
    /// The fates the events prove, by segment; nothing is known of the others.
    Proven(BTreeMap<u16, bool>),
    /// None is known.
    Unknown,
}

impl Segments {
    fn fate(&self, segment: u16) -> Option<bool> {
        match self {
            Segments::All(fate) => Some(*fate),
            Segments::Proven(fates) => fates.get(&segment).copied(),
            Segments::Unknown => None,
        }
    }
}

fn is(event: &Event, pallet: &str, name: &str) -> bool {
    event.pallet == pallet && event.name == name
}

/// The details of an event of the Midnight pallet. Its runtimes give each
/// event one unnamed field, a struct of the event's details, written under
/// `"0"`.
fn details(event: &Event) -> Option<&Map<String, Json>> {
    match event.fields.get("0") {
        Some(Json::Object(details)) if event.fields.len() == 1 => Some(details),
        _ => None,
    }
}

fn status(hash: Option<[u8; 32]>, events: &[&Event]) -> Status {
    for event in events
        .iter()
        .filter(|event| event.pallet == MIDNIGHT_PALLET)
    {
        let name = &event.name;
        let names_its_transaction = [TX_APPLIED, TX_PARTIAL_SUCCESS].contains(&name.as_str());

        let named = match details(event).and_then(|details| details.get(TX_HASH)) {
            None if names_its_transaction => {
                return Status::Unknown(format!(
                    "its {MIDNIGHT_PALLET}.{name} event names no transaction hash"
                ));
            }
            None => continue,
            Some(named) => named,
        };

        let Some(reported) = named.as_str().and_then(parse_hash) else {
            return Status::Unknown(format!(
                "its {MIDNIGHT_PALLET}.{name} event names an unreadable transaction hash: {named}"
            ));
        };

        if let Some(hash) = hash.filter(|hash| *hash != reported) {
            return Status::Unknown(format!(
                "its {MIDNIGHT_PALLET}.{name} event names the transaction {}, but the \
                 transaction's bytes hash to {}",
                hex::encode(reported),
                hex::encode(hash)
            ));
        }
    }

    let count = |name: &str| {
        events
            .iter()
            .filter(|event| is(event, MIDNIGHT_PALLET, name))
            .count()
    };

    match went_through(events, &[MIDNIGHT_PALLET]) {
        Err(why) => Status::Unknown(why),
        Ok(false) => Status::Failed,
        Ok(true) => match (count(TX_APPLIED), count(TX_PARTIAL_SUCCESS)) {
            (1, 0) => Status::Applied,
            (0, 1) => Status::PartlyApplied,
            (applied, partly) => Status::Unknown(format!(
                "its extrinsic went through with {applied} {MIDNIGHT_PALLET}.{TX_APPLIED} and \
                 {partly} {MIDNIGHT_PALLET}.{TX_PARTIAL_SUCCESS} events, where one of them is \
                 expected"
            )),
        },
    }
}

/// An unshielded coin, identified by the hash of the intent that created it
/// and its output number in that intent.
type Coin = ([u8; 32], u32);

/// The coins listed under `field` (`"spent"` or `"created"`) in the
/// `UnshieldedTokens` events of `events`, each identified by `(intent_hash,
/// output_no)`, or `None` when an `UnshieldedTokens` event or one of its coins
/// under `field` is unreadable: a coin that cannot be read might be any coin,
/// so the list cannot show which coins are missing.
fn unshielded_coins(events: &[&Event], field: &str) -> Option<BTreeSet<Coin>> {
    let mut coins = BTreeSet::new();
    for event in events
        .iter()
        .filter(|event| is(event, MIDNIGHT_PALLET, UNSHIELDED_TOKENS))
    {
        for coin in details(event)?.get(field)?.as_array()? {
            let intent = parse_hash(coin.get(INTENT_HASH)?.as_str()?)?;
            let output_no = u32::try_from(coin.get(OUTPUT_NO)?.as_u64()?).ok()?;
            coins.insert((intent, output_no));
        }
    }
    Some(coins)
}

fn applied_segments(tx: &Transaction, events: &[&Event]) -> Segments {
    let lists_every_spent_coin = |spent: BTreeSet<Coin>| {
        tx.unshielded_inputs
            .iter()
            .all(|input| spent.contains(&(input.intent_hash, input.output_no)))
    };
    match unshielded_coins(events, SPENT).is_some_and(lists_every_spent_coin) {
        true => Segments::All(true),
        false => Segments::Unknown,
    }
}

/// Whether the coins a fallible segment declares appear among the coins the
/// events list.
#[derive(Default)]
struct Listed {
    /// At least one of its coins is listed.
    some: bool,
    /// At least one of its coins is not listed.
    missing: bool,
}

/// For each coin `declared` (as `(segment, part, coin)`) by a fallible
/// segment, its segment and whether `listed` lists it.
///
/// A listed coin that more than one part declares (the guaranteed part, or
/// another fallible segment, of a merged transaction) is left out: the list
/// does not say which of them spent or created it. An unlisted one stays in,
/// since no part that declares it took effect.
fn fallible_coins(declared: &[(u16, Part, Coin)], listed: &BTreeSet<Coin>) -> Vec<(u16, bool)> {
    let mut parts: BTreeMap<Coin, BTreeSet<(bool, u16)>> = BTreeMap::new();
    for (segment, part, coin) in declared {
        parts
            .entry(*coin)
            .or_default()
            .insert((*part == Part::Guaranteed, *segment));
    }

    declared
        .iter()
        .filter(|(_, part, _)| *part == Part::Fallible)
        .filter_map(|(segment, _, coin)| {
            let is_listed = listed.contains(coin);
            let shared = parts.get(coin).is_some_and(|parts| parts.len() > 1);
            (!(is_listed && shared)).then_some((*segment, is_listed))
        })
        .collect()
}

/// Which fallible segments of a partly applied transaction took effect.
///
/// The node lists the unshielded coins of the guaranteed part and of every
/// fallible segment that took effect, so, once the listed coins account for
/// every guaranteed input and output:
///
/// - a segment all of whose declared unshielded coins are listed took effect;
/// - a segment none of whose declared unshielded coins are listed, in events
///   that list coins at all, did not;
/// - a segment with some of its coins listed and some not contradicts the
///   rule, and leaves every segment unsettled;
/// - a segment that declares no unshielded coins (only shielded offers or
///   contract actions) stays unsettled, unless it is the transaction's only
///   fallible segment: `TxPartialSuccess` says at least one fallible segment
///   failed, so the only one did.
///
/// A listed coin that more than one part declares proves nothing (see
/// [`fallible_coins`]). Events that show every fallible segment took effect
/// contradict `TxPartialSuccess` and settle none.
fn partly_applied_segments(tx: &Transaction, events: &[&Event]) -> Segments {
    let (Some(spent), Some(created)) = (
        unshielded_coins(events, SPENT),
        unshielded_coins(events, CREATED),
    ) else {
        return Segments::Unknown;
    };

    let inputs: Vec<(u16, Part, Coin)> = tx
        .unshielded_inputs
        .iter()
        .map(|input| {
            (
                input.segment,
                input.part,
                (input.intent_hash, input.output_no),
            )
        })
        .collect();
    let outputs: Vec<(u16, Part, Coin)> = tx
        .unshielded_outputs
        .iter()
        .map(|output| {
            (
                output.segment,
                output.part,
                (output.intent_hash, output.output_no),
            )
        })
        .collect();

    let lists_guaranteed = |declared: &[(u16, Part, Coin)], listed: &BTreeSet<Coin>| {
        declared
            .iter()
            .filter(|(_, part, _)| *part == Part::Guaranteed)
            .all(|(_, _, coin)| listed.contains(coin))
    };
    if !lists_guaranteed(&inputs, &spent) || !lists_guaranteed(&outputs, &created) {
        return Segments::Unknown;
    }

    let mut listed: BTreeMap<u16, Listed> = BTreeMap::new();
    for (segment, is_listed) in fallible_coins(&inputs, &spent)
        .into_iter()
        .chain(fallible_coins(&outputs, &created))
    {
        let seen = listed.entry(segment).or_default();
        seen.some |= is_listed;
        seen.missing |= !is_listed;
    }

    let lists_coins = events
        .iter()
        .any(|event| is(event, MIDNIGHT_PALLET, UNSHIELDED_TOKENS));

    let mut fates = BTreeMap::new();
    for (segment, seen) in listed {
        match (seen.some, seen.missing) {
            (true, true) => return Segments::Unknown,
            (true, false) => {
                fates.insert(segment, true);
            }
            (false, true) if lists_coins => {
                fates.insert(segment, false);
            }
            _ => {}
        }
    }

    let segments = fallible_segments(tx);

    let mut each = segments.iter();
    if let (Some(&only), None) = (each.next(), each.next()) {
        return match fates.get(&only) {
            Some(true) => Segments::Unknown,
            _ => Segments::Proven(BTreeMap::from([(only, false)])),
        };
    }

    if !segments.is_empty()
        && segments
            .iter()
            .all(|segment| fates.get(segment) == Some(&true))
    {
        return Segments::Unknown;
    }

    Segments::Proven(fates)
}

fn fallible_segments(tx: &Transaction) -> BTreeSet<u16> {
    let fallible = |part: Part| part == Part::Fallible;

    let actions = tx
        .contract_actions
        .iter()
        .filter(|action| action.parts.contains(&Part::Fallible))
        .map(|action| action.segment);
    let inputs = tx
        .unshielded_inputs
        .iter()
        .filter(|input| fallible(input.part))
        .map(|input| input.segment);
    let outputs = tx
        .unshielded_outputs
        .iter()
        .filter(|output| fallible(output.part))
        .map(|output| output.segment);
    let offers = tx
        .shielded_offers
        .iter()
        .filter(|offer| fallible(offer.part))
        .map(|offer| offer.segment);

    actions.chain(inputs).chain(outputs).chain(offers).collect()
}

#[cfg(test)]
pub(crate) mod built {
    use serde_json::{Value as Json, json};

    use super::*;
    use crate::block::Phase;

    pub fn event(pallet: &str, name: &str, fields: Json) -> Event {
        Event {
            phase: Phase::ApplyExtrinsic(3),
            pallet: pallet.into(),
            name: name.into(),
            fields: fields.as_object().unwrap().clone(),
            topics: vec![],
        }
    }

    pub fn midnight(name: &str, details: Json) -> Event {
        event(MIDNIGHT_PALLET, name, json!({ "0": details }))
    }

    fn dispatch_info() -> Json {
        json!({ "class": "Normal", "pays_fee": "Yes",
                "weight": { "proof_size": "0", "ref_time": "1" } })
    }

    pub fn tx_applied(hash: [u8; 32]) -> Event {
        midnight(TX_APPLIED, json!({ "tx_hash": hex::encode(hash) }))
    }

    pub fn tx_partial_success(hash: [u8; 32]) -> Event {
        midnight(TX_PARTIAL_SUCCESS, json!({ "tx_hash": hex::encode(hash) }))
    }

    pub fn extrinsic_success() -> Event {
        event(
            SYSTEM_PALLET,
            EXTRINSIC_SUCCESS,
            json!({ "dispatch_info": dispatch_info() }),
        )
    }

    pub fn extrinsic_failed() -> Event {
        event(
            SYSTEM_PALLET,
            EXTRINSIC_FAILED,
            json!({
                "dispatch_error": { "Module": { "index": 5, "error": "03000000" } },
                "dispatch_info": dispatch_info(),
            }),
        )
    }

    pub fn report(kind: &str, hash: [u8; 32], contract: [u8; 32]) -> Event {
        let mut address = b"midnight:contract-address[v2]:".to_vec();
        address.extend(contract);
        midnight(
            kind,
            json!({ "tx_hash": hex::encode(hash), "contract_address": hex::encode(address) }),
        )
    }

    pub fn unshielded_tokens(spent: &[([u8; 32], u32)]) -> Event {
        unshielded_tokens_with_created(spent, &[])
    }

    pub fn unshielded_tokens_with_created(
        spent: &[([u8; 32], u32)],
        created: &[([u8; 32], u32)],
    ) -> Event {
        let render = |list: &[([u8; 32], u32)]| -> Vec<Json> {
            list.iter()
                .map(|(intent, output_no)| {
                    json!({
                        "address": hex::encode([1; 32]),
                        "token_type": hex::encode([0; 32]),
                        "intent_hash": hex::encode(intent),
                        "value": "10",
                        "output_no": output_no,
                    })
                })
                .collect()
        };
        midnight(
            UNSHIELDED_TOKENS,
            json!({ "spent": render(spent), "created": render(created) }),
        )
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::built::*;
    use super::*;
    use crate::{
        ActionKind, ContractAction, ContractEvent, ContractEvents, DustActions, EventType,
        LedgerVersion, ShieldedOffer, TransactionKind, UnshieldedInput, UnshieldedOutput,
    };

    const HASH: [u8; 32] = [9; 32];

    fn applied() -> Event {
        tx_applied(HASH)
    }

    fn partial() -> Event {
        tx_partial_success(HASH)
    }

    fn success() -> Event {
        extrinsic_success()
    }

    fn failed() -> Event {
        extrinsic_failed()
    }

    fn spending(outputs: &[u32]) -> Event {
        let coins: Vec<_> = outputs.iter().map(|output| ([7; 32], *output)).collect();
        unshielded_tokens(&coins)
    }

    /// The `UnshieldedTokens` event of [`two_intents`] listing the inputs
    /// spending `spent`, and its guaranteed outputs with the fallible ones
    /// numbered `created`.
    fn coins(spent: &[u32], created: &[u32]) -> Event {
        let spent: Vec<_> = spent.iter().map(|output| ([7; 32], *output)).collect();
        let created: Vec<_> = [0, 2]
            .iter()
            .chain(created)
            .map(|output| ([8; 32], *output))
            .collect();
        unshielded_tokens_with_created(&spent, &created)
    }

    fn call(segment: u16, parts: &[Part], contract: u8) -> ContractAction {
        ContractAction {
            segment,
            parts: parts.to_vec(),
            kind: ActionKind::Call,
            contract: [contract; 32],
            entry_point: Some("go".into()),
            initial_state: None,
            maintenance_update: None,
            unreadable_logs: Some(0),
        }
    }

    fn input(segment: u16, part: Part, intent: u8, output_no: u32) -> UnshieldedInput {
        UnshieldedInput {
            segment,
            part,
            owner: [1; 32],
            token_type: [0; 32],
            value: 10,
            intent_hash: [intent; 32],
            output_no,
        }
    }

    fn output(segment: u16, part: Part, intent: u8, output_no: u32) -> UnshieldedOutput {
        UnshieldedOutput {
            segment,
            part,
            owner: [1; 32],
            token_type: [0; 32],
            value: 10,
            intent_hash: [intent; 32],
            output_no,
        }
    }

    fn offer(segment: u16, part: Part) -> ShieldedOffer {
        ShieldedOffer {
            segment,
            part,
            inputs: vec![],
            outputs: vec![],
            transients: vec![],
            deltas: vec![],
        }
    }

    fn logged(action: u32, part: Part) -> ContractEvent {
        ContractEvent {
            action,
            part,
            version: 1,
            event_type: EventType::Misc,
            data: vec![],
        }
    }

    fn two_intents() -> Transaction {
        Transaction {
            hash: HASH,
            ledger_version: LedgerVersion::V9,
            kind: TransactionKind::Standard,
            ttl: Some(1),
            intents: vec![],
            identifiers: vec![],
            contract_actions: vec![
                call(1, &[Part::Guaranteed, Part::Fallible], 10),
                call(2, &[Part::Fallible], 20),
                call(2, &[Part::Guaranteed], 30),
            ],
            unshielded_inputs: vec![
                input(1, Part::Guaranteed, 7, 0),
                input(1, Part::Fallible, 7, 1),
                input(2, Part::Guaranteed, 7, 2),
                input(2, Part::Fallible, 7, 3),
            ],
            unshielded_outputs: vec![
                output(1, Part::Guaranteed, 8, 0),
                output(1, Part::Fallible, 8, 1),
                output(2, Part::Guaranteed, 8, 2),
                output(2, Part::Fallible, 8, 3),
            ],
            shielded_offers: vec![
                offer(0, Part::Guaranteed),
                offer(1, Part::Fallible),
                offer(2, Part::Fallible),
            ],
            dust_actions: DustActions::default(),
            contract_events: ContractEvents::Read(vec![
                logged(0, Part::Guaranteed),
                logged(0, Part::Fallible),
                logged(1, Part::Fallible),
            ]),
        }
    }

    fn settled(events: &[Event]) -> Outcome {
        let events: Vec<&Event> = events.iter().collect();
        settle(Some(&two_intents()), Ok(&events))
    }

    fn marks(outcome: &Outcome) -> String {
        let mark = |marks: &[Option<bool>]| -> String {
            marks
                .iter()
                .map(|mark| match mark {
                    Some(true) => 't',
                    Some(false) => 'f',
                    None => '-',
                })
                .collect()
        };

        [
            &outcome.contract_actions,
            &outcome.unshielded_inputs,
            &outcome.unshielded_outputs,
            &outcome.shielded_offers,
            &outcome.contract_events,
        ]
        .map(|marks| mark(marks))
        .join(" ")
    }

    fn unknown(outcome: &Outcome) -> &str {
        match &outcome.status {
            Status::Unknown(why) => why,
            other => panic!("expected an unknown status, got {other:?}"),
        }
    }

    const ONLY_GUARANTEED: &str = "--t t-t- t-t- t-- t--";

    #[test]
    fn a_transaction_the_chain_applied_took_effect_in_full() {
        let outcome = settled(&[spending(&[0, 1, 2, 3]), applied(), success()]);

        assert_eq!(outcome.status, Status::Applied);
        assert_eq!(outcome.reported_hash, Some(HASH));
        assert_eq!(outcome.applied_segments(), vec![1, 2]);
        assert!(outcome.failed_segments().is_empty());
        assert_eq!(marks(&outcome), "ttt tttt tttt ttt ttt");
    }

    #[test]
    fn an_applied_transaction_whose_spent_coins_leave_one_out_settles_no_fallible_item() {
        for events in [
            vec![spending(&[0, 1, 2]), applied(), success()],
            vec![applied(), success()],
        ] {
            let outcome = settled(&events);

            assert_eq!(outcome.status, Status::Applied, "{events:?}");
            assert_eq!(marks(&outcome), ONLY_GUARANTEED, "{events:?}");
        }
    }

    #[test]
    fn a_transaction_whose_extrinsic_failed_took_no_effect() {
        let outcome = settled(&[failed()]);

        assert_eq!(outcome.status, Status::Failed);
        assert_eq!(outcome.reported_hash, None);
        assert!(outcome.applied_segments().is_empty());
        assert_eq!(outcome.failed_segments(), vec![1, 2]);
        assert_eq!(marks(&outcome), "fff ffff ffff fff fff");
    }

    #[test]
    fn a_partly_applied_transaction_listing_none_of_its_fallible_coins_failed_every_segment() {
        let outcome = settled(&[coins(&[0, 2], &[]), partial(), success()]);

        assert_eq!(outcome.status, Status::PartlyApplied);
        assert_eq!(outcome.failed_segments(), vec![1, 2]);
        assert_eq!(marks(&outcome), "fft tftf tftf tff tff");
    }

    #[test]
    fn a_segment_whose_coins_are_all_listed_took_effect_and_one_whose_coins_are_not_did_not() {
        let outcome = settled(&[coins(&[0, 2, 3], &[3]), partial(), success()]);

        assert_eq!(outcome.applied_segments(), vec![2]);
        assert_eq!(outcome.failed_segments(), vec![1]);
        assert_eq!(marks(&outcome), "ftt tftt tftt tft tft");
    }

    #[test]
    fn a_segment_with_only_some_of_its_coins_listed_settles_no_segment() {
        for events in [
            vec![coins(&[0, 2, 3], &[]), partial(), success()],
            vec![coins(&[0, 2], &[3]), partial(), success()],
            vec![spending(&[0, 1, 2]), coins(&[], &[3]), partial(), success()],
        ] {
            let outcome = settled(&events);

            assert_eq!(outcome.status, Status::PartlyApplied, "{events:?}");
            assert_eq!(outcome.unsettled_segments(), vec![1, 2], "{events:?}");
            assert_eq!(marks(&outcome), ONLY_GUARANTEED, "{events:?}");
        }
    }

    #[test]
    fn without_a_list_of_coins_no_segment_is_shown_to_have_failed() {
        let mut tx = two_intents();
        tx.unshielded_inputs
            .retain(|input| input.part == Part::Fallible);
        tx.unshielded_outputs
            .retain(|output| output.part == Part::Fallible);
        let events = [partial(), success()];
        let events: Vec<&Event> = events.iter().collect();

        let outcome = settle(Some(&tx), Ok(&events));

        assert_eq!(outcome.status, Status::PartlyApplied);
        assert_eq!(outcome.unsettled_segments(), vec![1, 2]);
    }

    #[test]
    fn an_unreadable_coin_settles_no_segment() {
        let mut unreadable = coins(&[0, 2, 3], &[3]);
        let Some(Json::Object(details)) = unreadable.fields.get_mut("0") else {
            unreachable!()
        };
        details["created"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "intent_hash": "not hex", "output_no": 1 }));

        let outcome = settled(&[unreadable, partial(), success()]);

        assert_eq!(outcome.status, Status::PartlyApplied);
        assert_eq!(marks(&outcome), ONLY_GUARANTEED);
    }

    #[test]
    fn the_only_fallible_segment_of_a_partly_applied_transaction_failed() {
        let mut tx = two_intents();
        tx.contract_actions.retain(|action| action.segment == 1);
        tx.unshielded_inputs.retain(|input| input.segment == 1);
        tx.unshielded_outputs.retain(|output| output.segment == 1);
        tx.shielded_offers.retain(|offer| offer.segment != 2);
        tx.contract_events = ContractEvents::Read(vec![]);
        let settle_with = |events: &[Event]| {
            let events: Vec<&Event> = events.iter().collect();
            settle(Some(&tx), Ok(&events))
        };

        let outcome = settle_with(&[coins(&[0], &[]), partial(), success()]);
        assert_eq!(outcome.failed_segments(), vec![1]);
        assert_eq!(marks(&outcome), "f tf tf tf ");

        let outcome = settle_with(&[coins(&[0, 1], &[1]), partial(), success()]);
        assert_eq!(outcome.unsettled_segments(), vec![1]);

        for (events, why) in [
            (vec![partial(), success()], "no coin is listed"),
            (
                vec![spending(&[0]), partial(), success()],
                "a guaranteed output is not listed",
            ),
        ] {
            assert_eq!(settle_with(&events).unsettled_segments(), vec![1], "{why}");
        }
    }

    #[test]
    fn a_listed_coin_another_part_also_declares_proves_nothing() {
        let mut tx = two_intents();
        tx.unshielded_outputs
            .retain(|output| (output.segment, output.part) != (2, Part::Fallible));
        let settle_with = |tx: &Transaction, events: &[Event]| {
            let events: Vec<&Event> = events.iter().collect();
            settle(Some(tx), Ok(&events))
        };

        for (shared, events) in [
            (0, vec![coins(&[0, 2], &[]), partial(), success()]),
            (0, vec![coins(&[0, 1, 2], &[1]), partial(), success()]),
            (1, vec![coins(&[0, 1, 2], &[1]), partial(), success()]),
        ] {
            tx.unshielded_inputs[3] = input(2, Part::Fallible, 7, shared);

            let outcome = settle_with(&tx, &events);

            assert_eq!(outcome.unsettled_segments(), vec![2], "{shared} {events:?}");
        }

        tx.unshielded_inputs[3] = input(2, Part::Fallible, 7, 1);
        let outcome = settle_with(&tx, &[coins(&[0, 2], &[]), partial(), success()]);
        assert_eq!(
            outcome.failed_segments(),
            vec![1, 2],
            "an unlisted shared coin"
        );
    }

    #[test]
    fn an_applied_transaction_with_an_unreadable_spent_coin_settles_no_fallible_item() {
        let mut unreadable = spending(&[0, 1, 2, 3]);
        let Some(Json::Object(details)) = unreadable.fields.get_mut("0") else {
            unreachable!()
        };
        details["spent"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "intent_hash": "not hex", "output_no": 1 }));

        let outcome = settled(&[unreadable, applied(), success()]);

        assert_eq!(outcome.status, Status::Applied);
        assert_eq!(marks(&outcome), ONLY_GUARANTEED);
    }

    #[test]
    fn reports_of_contract_actions_settle_nothing() {
        let every_action =
            || [10, 20, 30].map(|contract| report("ContractCall", HASH, [contract; 32]));

        for (listed, expected) in [
            (coins(&[0, 2], &[]), "fft tftf tftf tff tff"),
            (coins(&[0, 1, 2], &[1]), "tft tttf tttf ttf ttf"),
            (coins(&[0, 2, 3], &[3]), "ftt tftt tftt tft tft"),
            (coins(&[0, 2, 3], &[]), ONLY_GUARANTEED),
        ] {
            let mut events = every_action().to_vec();
            events.extend([listed.clone(), partial(), success()]);

            let outcome = settled(&events);

            assert_eq!(outcome.status, Status::PartlyApplied, "{listed:?}");
            assert_eq!(marks(&outcome), expected, "{listed:?}");
            assert_eq!(
                outcome,
                settled(&[listed.clone(), partial(), success()]),
                "{listed:?}"
            );
        }

        let mut events = every_action().to_vec();
        events.extend([partial(), success()]);
        assert_eq!(marks(&settled(&events)), ONLY_GUARANTEED);
    }

    #[test]
    fn spent_coins_that_show_every_fallible_segment_took_effect_settle_none() {
        let outcome = settled(&[coins(&[0, 1, 2, 3], &[1, 3]), partial(), success()]);

        assert_eq!(outcome.status, Status::PartlyApplied);
        assert_eq!(marks(&outcome), ONLY_GUARANTEED);
    }

    #[test]
    fn a_partly_applied_transaction_whose_spent_coins_leave_out_a_guaranteed_one_settles_none() {
        let outcome = settled(&[spending(&[0, 3]), partial(), success()]);

        assert_eq!(marks(&outcome), ONLY_GUARANTEED);
    }

    #[test]
    fn an_action_took_effect_only_when_every_part_it_runs_in_did() {
        let first = |events: &[Event]| {
            let outcome = settled(events);
            (
                outcome.contract_actions[0],
                outcome.contract_events[0],
                outcome.contract_events[1],
            )
        };

        assert_eq!(
            first(&[coins(&[0, 2, 3], &[]), partial(), success()]),
            (None, Some(true), None)
        );
        assert_eq!(
            first(&[coins(&[0, 2], &[]), partial(), success()]),
            (Some(false), Some(true), Some(false))
        );
        assert_eq!(
            first(&[coins(&[0, 1, 2], &[1]), partial(), success()]),
            (Some(true), Some(true), Some(true))
        );
        assert_eq!(first(&[failed()]), (Some(false), Some(false), Some(false)));
    }

    #[test]
    fn no_events_leave_the_status_unknown_and_nothing_marked() {
        let events: Vec<&Event> = vec![];
        let outcome = settle(Some(&two_intents()), Ok(&events));

        assert!(
            unknown(&outcome).contains("ExtrinsicSuccess"),
            "{outcome:?}"
        );
        assert_eq!(marks(&outcome), "--- ---- ---- --- ---");
    }

    #[test]
    fn events_that_could_not_be_had_leave_the_status_unknown_with_why() {
        let outcome = settle(
            Some(&two_intents()),
            Err("the block's events are unreadable"),
        );

        assert_eq!(unknown(&outcome), "the block's events are unreadable");
        assert_eq!(marks(&outcome), "--- ---- ---- --- ---");
    }

    #[test]
    fn events_that_disagree_leave_the_status_unknown() {
        for events in [
            vec![applied(), failed()],
            vec![applied(), success(), failed()],
            vec![partial(), applied(), success()],
            vec![applied(), applied(), success()],
            vec![success()],
            vec![applied()],
            vec![success(), success(), applied()],
            vec![spending(&[0]), failed()],
        ] {
            let outcome = settled(&events);

            unknown(&outcome);
            assert_eq!(marks(&outcome), "--- ---- ---- --- ---", "{events:?}");
        }
    }

    #[test]
    fn a_hash_the_events_name_that_is_not_the_transaction_s_leaves_the_status_unknown() {
        for other in [
            tx_applied([8; 32]),
            report("ContractCall", [8; 32], [10; 32]),
        ] {
            let outcome = settled(&[other, applied(), success()]);

            let why = unknown(&outcome);
            assert!(
                why.contains(&hex::encode([8; 32])) && why.contains(&hex::encode(HASH)),
                "{why}"
            );
            assert_eq!(marks(&outcome), "--- ---- ---- --- ---");
        }
    }

    #[test]
    fn a_status_event_that_names_no_readable_hash_leaves_the_status_unknown() {
        for details in [
            json!({}),
            json!({ "tx_hash": "not hex" }),
            json!({ "tx_hash": 5 }),
        ] {
            let outcome = settled(&[midnight(TX_APPLIED, details), success()]);

            unknown(&outcome);
        }

        let flat = event(
            MIDNIGHT_PALLET,
            TX_APPLIED,
            json!({ "tx_hash": hex::encode(HASH) }),
        );
        unknown(&settled(&[flat, success()]));
    }

    #[test]
    fn events_the_runtime_adds_later_or_of_other_pallets_are_ignored() {
        let outcome = settled(&[
            midnight("SomethingNew", json!({ "anything": [1, 2] })),
            event("Balances", "Withdraw", json!({ "amount": "5" })),
            midnight("PayoutMinted", json!({ "amount": "5", "receiver": "00" })),
            applied(),
            success(),
        ]);

        assert_eq!(outcome.status, Status::Applied);
    }

    #[test]
    fn a_transaction_whose_bytes_could_not_be_read_takes_its_status_and_hash_from_the_events() {
        let events = [partial(), success()];
        let events: Vec<&Event> = events.iter().collect();

        let outcome = settle(None, Ok(&events));

        assert_eq!(outcome.status, Status::PartlyApplied);
        assert_eq!(outcome.reported_hash, Some(HASH));
        assert_eq!(marks(&outcome), "    ");
    }

    #[test]
    fn a_failed_system_extrinsic_with_midnight_events_is_unknown() {
        let events = [partial(), failed()];
        let events: Vec<&Event> = events.iter().collect();

        match settle_system(Ok(&events)) {
            SystemStatus::Unknown(why) => assert!(why.contains(MIDNIGHT_PALLET), "{why}"),
            other => panic!("expected an unknown status, got {other:?}"),
        }
    }

    fn struct_fields(types: &scale_info::PortableRegistry, id: u32) -> Vec<(Option<String>, u32)> {
        match &types.resolve(id).unwrap().type_def {
            scale_info::TypeDef::Composite(composite) => composite
                .fields
                .iter()
                .map(|field| (field.name.clone(), field.ty.id))
                .collect(),
            other => panic!("expected a struct, got {other:?}"),
        }
    }

    #[test]
    fn the_preprod_runtime_has_the_events_and_fields_the_rule_reads() {
        use frame_metadata::{RuntimeMetadata, RuntimeMetadataPrefixed};
        use parity_scale_codec::Decode;
        use scale_info::TypeDef;

        let bytes = crate::block::metadata::tests::preprod_metadata_bytes();
        let metadata = RuntimeMetadataPrefixed::decode(&mut &bytes[..]).unwrap().1;

        let (types, pallets): (_, Vec<(String, u32)>) = match metadata {
            RuntimeMetadata::V14(metadata) => (
                metadata.types,
                metadata
                    .pallets
                    .iter()
                    .filter_map(|pallet| Some((pallet.name.clone(), pallet.event.as_ref()?.ty.id)))
                    .collect(),
            ),
            RuntimeMetadata::V15(metadata) => (
                metadata.types,
                metadata
                    .pallets
                    .iter()
                    .filter_map(|pallet| Some((pallet.name.clone(), pallet.event.as_ref()?.ty.id)))
                    .collect(),
            ),
            other => panic!("metadata version {}", other.version()),
        };

        let event = |pallet: &str, name: &str| {
            let (_, enum_type) = pallets
                .iter()
                .find(|(each, _)| each == pallet)
                .unwrap_or_else(|| panic!("no {pallet} pallet"));
            let TypeDef::Variant(variants) = &types.resolve(*enum_type).unwrap().type_def else {
                panic!("the events of {pallet} are not an enum");
            };
            let variant = variants
                .variants
                .iter()
                .find(|variant| variant.name == name)
                .unwrap_or_else(|| panic!("no {pallet}.{name} event"));
            variant
                .fields
                .iter()
                .map(|field| (field.name.clone(), field.ty.id))
                .collect::<Vec<_>>()
        };

        let details = |name: &str| {
            let fields = event(MIDNIGHT_PALLET, name);
            let [(None, details)] = fields.as_slice() else {
                panic!("{MIDNIGHT_PALLET}.{name} has fields {fields:?}");
            };
            struct_fields(&types, *details)
        };
        let names = |fields: &[(Option<String>, u32)]| -> Vec<String> {
            fields.iter().filter_map(|(name, _)| name.clone()).collect()
        };

        for name in [TX_APPLIED, TX_PARTIAL_SUCCESS] {
            assert!(names(&details(name)).contains(&TX_HASH.into()), "{name}");
        }

        let tokens = details(UNSHIELDED_TOKENS);
        for list_field in [SPENT, CREATED] {
            let (_, field_ty) = tokens
                .iter()
                .find(|(name, _)| name.as_deref() == Some(list_field))
                .unwrap_or_else(|| panic!("UnshieldedTokens has no {list_field}"));
            let TypeDef::Sequence(coins) = &types.resolve(*field_ty).unwrap().type_def else {
                panic!("UnshieldedTokens.{list_field} is not a list");
            };
            let coin = names(&struct_fields(&types, coins.type_param.id));
            assert!(
                coin.contains(&INTENT_HASH.into()) && coin.contains(&OUTPUT_NO.into()),
                "{list_field}: {coin:?}"
            );
        }

        event(SYSTEM_PALLET, EXTRINSIC_SUCCESS);
        event(SYSTEM_PALLET, EXTRINSIC_FAILED);
    }
}
