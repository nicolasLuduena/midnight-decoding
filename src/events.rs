//! Contract events emitted by Midnight contract calls, read off their
//! transcripts.
//!
//! A Compact contract's `emit` compiles to a `log` operation in the call's
//! public transcript, preceded by a `push` of the logged value. When that
//! `push` surely runs before the `log` (no preceding `branch` or `jmp` can
//! skip it), the reader extracts the logged value without executing the
//! contract or reading chain state, and asks the ledger's VM to turn it into
//! an event.
//!
//! A `log` whose value cannot be read statically without running the contract
//! is counted on its call rather than guessed: see
//! [`crate::ContractAction::unreadable_logs`].

use crate::Part;

/// What the reader produced for the logs emitted by a transaction's contract
/// calls.
///
/// More variants may be added in later versions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ContractEvents {
    /// Typed events read from a Ledger 9 (or newer) transaction, ordered as
    /// the chain executes them: guaranteed parts first in segment order (and
    /// within each intent in call order), followed by fallible parts in the
    /// same order.
    Read(Vec<ContractEvent>),
    /// A transaction from a ledger version whose logs are untyped values
    /// rather than typed contract events (Ledger 8). No events and no
    /// unreadable-log counts are reported.
    Untyped,
    /// Events were left unread because reading them would exceed a limit: the
    /// transcript-operation limit, the logged-byte limit, or the byte budget
    /// for entry point names repeated across events. The string explains which
    /// limit was exceeded; the rest of the transaction is still returned.
    Refused(String),
}

impl ContractEvents {
    /// Returns the read events, or an empty slice when events were not read.
    pub fn events(&self) -> &[ContractEvent] {
        match self {
            ContractEvents::Read(events) => events,
            ContractEvents::Untyped | ContractEvents::Refused(_) => &[],
        }
    }
}

/// An event logged by a contract call, read off the call's transcript.
///
/// The call that logged the event (carrying its contract address, entry point,
/// and segment) is located at [`action`](ContractEvent::action) in
/// [`crate::Transaction::contract_actions`].
///
/// Logging an event in a transaction does not guarantee the chain kept it: a
/// transaction can fail or apply only in part, and events from a failed part
/// do not take effect.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ContractEvent {
    /// Index into [`crate::Transaction::contract_actions`] of the call that
    /// logged this event.
    pub action: u32,
    /// Intent part whose transcript logged this event.
    pub part: Part,
    /// Event layout version as logged by the contract, or `0` for raw values
    /// that the ledger wraps as [`EventType::Misc`] automatically.
    pub version: u32,
    /// Event type as classified by the ledger.
    pub event_type: EventType,
    /// Raw event data bytes as kept by the ledger (a single contiguous byte
    /// run with trailing zero bytes stripped, as the ledger stores cell
    /// values).
    pub data: Vec<u8>,
}

impl ContractEvent {
    /// Fixed prefix length in bytes reserved for the name of a version 1
    /// [`EventType::Misc`] event.
    pub const NAME_SIZE: usize = 32;

    /// Returns the name of a version 1 [`EventType::Misc`] event when the
    /// first 32 bytes of [`data`](ContractEvent::data), stripped of trailing
    /// zero bytes, are valid UTF-8 without control characters.
    ///
    /// Returns `None` for any other event type, version, or non-text prefix.
    pub fn name(&self) -> Option<&str> {
        if self.event_type != EventType::Misc || self.version != 1 {
            return None;
        }

        let name = self.data.get(..self.data.len().min(Self::NAME_SIZE))?;
        let end = name.iter().rposition(|byte| *byte != 0)? + 1;

        std::str::from_utf8(name.get(..end)?)
            .ok()
            .filter(|text| !text.chars().any(char::is_control))
    }
}

/// The category of a contract event as defined by the Midnight ledger.
///
/// More variants may be added in later versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum EventType {
    /// A shielded token spend event.
    ShieldedSpend,
    /// A shielded token receive event.
    ShieldedReceive,
    /// A shielded token mint event.
    ShieldedMint,
    /// A shielded token burn event.
    ShieldedBurn,
    /// An unshielded token spend event.
    UnshieldedSpend,
    /// An unshielded token receive event.
    UnshieldedReceive,
    /// An unshielded token mint event.
    UnshieldedMint,
    /// An unshielded token burn event.
    UnshieldedBurn,
    /// A contract paused event.
    Paused,
    /// A contract unpaused event.
    Unpaused,
    /// A custom or uncategorized contract event with contract-defined data.
    Misc,
}

impl EventType {
    /// Returns the snake_case name of this event type, such as
    /// `"unshielded_spend"`.
    pub fn name(self) -> &'static str {
        use EventType::*;

        match self {
            ShieldedSpend => "shielded_spend",
            ShieldedReceive => "shielded_receive",
            ShieldedMint => "shielded_mint",
            ShieldedBurn => "shielded_burn",
            UnshieldedSpend => "unshielded_spend",
            UnshieldedReceive => "unshielded_receive",
            UnshieldedMint => "unshielded_mint",
            UnshieldedBurn => "unshielded_burn",
            Paused => "paused",
            Unpaused => "unpaused",
            Misc => "misc",
        }
    }
}

/// What the ledger produces for a single statically known `log` value.
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
#[cfg_attr(not(feature = "ledger-9"), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) enum Logged {
    /// A typed event whose data is a single byte run.
    Event {
        version: u32,
        event_type: EventType,
        data: Vec<u8>,
    },
    /// An event whose data is not a single byte run (for example, an array):
    /// counted as an unreadable log on the call.
    NotBytes,
    /// No event kept by the ledger (for example, data larger than 1 KiB or
    /// refused by the VM).
    Nothing,
}

/// Result of running the ledger's VM log step on a value, together with the
/// byte size the VM charged for it.
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
#[cfg_attr(not(feature = "ledger-9"), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct Log {
    pub logged: Logged,
    pub size: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(event_type: EventType, version: u32, data: &[u8]) -> ContractEvent {
        ContractEvent {
            action: 0,
            part: Part::Guaranteed,
            version,
            event_type,
            data: data.to_vec(),
        }
    }

    #[test]
    fn a_misc_event_of_version_1_is_named_by_its_first_32_bytes() {
        let mut data = b"Transfer".to_vec();
        data.resize(32, 0);
        data.extend([1, 2]);

        assert_eq!(event(EventType::Misc, 1, &data).name(), Some("Transfer"));
        // The ledger keeps data without trailing zeros, so a name without a
        // payload is shorter than 32 bytes.
        assert_eq!(event(EventType::Misc, 1, b"Short").name(), Some("Short"));
        // A name of the full 32 bytes runs up to the payload.
        let full = [b'a'; 40];
        assert_eq!(
            event(EventType::Misc, 1, &full).name(),
            Some(&"a".repeat(32)[..])
        );
    }

    #[test]
    fn only_a_misc_event_of_version_1_has_a_name() {
        assert_eq!(event(EventType::Misc, 0, b"Transfer").name(), None);
        assert_eq!(event(EventType::Misc, 2, b"Transfer").name(), None);
        assert_eq!(event(EventType::ShieldedSpend, 1, b"Transfer").name(), None);
    }

    #[test]
    fn a_name_that_is_not_text_is_not_given() {
        let named = |bytes: &[u8]| event(EventType::Misc, 1, bytes).name().map(str::to_string);

        assert_eq!(named(&[0xff, 0xfe]), None);
        assert_eq!(named(b"a\nb"), None);
        assert_eq!(named(b"a\0b"), None);
        assert_eq!(named(b"\x1b[31mred"), None);
        assert_eq!(named(&[]), None);
        assert_eq!(named(&[0; 32]), None);
        assert_eq!(named("Évènement".as_bytes()), Some("Évènement".into()));
    }

    #[test]
    fn event_types_report_snake_case_names() {
        let expected = [
            (EventType::ShieldedSpend, "shielded_spend"),
            (EventType::ShieldedReceive, "shielded_receive"),
            (EventType::ShieldedMint, "shielded_mint"),
            (EventType::ShieldedBurn, "shielded_burn"),
            (EventType::UnshieldedSpend, "unshielded_spend"),
            (EventType::UnshieldedReceive, "unshielded_receive"),
            (EventType::UnshieldedMint, "unshielded_mint"),
            (EventType::UnshieldedBurn, "unshielded_burn"),
            (EventType::Paused, "paused"),
            (EventType::Unpaused, "unpaused"),
            (EventType::Misc, "misc"),
        ];

        for (event_type, name) in expected {
            assert_eq!(event_type.name(), name);
        }
    }
}
