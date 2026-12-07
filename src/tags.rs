//! Serialization tag parsing and lookup table.

use crate::{Error, LedgerVersion, PayloadKind};

/// Maximum number of bytes after `midnight:` within which the closing `:`
/// must appear.
const MAX_TAG_BYTES: usize = 512;

/// One row of the serialization tag table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TagEntry {
    pub tag: &'static str,
    pub kind: PayloadKind,
}

/// Every serialization tag this crate knows.
///
/// Dispatch is by exact, full tag. A tag that differs anywhere from an entry
/// in this table is reported as [`PayloadKind::Unknown`].
pub(crate) const KNOWN_TAGS: &[TagEntry] = &[
    TagEntry {
        tag: "transaction[v9](signature[v1],proof,pedersen-schnorr[v1])",
        kind: PayloadKind::Transaction(LedgerVersion::V8),
    },
    TagEntry {
        tag: "system-transaction[v6]",
        kind: PayloadKind::SystemTransaction(LedgerVersion::V8),
    },
    TagEntry {
        tag: "transaction[v12](signature[v2],proof,pedersen-schnorr[v1])",
        kind: PayloadKind::Transaction(LedgerVersion::V9),
    },
    TagEntry {
        tag: "system-transaction[v9]",
        kind: PayloadKind::SystemTransaction(LedgerVersion::V9),
    },
];

/// Splits the serialization tag at the front of `bytes`, returning both the
/// tag (without the leading `midnight:` and trailing `:`) and the remaining
/// body bytes after the closing `:`.
pub(crate) fn split_tag_and_body(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let rest = bytes.strip_prefix(b"midnight:")?;
    let end = rest
        .iter()
        .take(MAX_TAG_BYTES)
        .position(|byte| *byte == b':')?;
    if end == 0 {
        return None;
    }
    let (tag_bytes, after_tag) = rest.split_at_checked(end)?;
    let body = after_tag.strip_prefix(b":")?;
    // Real tags are printable ASCII. Refusing everything else keeps terminal
    // escapes and invisible or direction-changing Unicode out of logs.
    if !tag_bytes.iter().all(|byte| matches!(byte, b' '..=b'~')) {
        return None;
    }
    let tag = std::str::from_utf8(tag_bytes).ok()?;
    Some((tag, body))
}

/// Splits the serialization tag at the front of `bytes`, returning the tag
/// without the leading `midnight:` and trailing `:`.
pub(crate) fn split_tag(bytes: &[u8]) -> Option<&str> {
    split_tag_and_body(bytes).map(|(tag, _)| tag)
}

/// Looks up `tag` in [`KNOWN_TAGS`] by exact match.
pub(crate) fn lookup(tag: &str) -> PayloadKind {
    KNOWN_TAGS
        .iter()
        .find(|entry| entry.tag == tag)
        .map_or(PayloadKind::Unknown, |entry| entry.kind)
}

/// What kind (and optionally ledger version) of payload a decoder expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExpectedPayload {
    /// Any supported user transaction.
    AnyTransaction,
    /// Any supported system transaction.
    AnySystemTransaction,
    /// One specific payload kind and ledger version (used by typed decoders).
    #[cfg_attr(not(any(feature = "ledger-8", feature = "ledger-9")), allow(dead_code))]
    Exact(PayloadKind),
}

/// Checks `bytes` against `max_size`, splits its `midnight:<tag>:` prefix,
/// looks up the full tag, and verifies that it matches `expected`.
///
/// Returns the matched [`LedgerVersion`], or a consistent [`Error`]
/// (`TooLarge`, `NotTagged`, `UnsupportedVersion`, or `Malformed` naming the
/// expected and actual kinds and the tag).
pub(crate) fn check_header(
    bytes: &[u8],
    max_size: usize,
    expected: ExpectedPayload,
) -> Result<LedgerVersion, Error> {
    if bytes.len() > max_size {
        return Err(Error::TooLarge {
            size: bytes.len(),
            limit: max_size,
        });
    }

    let tag = split_tag(bytes).ok_or(Error::NotTagged)?;
    let actual = lookup(tag);

    match (expected, actual) {
        (ExpectedPayload::AnyTransaction, PayloadKind::Transaction(version))
        | (ExpectedPayload::AnySystemTransaction, PayloadKind::SystemTransaction(version)) => {
            Ok(version)
        }
        (ExpectedPayload::Exact(exp), act) if exp == act => match act {
            PayloadKind::Transaction(version) | PayloadKind::SystemTransaction(version) => {
                Ok(version)
            }
            PayloadKind::Unknown => Err(Error::UnsupportedVersion(tag.to_string())),
        },
        (_, PayloadKind::Unknown) => Err(Error::UnsupportedVersion(tag.to_string())),
        _ => {
            let with_version = matches!(expected, ExpectedPayload::Exact(_));
            Err(Error::Malformed(format!(
                "expected {}, got {} tagged `{tag}`",
                describe_expected(expected),
                describe_kind(actual, with_version),
            )))
        }
    }
}

fn describe_expected(expected: ExpectedPayload) -> String {
    match expected {
        ExpectedPayload::AnyTransaction => "a transaction".into(),
        ExpectedPayload::AnySystemTransaction => "a system transaction".into(),
        ExpectedPayload::Exact(kind) => describe_kind(kind, true),
    }
}

fn describe_kind(kind: PayloadKind, with_version: bool) -> String {
    match (kind, with_version) {
        (PayloadKind::Transaction(v), true) => format!("a {v} transaction"),
        (PayloadKind::Transaction(_), false) => "a transaction".into(),
        (PayloadKind::SystemTransaction(v), true) => format!("a {v} system transaction"),
        (PayloadKind::SystemTransaction(_), false) => "a system transaction".into(),
        (PayloadKind::Unknown, _) => "an unknown payload".into(),
    }
}

#[cfg(all(test, feature = "ledger-8"))]
mod v8_tag_tests {
    use super::*;

    #[test]
    fn ledger_8_rows_match_pinned_upstream_tags() {
        let expected_tx_tag = crate::v8::tag();
        let expected_sys_tag = crate::v8::system_transaction_tag();

        let v8_rows: Vec<(PayloadKind, &str)> = KNOWN_TAGS
            .iter()
            .filter(|entry| {
                matches!(
                    entry.kind,
                    PayloadKind::Transaction(LedgerVersion::V8)
                        | PayloadKind::SystemTransaction(LedgerVersion::V8)
                )
            })
            .map(|entry| (entry.kind, entry.tag))
            .collect();

        assert_eq!(
            v8_rows,
            vec![
                (
                    PayloadKind::Transaction(LedgerVersion::V8),
                    expected_tx_tag.as_ref(),
                ),
                (
                    PayloadKind::SystemTransaction(LedgerVersion::V8),
                    expected_sys_tag.as_ref(),
                ),
            ]
        );
    }
}

#[cfg(all(test, feature = "ledger-9"))]
mod v9_tag_tests {
    use super::*;

    #[test]
    fn ledger_9_rows_match_pinned_upstream_tags() {
        let expected_tx_tag = crate::v9::tag();
        let expected_sys_tag = crate::v9::system_transaction_tag();

        let v9_rows: Vec<(PayloadKind, &str)> = KNOWN_TAGS
            .iter()
            .filter(|entry| {
                matches!(
                    entry.kind,
                    PayloadKind::Transaction(LedgerVersion::V9)
                        | PayloadKind::SystemTransaction(LedgerVersion::V9)
                )
            })
            .map(|entry| (entry.kind, entry.tag))
            .collect();

        assert_eq!(
            v9_rows,
            vec![
                (
                    PayloadKind::Transaction(LedgerVersion::V9),
                    expected_tx_tag.as_ref(),
                ),
                (
                    PayloadKind::SystemTransaction(LedgerVersion::V9),
                    expected_sys_tag.as_ref(),
                ),
            ]
        );
    }
}
