//! Serialization tag parsing and lookup table.

use crate::{LedgerVersion, PayloadKind};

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
    let tag = std::str::from_utf8(&rest[..end]).ok()?;
    Some((tag, &rest[end + 1..]))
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
