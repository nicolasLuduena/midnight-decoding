//! Integration tests for inspecting Midnight serialized bytes through the
//! public `midnight_decoding::inspect` entry point.

mod common;

use common::assert_no_tool_name;
use midnight_decoding::{Error, Inspection, LedgerVersion, PayloadKind, inspect};

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text.trim()).unwrap()
}

fn preprod_ledger_8_transaction() -> Vec<u8> {
    unhex(include_str!("fixtures/preprod_transaction_ledger_8.hex"))
}

fn preprod_ledger_9_transaction() -> Vec<u8> {
    unhex(include_str!("fixtures/preprod_transaction_ledger_9.hex"))
}

#[test]
fn real_ledger_8_transaction_inspects_to_version_kind_tag_and_hash() {
    let info = inspect(&preprod_ledger_8_transaction()).unwrap();

    assert_eq!(
        info,
        Inspection {
            tag: "transaction[v9](signature[v1],proof,pedersen-schnorr[v1])".into(),
            kind: PayloadKind::Transaction(LedgerVersion::V8),
            hash: unhex("ab764653a595a0c67ada025c9cb89d1759bd111f0a5d717cb0aa69c56beafaf9")
                .try_into()
                .unwrap(),
        }
    );
    assert_eq!(info.ledger_version(), Some(LedgerVersion::V8));
    assert_eq!(LedgerVersion::V8.as_u32(), 8);
}

#[test]
fn real_ledger_9_transaction_inspects_to_version_kind_tag_and_hash() {
    let info = inspect(&preprod_ledger_9_transaction()).unwrap();

    assert_eq!(
        info,
        Inspection {
            tag: "transaction[v12](signature[v2],proof,pedersen-schnorr[v1])".into(),
            kind: PayloadKind::Transaction(LedgerVersion::V9),
            hash: unhex("48ed7dc287694fc23c78ab54ecbbb21a6ccc837275ab9395ebbfe1f0aa300a45")
                .try_into()
                .unwrap(),
        }
    );
    assert_eq!(info.ledger_version(), Some(LedgerVersion::V9));
    assert_eq!(LedgerVersion::V9.as_u32(), 9);
}

#[test]
fn system_transaction_tags_report_system_transaction_for_ledger_8_and_9() {
    let v8 = inspect(b"midnight:system-transaction[v6]:\x01\x02").unwrap();
    assert_eq!(
        v8,
        Inspection {
            tag: "system-transaction[v6]".into(),
            kind: PayloadKind::SystemTransaction(LedgerVersion::V8),
            hash: unhex("a5f8e17a5aa4defe574401469788e1dc00aaef075e958e6334702dc12981574e")
                .try_into()
                .unwrap(),
        }
    );
    assert_eq!(v8.ledger_version(), Some(LedgerVersion::V8));

    let v9 = inspect(b"midnight:system-transaction[v9]:\x01\x02").unwrap();
    assert_eq!(
        v9,
        Inspection {
            tag: "system-transaction[v9]".into(),
            kind: PayloadKind::SystemTransaction(LedgerVersion::V9),
            hash: unhex("541726d15b3f67a2d9837f1f4dd18584377cfc9e64f7202648110f2672f3c79b")
                .try_into()
                .unwrap(),
        }
    );
    assert_eq!(v9.ledger_version(), Some(LedgerVersion::V9));
}

#[test]
fn unknown_well_formed_tag_returns_unknown_carrying_the_tag() {
    let bytes = b"midnight:transaction[v99](signature[v9],proof,pedersen-schnorr[v9]):\x01\x02\x03";
    let info = inspect(bytes).unwrap();

    assert_eq!(
        info,
        Inspection {
            tag: "transaction[v99](signature[v9],proof,pedersen-schnorr[v9])".into(),
            kind: PayloadKind::Unknown,
            hash: unhex("d96b56b5349474f26deed00f35f513661a37987f362a8f12067f40aacd0ac9bd")
                .try_into()
                .unwrap(),
        }
    );
    assert_eq!(info.ledger_version(), None);
}

#[test]
fn tag_differing_anywhere_from_a_known_tag_is_unknown() {
    let near_misses = [
        // Ledger 8's transaction[v9] with Ledger 9's signature[v2]
        "transaction[v9](signature[v2],proof,pedersen-schnorr[v1])",
        // Ledger 9's transaction[v12] with Ledger 8's signature[v1]
        "transaction[v12](signature[v1],proof,pedersen-schnorr[v1])",
        // Trailing space inside the tag
        "system-transaction[v9] ",
    ];

    for tag in near_misses {
        let bytes = format!("midnight:{tag}:").into_bytes();
        let info = inspect(&bytes).unwrap();
        assert_eq!(info.kind, PayloadKind::Unknown, "{tag}");
        assert_eq!(info.tag, tag);
        assert_eq!(info.ledger_version(), None);
    }
}

#[test]
fn bytes_without_a_valid_midnight_tag_return_not_tagged() {
    let invalid: &[&[u8]] = &[
        b"",
        b"garbage",
        b"other:transaction[v12]:",
        b"midnight:no closing colon",
        b"midnight::",
        b"midnight:\xff\xfe:body",
    ];

    for bytes in invalid {
        let err = inspect(bytes).unwrap_err();
        assert_eq!(err, Error::NotTagged, "{bytes:?}");
        assert_no_tool_name(&err);
    }
}

#[test]
fn tags_that_are_not_printable_ascii_return_not_tagged() {
    let hostile: &[&[u8]] = &[
        b"midnight:\x1b[2J\x1b[31mforged entry:",
        b"midnight:transaction\nforged:",
        b"midnight:transaction\0hidden:",
        // U+202E (right-to-left override) and U+200B (zero-width space).
        b"midnight:transaction\xe2\x80\xaeforged:",
        b"midnight:transaction\xe2\x80\x8bv9:",
    ];

    for bytes in hostile {
        let err = inspect(bytes).unwrap_err();
        assert_eq!(err, Error::NotTagged, "{bytes:?}");
        assert_no_tool_name(&err);
    }
}

#[test]
fn tag_must_end_within_its_length_limit() {
    // 511 tag bytes + closing ':' = 512 bytes after "midnight:": accepted.
    let mut at_limit = b"midnight:".to_vec();
    at_limit.extend(std::iter::repeat_n(b'a', 511));
    at_limit.push(b':');
    let info = inspect(&at_limit).unwrap();
    assert_eq!(info.kind, PayloadKind::Unknown);
    assert_eq!(info.tag.len(), 511);

    // 512 tag bytes + closing ':' = 513 bytes after "midnight:": rejected.
    let mut past_limit = b"midnight:".to_vec();
    past_limit.extend(std::iter::repeat_n(b'a', 512));
    past_limit.push(b':');
    assert_eq!(inspect(&past_limit), Err(Error::NotTagged));
}

#[test]
fn ledger_version_formats_and_converts_to_u32() {
    assert_eq!(LedgerVersion::V8.to_string(), "Ledger 8");
    assert_eq!(LedgerVersion::V9.to_string(), "Ledger 9");
    assert_eq!(u32::from(LedgerVersion::V8), 8);
    assert_eq!(u32::from(LedgerVersion::V9), 9);
}
