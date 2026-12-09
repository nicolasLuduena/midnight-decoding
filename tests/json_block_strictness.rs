#![cfg(feature = "block")]

//! Contract and adversarial tests for issue #13 (JSON block/header strictness):
//! - Rejecting repeated `0x0x...` hex prefixes in `Header::from_json`,
//!   `Block::from_json`, `parse_hash`, and `json_hash`.
//! - Validating SCALE framing of digest logs in `Header::from_json` and
//!   extrinsics in `Block::from_json` so every parsed `Block` round-trips
//!   through `Block::decode(&block.encode())`.
//! - Preserving clean parsing and round-tripping for every real preprod block
//!   in `tests/fixtures/preprod_blocks.json`.

use midnight_decoding::block::{Block, DecodeError, Header, json_hash, parse_hash};
use serde_json::{Value, json};

const ZERO_HASH: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
const MNSV_LOG_HEX: &str = "0x044d4e535610cc881e00";
const VALID_EXTRINSIC_HEX: &str = "0x0c040102";

fn header_json(number: Value, logs: &[&str]) -> Value {
    json!({
        "parentHash": ZERO_HASH,
        "number": number,
        "stateRoot": ZERO_HASH,
        "extrinsicsRoot": ZERO_HASH,
        "digest": { "logs": logs },
    })
}

fn block_json(header: Value, extrinsics: &[&str]) -> Value {
    json!({
        "block": {
            "header": header,
            "extrinsics": extrinsics,
        },
        "justifications": null,
    })
}

fn assert_malformed<T: std::fmt::Debug>(result: Result<T, DecodeError>, context: &str) {
    match result {
        Err(DecodeError::Malformed(_)) => {}
        other => panic!("expected DecodeError::Malformed for {context}, got {other:?}"),
    }
}

#[test]
fn preprod_fixture_blocks_parse_round_trip_and_match_recorded_hashes() {
    let fixtures: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/preprod_blocks.json")).unwrap();
    assert_eq!(fixtures.len(), 5, "expected five preprod fixture blocks");

    for entry in &fixtures {
        let height = entry["height"].as_u64().unwrap();
        let expected_hash = parse_hash(entry["hash"].as_str().unwrap()).unwrap();
        let expected_raw = hex::decode(entry["raw"].as_str().unwrap()).unwrap();

        let block = Block::from_json(&entry["chain_getBlock"])
            .unwrap_or_else(|err| panic!("fixture block {height} failed Block::from_json: {err}"));
        let header =
            Header::from_json(&entry["chain_getBlock"]["block"]["header"]).unwrap_or_else(|err| {
                panic!("fixture header {height} failed Header::from_json: {err}")
            });

        assert_eq!(block.header, header, "height {height} header mismatch");
        assert_eq!(block.header.number, height, "height {height} number");
        assert_eq!(block.hash(), expected_hash, "height {height} block hash");
        assert_eq!(
            block.header.hash(),
            expected_hash,
            "height {height} header hash"
        );

        let encoded = block.encode();
        assert_eq!(
            encoded, expected_raw,
            "height {height} encoded bytes must match recorded raw SCALE"
        );

        let decoded = Block::decode(&encoded)
            .unwrap_or_else(|err| panic!("fixture block {height} failed round-trip decode: {err}"));
        assert_eq!(decoded, block, "height {height} round-trip mismatch");
    }
}

#[test]
fn header_from_json_accepts_all_valid_scale_digest_log_kinds() {
    // Multi-byte compact payload (64 bytes => compact length 0x01, 0x01).
    let mut other_64 = vec![0x00, 0x01, 0x01];
    other_64.extend([0x5a; 64]);
    let other_64_hex = format!("0x{}", hex::encode(&other_64));

    let valid_logs = [
        // Kind 0: Other with empty payload and 3-byte payload.
        "0x0000".to_owned(),
        "0x000caabbcc".to_owned(),
        other_64_hex,
        // Kind 4: Consensus (empty payload and real MNSV runtime version log).
        "0x044d4e535600".to_owned(),
        MNSV_LOG_HEX.to_owned(),
        // Kind 5: Seal.
        "0x056175726108aabb".to_owned(),
        // Kind 6: PreRuntime (bare hex without 0x prefix is also legal).
        "06617572610442".to_owned(),
        // Kind 8: RuntimeEnvironmentUpdated (no payload).
        "0x08".to_owned(),
    ];
    let log_refs: Vec<&str> = valid_logs.iter().map(String::as_str).collect();

    let header = Header::from_json(&header_json(json!("0x2a"), &log_refs)).unwrap();
    assert_eq!(header.number, 42);
    assert_eq!(header.digest.len(), valid_logs.len());
    assert_eq!(header.runtime_version(), Some(2_001_100));

    let block = Block {
        header: header.clone(),
        extrinsics: vec![],
    };
    assert_eq!(Block::decode(&block.encode()).unwrap(), block);

    // Empty digest list and JSON integer block number are also valid.
    let empty_header = Header::from_json(&header_json(json!(7), &[])).unwrap();
    assert_eq!(empty_header.number, 7);
    assert!(empty_header.digest.is_empty());
    let empty_block = Block {
        header: empty_header,
        extrinsics: vec![],
    };
    assert_eq!(Block::decode(&empty_block.encode()).unwrap(), empty_block);
}

#[test]
fn header_from_json_rejects_unknown_digest_log_kinds() {
    let bad_logs = [
        ("unknown kind 0x01", "0x0100"),
        ("unknown kind 0x02", "0x0200"),
        ("unknown kind 0x03", "0x0300"),
        ("unknown kind 0x07 alone", "0x07"),
        ("unknown kind 0x07 with zero", "0x0700"),
        ("unknown kind 0x07 with engine shape", "0x074d4e535600"),
        ("unknown kind 0x09", "0x09"),
        ("unknown kind 0x7f", "0x7f00"),
        ("unknown kind 0xff", "0xff00"),
    ];

    for (label, log) in bad_logs {
        let header = header_json(json!("0x1"), &[log]);
        assert_malformed(Header::from_json(&header), label);
        assert_malformed(Block::from_json(&block_json(header, &[])), label);
    }
}

#[test]
fn header_from_json_rejects_empty_truncated_and_invalid_compact_digest_logs() {
    let mut cases: Vec<(&str, String)> = vec![
        ("empty log with 0x", "0x".to_owned()),
        ("empty log without 0x", String::new()),
        ("Other missing length", "0x00".to_owned()),
        (
            "Other cut short (1 claimed, 0 present)",
            "0x0004".to_owned(),
        ),
        (
            "Other cut short (2 claimed, 1 present)",
            "0x0008aa".to_owned(),
        ),
        ("Other truncated 2-byte compact", "0x0001".to_owned()),
        ("Other truncated 4-byte compact", "0x000200".to_owned()),
        (
            "Other non-canonical 2-byte compact for 0",
            "0x000100".to_owned(),
        ),
        (
            "Other huge u32::MAX compact length",
            "0x0003ffffffff".to_owned(),
        ),
        (
            "Other big-int compact overflowing u64",
            "0x0017000000000000000001".to_owned(),
        ),
    ];

    for (kind_name, kind_hex) in [("Consensus", "04"), ("Seal", "05"), ("PreRuntime", "06")] {
        cases.push((kind_name, format!("0x{kind_hex}")));
        cases.push((kind_name, format!("0x{kind_hex}00")));
        cases.push((kind_name, format!("0x{kind_hex}4d4e53")));
        cases.push((kind_name, format!("0x{kind_hex}4d4e5356")));
        cases.push((kind_name, format!("0x{kind_hex}4d4e535604")));
        cases.push((kind_name, format!("0x{kind_hex}4d4e535608aa")));
        cases.push((kind_name, format!("0x{kind_hex}4d4e535601")));
        cases.push((kind_name, format!("0x{kind_hex}4d4e53560100")));
        cases.push((kind_name, format!("0x{kind_hex}4d4e535603ffffffff")));
    }

    for (label, log) in &cases {
        let header = header_json(json!("0x1"), &[log.as_str()]);
        assert_malformed(Header::from_json(&header), &format!("{label} ({log})"));
    }
}

#[test]
fn header_from_json_rejects_trailing_bytes_inside_digest_logs() {
    let cases = [
        ("Other empty payload + trailing byte", "0x0000ff"),
        ("Other 1-byte payload + trailing byte", "0x0004aabb"),
        (
            "Consensus empty payload + trailing byte",
            "0x044d4e53560000",
        ),
        ("Consensus MNSV + trailing byte", "0x044d4e535610cc881e00ff"),
        ("Seal 1-byte payload + trailing byte", "0x056175726104aa99"),
        (
            "PreRuntime 1-byte payload + trailing byte",
            "0x066175726104aa99",
        ),
        ("RuntimeEnvironmentUpdated + 1 trailing byte", "0x0800"),
        ("RuntimeEnvironmentUpdated + 2 trailing bytes", "0x0804aa"),
        (
            "two digest logs smuggled in one entry",
            "0x044d4e535610cc881e0008",
        ),
    ];

    for (label, log) in cases {
        let header = header_json(json!("0x1"), &[log]);
        assert_malformed(Header::from_json(&header), label);
        assert_malformed(Block::from_json(&block_json(header, &[])), label);
    }

    // Valid first log followed by a malformed second log must still fail.
    let mixed = header_json(json!("0x1"), &[MNSV_LOG_HEX, "0x0800"]);
    assert_malformed(
        Header::from_json(&mixed),
        "valid log followed by trailing-byte log",
    );
}

#[test]
fn block_from_json_accepts_valid_scale_extrinsics_and_round_trips() {
    let mut ext_64 = vec![0x01, 0x01];
    ext_64.extend([0x3c; 64]);
    let ext_64_hex = format!("0x{}", hex::encode(&ext_64));

    let extrinsics = [
        // Compact length 0, 0 body bytes.
        "0x00",
        // Compact length 1, 1 body byte.
        "0x04aa",
        // Compact length 3, 3 body bytes.
        VALID_EXTRINSIC_HEX,
        // Compact length 64, 64 body bytes.
        ext_64_hex.as_str(),
        // Bare hex without 0x prefix.
        "08cafe",
    ];

    let value = block_json(header_json(json!("0x5"), &[MNSV_LOG_HEX]), &extrinsics);
    let block = Block::from_json(&value).unwrap();

    assert_eq!(block.extrinsics.len(), extrinsics.len());
    assert_eq!(Block::decode(&block.encode()).unwrap(), block);
}

#[test]
fn block_from_json_rejects_malformed_scale_extrinsics() {
    let bad_extrinsics = [
        ("empty extrinsic with 0x", "0x"),
        ("empty extrinsic without 0x", ""),
        ("compact prefix larger than entry (1 vs 0)", "0x04"),
        ("compact prefix larger than entry (3 vs 2)", "0x0c0102"),
        (
            "2-byte compact prefix larger than entry (64 vs 1)",
            "0x0101aa",
        ),
        ("huge u32::MAX compact prefix", "0x03ffffffff"),
        ("huge u64::MAX compact prefix", "0x13ffffffffffffffff"),
        ("compact prefix smaller than entry (0 vs 1)", "0x0000"),
        ("compact prefix smaller than entry (1 vs 2)", "0x04aabb"),
        ("compact prefix smaller than entry (3 vs 4)", "0x0c04010200"),
        ("two extrinsics smuggled in one entry", "0x04aa04bb"),
        ("truncated 2-byte compact", "0x01"),
        ("truncated 4-byte compact", "0x0200"),
        ("truncated big-int compact", "0x030102"),
        ("big-int compact overflowing u64", "0x17000000000000000001"),
        ("non-canonical 2-byte compact for 0", "0x0100"),
        ("non-canonical 4-byte compact for 0", "0x02000000"),
    ];

    let valid_header = header_json(json!("0x1"), &[MNSV_LOG_HEX]);

    for (label, ext) in bad_extrinsics {
        let value = block_json(valid_header.clone(), &[ext]);
        assert_malformed(Block::from_json(&value), label);
    }

    // Valid first extrinsic followed by a malformed second extrinsic must still fail.
    let mixed = block_json(valid_header, &[VALID_EXTRINSIC_HEX, "0x0c0102"]);
    assert_malformed(
        Block::from_json(&mixed),
        "valid extrinsic followed by truncated extrinsic",
    );
}

#[test]
fn json_block_and_header_reject_repeated_0x_prefixes() {
    let bare_hash = "11".repeat(32);
    let single_hash = format!("0x{bare_hash}");
    let double_hash = format!("0x0x{bare_hash}");

    assert!(parse_hash(&bare_hash).is_some());
    assert!(parse_hash(&single_hash).is_some());
    assert_eq!(parse_hash(&double_hash), None);
    assert_malformed(json_hash(&json!(double_hash)), "json_hash with 0x0x");

    // Control: single 0x prefix parses cleanly.
    let valid_header = header_json(json!("0x10"), &["0x08", MNSV_LOG_HEX]);
    let parsed_header = Header::from_json(&valid_header).unwrap();
    assert_eq!(parsed_header.number, 16);
    let parsed_block =
        Block::from_json(&block_json(valid_header.clone(), &[VALID_EXTRINSIC_HEX])).unwrap();
    assert_eq!(parsed_block.header, parsed_header);

    // Repeated 0x in block number.
    for bad_number in ["0x0x0", "0x0x10", "0x0x0x10"] {
        let header = header_json(json!(bad_number), &["0x08"]);
        assert_malformed(Header::from_json(&header), bad_number);
        assert_malformed(Block::from_json(&block_json(header, &[])), bad_number);
    }

    // Repeated 0x in header hash fields.
    for field in ["parentHash", "stateRoot", "extrinsicsRoot"] {
        let mut header = valid_header.clone();
        header[field] = json!(double_hash);
        assert_malformed(Header::from_json(&header), field);
    }

    // Repeated 0x in digest log (with otherwise valid SCALE payload).
    for bad_log in ["0x0x08", "0x0x044d4e535610cc881e00"] {
        let header = header_json(json!("0x10"), &[bad_log]);
        assert_malformed(Header::from_json(&header), bad_log);
        assert_malformed(Block::from_json(&block_json(header, &[])), bad_log);
    }

    // Repeated 0x in extrinsic (with otherwise valid SCALE payload).
    for bad_ext in ["0x0x00", "0x0x0c040102"] {
        let block = block_json(valid_header.clone(), &[bad_ext]);
        assert_malformed(Block::from_json(&block), bad_ext);
    }
}
