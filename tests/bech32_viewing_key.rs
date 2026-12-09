//! Contract and adversarial acceptance tests for Bech32m encoding and decoding
//! of Midnight shielded viewing keys (`ViewingKey`, HRP `mn_shield-esk`).
//!
//! Official test vectors live in `tests/fixtures/midnight_bech32m_addresses.json`,
//! copied verbatim from `github.com/midnightntwrk/midnight-wallet` at commit
//! `38c7ac3e60c4f2db3aae8961ef08e4624eb08ec2`, path
//! `packages/spec-reference/test-vectors/addresses.json`, supplemented with
//! official vectors from `midnight-node` (`util/toolkit/show_viewing_key.rs`).

#![cfg(all(feature = "bech32", any(feature = "ledger-8", feature = "ledger-9")))]

use std::collections::BTreeSet;

use midnight_decoding::{Error, Network, ViewingKey};
use proptest::prelude::*;

#[path = "common/bech32_support.rs"]
mod bech32_support;
mod common;

use bech32_support::{
    INVALID_CUSTOM_NETWORK_IDS, JUBJUB_MODULUS_LE, corrupt_checksum, decode_scale_compact_u256,
    encode_bech32_v1, encode_bech32m, encode_scale_compact_u256, is_valid_jubjub_scalar,
    load_official_vectors, make_mixed_case, max_valid_jubjub_scalar,
};
use common::assert_no_tool_name;

fn network_from_fixture(network_id: Option<&str>) -> Network {
    match network_id {
        None => Network::Mainnet,
        Some(id) => Network::Custom(id.to_string()),
    }
}

fn assert_invalid_esk(encoded: &str, network: &Network, context: &str) {
    let err = ViewingKey::from_bech32m(encoded, network).unwrap_err();
    assert_eq!(
        err,
        Error::InvalidViewingKey,
        "expected Error::InvalidViewingKey for {context}, got {err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    // Neither Display nor Debug may ever echo secret key material.
    let display = format!("{err}");
    let debug = format!("{err:?}");
    if let Some((_, data)) = encoded.rsplit_once('1')
        && data.len() >= 10
    {
        assert!(
            !display.contains(&data[..10]),
            "Display leaked secret data for {context}: {display}"
        );
        assert!(
            !debug.contains(&data[..10]),
            "Debug leaked secret data for {context}: {debug}"
        );
    }
    if encoded.len() >= 12 {
        assert!(
            !display.contains(encoded),
            "Display leaked input for {context}: {display}"
        );
        assert!(
            !debug.contains(encoded),
            "Debug leaked input for {context}: {debug}"
        );
    }
}

fn assert_encoded_secret_redacted(encoded_debug: &str, encoded_str: &str) {
    assert!(
        !encoded_debug.contains(encoded_str),
        "encoded secret Debug output must be redacted, got: {encoded_debug}"
    );
    if let Some((_, data)) = encoded_str.rsplit_once('1')
        && data.len() >= 8
    {
        assert!(
            !encoded_debug.contains(&data[..8]),
            "encoded secret Debug output leaked data prefix: {encoded_debug}"
        );
    }
}

#[test]
fn official_wallet_esk_vectors_decode_and_reencode_across_all_compact_lengths() {
    let vectors = load_official_vectors();
    let mut seen_payload_lens = BTreeSet::new();

    for (idx, vec) in vectors.iter().enumerate() {
        let field = vec
            .shielded_esk
            .as_ref()
            .expect("every vector has a shieldedESK");
        let network = network_from_fixture(vec.network_id.as_deref());
        let compact_bytes = hex::decode(&field.hex).unwrap();
        seen_payload_lens.insert(compact_bytes.len());

        let scalar = decode_scale_compact_u256(&compact_bytes);

        // 1. Decode directly from official Bech32m string and re-encode.
        let decoded = ViewingKey::from_bech32m(&field.bech32m, &network)
            .unwrap_or_else(|err| panic!("vector {idx} ({network:?}) decode failed: {err:?}"));
        assert_eq!(format!("{decoded:?}"), "ViewingKey(<redacted>)");

        let reencoded = decoded
            .to_bech32m(&network)
            .unwrap_or_else(|err| panic!("vector {idx} ({network:?}) reencode failed: {err:?}"));
        assert_eq!(
            reencoded.as_str(),
            field.bech32m,
            "vector {idx} ({network:?})"
        );
        assert_encoded_secret_redacted(&format!("{reencoded:?}"), reencoded.as_str());

        // 2. Constructing from raw 32-byte scalar and from hex produces the exact same Bech32m.
        let from_bytes = ViewingKey::from_bytes(scalar).unwrap();
        let from_hex = ViewingKey::from_hex(&hex::encode(scalar)).unwrap();
        assert_eq!(
            from_bytes.to_bech32m(&network).unwrap().as_str(),
            field.bech32m,
            "from_bytes mismatch on vector {idx}"
        );
        assert_eq!(
            from_hex.to_bech32m(&network).unwrap().as_str(),
            field.bech32m,
            "from_hex mismatch on vector {idx}"
        );

        // 3. All-uppercase Bech32m input also decodes and re-encodes to lowercase.
        let upper = field.bech32m.to_ascii_uppercase();
        let decoded_upper = ViewingKey::from_bech32m(&upper, &network)
            .unwrap_or_else(|err| panic!("uppercase vector {idx} decode failed: {err:?}"));
        assert_eq!(
            decoded_upper.to_bech32m(&network).unwrap().as_str(),
            field.bech32m
        );
    }

    assert_eq!(
        seen_payload_lens,
        BTreeSet::from([30, 31, 32, 33]),
        "fixture must exercise 30-, 31-, 32-, and 33-byte compact ESK payloads"
    );
}

#[test]
fn official_midnight_node_toolkit_viewing_key_vectors_round_trip() {
    // Official vectors from midnight-node `util/toolkit/show_viewing_key.rs`.
    let cases = [
        (
            Network::Custom("undeployed".into()),
            "mn_shield-esk_undeployed1dlyj7u8juj68fd4psnkqhjxh32sec0q480vzswg8kd485e2kljcs9ete5h",
            "6fc92f70f2e4b474b6a184ec0bc8d78aa19c3c153bd8283907b36a7a6556fcb1",
        ),
        (
            Network::Custom("devnet".into()),
            "mn_shield-esk_devnet1w0dctw9zhe2ffqw4s5qks7rnl29wy5mhl957fv9nnhtxulent80q5dejklr",
            "73db85b8a2be549481d58501687873fa8ae25377f969e4b0b39dd66e7f3359de0a",
        ),
        (
            Network::Custom("testnet".into()),
            "mn_shield-esk_testnet1wvd5v04ykt59gglxknsdxpwwkhhhj8d6h3ghpkgdhdsszap2p53qkprdkd8",
            "731b463ea4b2e85423e6b4e0d305ceb5ef791dbabc5170d90dbb6101742a0d220b",
        ),
    ];

    for (network, expected_bech32m, expected_compact_hex) in cases {
        let scalar = decode_scale_compact_u256(&hex::decode(expected_compact_hex).unwrap());

        let decoded = ViewingKey::from_bech32m(expected_bech32m, &network).unwrap();
        let reencoded = decoded.to_bech32m(&network).unwrap();
        assert_eq!(reencoded.as_str(), expected_bech32m);
        assert_encoded_secret_redacted(&format!("{reencoded:?}"), reencoded.as_str());

        let from_bytes = ViewingKey::from_bytes(scalar).unwrap();
        let from_hex = ViewingKey::from_hex(&format!("0x{}", hex::encode(scalar))).unwrap();
        assert_eq!(
            from_bytes.to_bech32m(&network).unwrap().as_str(),
            expected_bech32m
        );
        assert_eq!(
            from_hex.to_bech32m(&network).unwrap().as_str(),
            expected_bech32m
        );
    }
}

#[test]
fn preprod_and_preview_viewing_key_hrps_match_spec() {
    let mut scalar = [0x42u8; 32];
    scalar[31] = 0x05;
    let key = ViewingKey::from_bytes(scalar).unwrap();
    let compact = encode_scale_compact_u256(&scalar);

    for (network, expected_hrp) in [
        (Network::Mainnet, "mn_shield-esk"),
        (Network::Preprod, "mn_shield-esk_preprod"),
        (Network::Preview, "mn_shield-esk_preview"),
    ] {
        let expected = encode_bech32m(expected_hrp, &compact);
        let actual = key.to_bech32m(&network).unwrap();
        assert_eq!(actual.as_str(), expected);
        assert!(actual.starts_with(&format!("{expected_hrp}1")));

        let decoded = ViewingKey::from_bech32m(actual.as_str(), &network).unwrap();
        assert_eq!(decoded.to_bech32m(&network).unwrap().as_str(), expected);
    }
}

#[test]
fn boundary_small_and_large_scalars_encode_canonically_with_scale_compact_bigint() {
    let from_u64 = |v: u64| {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&v.to_le_bytes());
        out
    };

    let mut thirty_one_bytes = [0xaa; 32];
    thirty_one_bytes[31] = 0x00;

    let cases: &[([u8; 32], Vec<u8>)] = &[
        (from_u64(0), vec![0x00]),
        (from_u64(1), vec![0x04]),
        (from_u64(63), vec![0xfc]),
        (from_u64(64), vec![0x01, 0x01]),
        (from_u64(16_383), vec![0xfd, 0xff]),
        (from_u64(16_384), vec![0x02, 0x00, 0x01, 0x00]),
        (from_u64((1u64 << 30) - 1), vec![0xfe, 0xff, 0xff, 0xff]),
        (from_u64(1u64 << 30), vec![0x03, 0x00, 0x00, 0x00, 0x40]),
        (thirty_one_bytes, {
            let mut v = vec![0x6f];
            v.extend_from_slice(&thirty_one_bytes[..31]);
            v
        }),
        (max_valid_jubjub_scalar(), {
            let mut v = vec![0x73];
            v.extend_from_slice(&max_valid_jubjub_scalar());
            v
        }),
    ];

    for (scalar, expected_compact) in cases {
        assert_eq!(&encode_scale_compact_u256(scalar), expected_compact);
        let expected_bech32m = encode_bech32m("mn_shield-esk", expected_compact);

        let key = ViewingKey::from_bytes(*scalar).unwrap();
        let encoded = key.to_bech32m(&Network::Mainnet).unwrap();
        assert_eq!(encoded.as_str(), expected_bech32m);

        let decoded = ViewingKey::from_bech32m(&expected_bech32m, &Network::Mainnet).unwrap();
        assert_eq!(
            decoded.to_bech32m(&Network::Mainnet).unwrap().as_str(),
            expected_bech32m
        );
    }
}

#[test]
fn viewing_key_bech32m_rejects_wrong_network_wrong_type_bad_checksum_bech32_v1_and_mixed_case() {
    let vectors = load_official_vectors();
    let sample = vectors
        .iter()
        .find(|v| {
            v.network_id.is_none()
                && v.unshielded_address.is_some()
                && v.shielded_address.is_some()
                && v.shielded_esk.is_some()
                && v.dust_address.is_some()
                && v.shielded_cpk.is_some()
        })
        .unwrap();
    let devnet_sample = vectors
        .iter()
        .find(|v| v.network_id.as_deref() == Some("devnet"))
        .unwrap();

    let mainnet_esk = &sample.shielded_esk.as_ref().unwrap().bech32m;
    let devnet_esk = &devnet_sample.shielded_esk.as_ref().unwrap().bech32m;
    let compact_payload = hex::decode(&sample.shielded_esk.as_ref().unwrap().hex).unwrap();

    // Wrong network.
    for wrong_net in [
        Network::Preprod,
        Network::Preview,
        Network::Custom("devnet".into()),
    ] {
        assert_invalid_esk(mainnet_esk, &wrong_net, "mainnet ESK on wrong network");
    }
    for wrong_net in [
        Network::Mainnet,
        Network::Preprod,
        Network::Preview,
        Network::Custom("testnet".into()),
    ] {
        assert_invalid_esk(devnet_esk, &wrong_net, "devnet ESK on wrong network");
    }

    // Fabricated `_mainnet` suffix is invalid.
    let fake_esk_mainnet = encode_bech32m("mn_shield-esk_mainnet", &compact_payload);
    assert_invalid_esk(
        &fake_esk_mainnet,
        &Network::Mainnet,
        "mn_shield-esk_mainnet with Mainnet",
    );
    assert_invalid_esk(
        &fake_esk_mainnet,
        &Network::Custom("mainnet".into()),
        "mn_shield-esk_mainnet with Custom(mainnet)",
    );

    // Wrong credential types.
    for (label, encoded) in [
        (
            "mn_addr",
            &sample.unshielded_address.as_ref().unwrap().bech32m,
        ),
        (
            "mn_shield-addr",
            &sample.shielded_address.as_ref().unwrap().bech32m,
        ),
        ("mn_dust", &sample.dust_address.as_ref().unwrap().bech32m),
        (
            "mn_shield-cpk",
            &sample.shielded_cpk.as_ref().unwrap().bech32m,
        ),
    ] {
        assert_invalid_esk(
            encoded,
            &Network::Mainnet,
            &format!("{label} decoded as ESK"),
        );
    }

    // Valid ESK compact payload wrapped under a wrong HRP.
    let wrong_hrp_with_esk = encode_bech32m("mn_dust", &compact_payload);
    assert_invalid_esk(
        &wrong_hrp_with_esk,
        &Network::Mainnet,
        "ESK payload under mn_dust HRP",
    );
    let missing_mn_prefix = encode_bech32m("shield-esk", &compact_payload);
    assert_invalid_esk(
        &missing_mn_prefix,
        &Network::Mainnet,
        "missing mn_ prefix on ESK",
    );

    // Corrupted checksum.
    assert_invalid_esk(
        &corrupt_checksum(mainnet_esk),
        &Network::Mainnet,
        "corrupted ESK checksum",
    );

    // Bech32 (BIP-173 v1) checksum instead of Bech32m.
    let bech32_v1_esk = encode_bech32_v1("mn_shield-esk", &compact_payload);
    assert_invalid_esk(&bech32_v1_esk, &Network::Mainnet, "Bech32 v1 ESK");

    // Mixed case (HRP and data).
    assert_invalid_esk(
        &make_mixed_case(mainnet_esk),
        &Network::Mainnet,
        "mixed-case ESK HRP",
    );
    let mut mixed_data: Vec<char> = mainnet_esk.chars().collect();
    for ch in mixed_data.iter_mut().rev() {
        if ch.is_ascii_lowercase() {
            *ch = ch.to_ascii_uppercase();
            break;
        }
    }
    let mixed_data: String = mixed_data.into_iter().collect();
    assert_invalid_esk(&mixed_data, &Network::Mainnet, "mixed-case ESK data");

    // Whitespace / empty / malformed strings.
    for garbage in [
        "".to_string(),
        "mn_shield-esk".to_string(),
        "mn_shield-esk1".to_string(),
        format!(" {mainnet_esk}"),
        format!("{mainnet_esk} "),
        format!("{mainnet_esk}\n"),
    ] {
        assert_invalid_esk(&garbage, &Network::Mainnet, "malformed ESK string");
    }
}

#[test]
fn viewing_key_bech32m_rejects_non_canonical_truncated_trailing_and_out_of_range_payloads() {
    let mut raw_32_trailing_zero = vec![0x73];
    raw_32_trailing_zero.push(0x01);
    raw_32_trailing_zero.extend_from_slice(&[0x00; 31]);

    let mut raw_31_trailing_zero = vec![0x6f];
    raw_31_trailing_zero.push(0x01);
    raw_31_trailing_zero.extend_from_slice(&[0x00; 30]);

    let mut too_many_bytes_33 = vec![((33u8 - 4) << 2) | 0b11];
    too_many_bytes_33.extend_from_slice(&[0x01; 33]);

    let mut truncated_32 = vec![0x73];
    truncated_32.extend_from_slice(&[0x01; 31]);

    let mut trailing_after_32 = vec![0x73];
    trailing_after_32.extend_from_slice(&max_valid_jubjub_scalar());
    trailing_after_32.push(0x00);

    // Valid compact encoding of invalid Jubjub scalars (>= r).
    let mut modulus_plus_one = JUBJUB_MODULUS_LE;
    modulus_plus_one[0] += 1;

    let mut modulus_compact = vec![0x73];
    modulus_compact.extend_from_slice(&JUBJUB_MODULUS_LE);

    let mut modulus_plus_one_compact = vec![0x73];
    modulus_plus_one_compact.extend_from_slice(&modulus_plus_one);

    let mut all_ff_compact = vec![0x73];
    all_ff_compact.extend_from_slice(&[0xff; 32]);

    // Raw 32 bytes WITHOUT SCALE compact header (top byte != 0x00, e.g. 0x05... so
    // header 0x05 has mode 0b01 -> 2-byte mode with 30 trailing bytes).
    let mut raw_unframed = [0x05u8; 32];
    raw_unframed[31] = 0x01;

    let bad_payloads: &[(&str, Vec<u8>)] = &[
        ("empty payload", vec![]),
        ("trailing byte after 1-byte mode", vec![0x04, 0x00]),
        ("truncated 2-byte mode", vec![0x01]),
        ("non-canonical 2-byte mode (0)", vec![0x01, 0x00]),
        ("non-canonical 2-byte mode (63)", vec![0xfd, 0x00]),
        ("trailing byte after 2-byte mode", vec![0x01, 0x01, 0x00]),
        ("truncated 4-byte mode", vec![0x02, 0x00, 0x01]),
        (
            "non-canonical 4-byte mode (0)",
            vec![0x02, 0x00, 0x00, 0x00],
        ),
        (
            "non-canonical 4-byte mode (16383)",
            vec![0xfe, 0xff, 0x00, 0x00],
        ),
        (
            "trailing byte after 4-byte mode",
            vec![0x02, 0x00, 0x01, 0x00, 0x00],
        ),
        (
            "non-canonical 4-byte bigint (< 2^30)",
            vec![0x03, 0xff, 0xff, 0xff, 0x3f],
        ),
        (
            "non-canonical 4-byte bigint trailing zero",
            vec![0x03, 0x01, 0x00, 0x00, 0x00],
        ),
        (
            "non-canonical 31-byte bigint trailing zero",
            raw_31_trailing_zero,
        ),
        (
            "non-canonical 32-byte bigint trailing zero",
            raw_32_trailing_zero,
        ),
        ("33-byte bigint exceeding 32 bytes", too_many_bytes_33),
        ("truncated 32-byte bigint", truncated_32),
        ("trailing byte after 32-byte bigint", trailing_after_32),
        ("raw unframed 32-byte scalar", raw_unframed.to_vec()),
        ("scalar equal to Jubjub modulus r", modulus_compact),
        ("scalar equal to r + 1", modulus_plus_one_compact),
        ("scalar all-0xff", all_ff_compact),
    ];

    for (label, payload) in bad_payloads {
        let encoded = encode_bech32m("mn_shield-esk", payload);
        assert_invalid_esk(&encoded, &Network::Mainnet, label);
    }
}

#[test]
fn invalid_custom_network_ids_are_rejected_without_leaking_secret() {
    let mut raw = [0xab; 32];
    raw[31] = 0x05;
    let key = ViewingKey::from_bytes(raw).unwrap();
    let raw_hex = hex::encode(raw);
    let valid_mainnet = key.to_bech32m(&Network::Mainnet).unwrap();
    let (_, valid_data) = valid_mainnet.as_str().rsplit_once('1').unwrap();

    for &bad_id in INVALID_CUSTOM_NETWORK_IDS {
        let bad_net = Network::Custom(bad_id.to_string());

        // Decoding with an invalid custom network must return Error::InvalidViewingKey.
        assert_invalid_esk(
            valid_mainnet.as_str(),
            &bad_net,
            &format!("from_bech32m with Custom({bad_id:?})"),
        );

        // Encoding with an invalid custom network must fail cleanly without leaking key material.
        let err = key.to_bech32m(&bad_net).unwrap_err();
        assert!(
            matches!(err, Error::InvalidBech32(_)),
            "expected Error::InvalidBech32 for to_bech32m Custom({bad_id:?}), got {err:?}"
        );
        assert!(!err.is_retryable());
        assert_no_tool_name(&err);

        let display = format!("{err}");
        let debug = format!("{err:?}");
        assert!(!display.contains(&raw_hex[..16]), "Display leaked key hex");
        assert!(!debug.contains(&raw_hex[..16]), "Debug leaked key hex");
        assert!(
            !display.contains(&valid_data[..10]),
            "Display leaked key data"
        );
        assert!(!debug.contains(&valid_data[..10]), "Debug leaked key data");
    }
}

fn arb_valid_network() -> impl Strategy<Value = Network> {
    prop_oneof![
        Just(Network::Mainnet),
        Just(Network::Preprod),
        Just(Network::Preview),
        "[a-z0-9][a-z0-9-]{0,20}"
            .prop_filter("custom network id cannot be mainnet", |s| s != "mainnet")
            .prop_map(Network::Custom),
    ]
}

fn arb_valid_jubjub_scalar() -> impl Strategy<Value = [u8; 32]> {
    prop_oneof![
        // Small scalars exercising 1-, 2-, 4-, and 5-byte SCALE compact encodings.
        (0u64..=0x0001_0000_0000u64).prop_map(|v| {
            let mut out = [0u8; 32];
            out[..8].copy_from_slice(&v.to_le_bytes());
            out
        }),
        // Full-width valid scalars (29..=32 occupied bytes).
        any::<[u8; 32]>().prop_map(|mut raw| {
            raw[31] %= 0x0e;
            raw
        }),
    ]
    .prop_filter("scalar must be < Jubjub modulus r", |s| {
        is_valid_jubjub_scalar(s)
    })
}

proptest! {
    #[test]
    fn proptest_viewing_key_bech32m_round_trips_and_matches_reference(
        scalar in arb_valid_jubjub_scalar(),
        network in arb_valid_network(),
    ) {
        let key = ViewingKey::from_bytes(scalar).unwrap();
        let encoded = key.to_bech32m(&network).unwrap();

        let expected_hrp = match network.as_str() {
            None => "mn_shield-esk".to_string(),
            Some(id) => format!("mn_shield-esk_{id}"),
        };
        let expected_compact = encode_scale_compact_u256(&scalar);
        let expected = encode_bech32m(&expected_hrp, &expected_compact);

        prop_assert_eq!(encoded.as_str(), expected.as_str());
        assert_encoded_secret_redacted(&format!("{encoded:?}"), encoded.as_str());

        let decoded = ViewingKey::from_bech32m(encoded.as_str(), &network).unwrap();
        let decoded_encoded = decoded.to_bech32m(&network).unwrap();
        prop_assert_eq!(decoded_encoded.as_str(), expected.as_str());

        let from_hex = ViewingKey::from_hex(&hex::encode(scalar)).unwrap();
        let from_hex_encoded = from_hex.to_bech32m(&network).unwrap();
        prop_assert_eq!(from_hex_encoded.as_str(), expected.as_str());
    }

    #[test]
    fn proptest_viewing_key_from_bech32m_never_panics_on_arbitrary_strings(
        input in "\\PC{0,200}",
        network in arb_valid_network(),
    ) {
        if let Err(err) = ViewingKey::from_bech32m(&input, &network) {
            prop_assert_eq!(err, Error::InvalidViewingKey);
        }
    }
}
