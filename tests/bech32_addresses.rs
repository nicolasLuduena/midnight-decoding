//! Contract and adversarial acceptance tests for network-aware Midnight Bech32m
//! unshielded (`mn_addr`) and shielded (`mn_shield-addr`) addresses.
//!
//! Official test vectors live in `tests/fixtures/midnight_bech32m_addresses.json`,
//! copied verbatim from `github.com/midnightntwrk/midnight-wallet` at commit
//! `38c7ac3e60c4f2db3aae8961ef08e4624eb08ec2`, path
//! `packages/spec-reference/test-vectors/addresses.json`.

#![cfg(feature = "bech32")]

use midnight_decoding::{Error, Network, ShieldedAddress, UnshieldedAddress};
use proptest::prelude::*;

#[path = "common/bech32_support.rs"]
mod bech32_support;
mod common;

use bech32_support::{
    INVALID_CUSTOM_NETWORK_IDS, corrupt_checksum, encode_bech32_v1, encode_bech32m,
    load_official_vectors, make_mixed_case,
};
use common::assert_no_tool_name;

fn network_from_fixture(network_id: Option<&str>) -> Network {
    match network_id {
        None => Network::Mainnet,
        Some(id) => Network::Custom(id.to_string()),
    }
}

fn assert_invalid_bech32<T: std::fmt::Debug>(result: Result<T, Error>, context: &str) {
    let err = result.unwrap_err();
    assert!(
        matches!(err, Error::InvalidBech32(_)),
        "expected Error::InvalidBech32 for {context}, got {err:?}"
    );
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);
}

#[test]
fn network_as_str_matches_midnight_spec() {
    assert_eq!(Network::Mainnet.as_str(), None);
    assert_eq!(Network::Preprod.as_str(), Some("preprod"));
    assert_eq!(Network::Preview.as_str(), Some("preview"));
    assert_eq!(
        Network::Custom("devnet".to_string()).as_str(),
        Some("devnet")
    );
    assert_eq!(
        Network::Custom("my-private-net-5".to_string()).as_str(),
        Some("my-private-net-5")
    );
}

#[test]
fn official_unshielded_address_vectors_decode_and_reencode_exactly() {
    let vectors = load_official_vectors();
    let mut checked = 0usize;

    for (idx, vec) in vectors.iter().enumerate() {
        let Some(field) = &vec.unshielded_address else {
            continue;
        };
        let network = network_from_fixture(vec.network_id.as_deref());
        let expected_bytes: [u8; 32] = hex::decode(&field.hex)
            .unwrap()
            .try_into()
            .expect("unshielded address hex must be 32 bytes");

        let decoded = UnshieldedAddress::from_bech32m(&field.bech32m, &network)
            .unwrap_or_else(|err| panic!("vector {idx} ({network:?}) failed to decode: {err:?}"));
        assert_eq!(decoded, UnshieldedAddress::from_bytes(expected_bytes));
        assert_eq!(decoded.as_bytes(), &expected_bytes);
        assert_eq!(decoded.0, expected_bytes);

        let reencoded = decoded
            .to_bech32m(&network)
            .unwrap_or_else(|err| panic!("vector {idx} ({network:?}) failed to reencode: {err:?}"));
        assert_eq!(reencoded, field.bech32m, "vector {idx} ({network:?})");

        // All-uppercase Bech32m must also decode to the exact same address.
        let upper = field.bech32m.to_ascii_uppercase();
        let decoded_upper = UnshieldedAddress::from_bech32m(&upper, &network)
            .unwrap_or_else(|err| panic!("uppercase vector {idx} failed: {err:?}"));
        assert_eq!(decoded_upper, decoded);

        checked += 1;
    }

    assert_eq!(checked, 85, "expected 85 non-null unshielded vectors");
}

#[test]
fn official_shielded_address_vectors_decode_and_reencode_exactly() {
    let vectors = load_official_vectors();
    let mut checked = 0usize;
    let mut saw_over_90_chars = false;

    for (idx, vec) in vectors.iter().enumerate() {
        let field = vec
            .shielded_address
            .as_ref()
            .expect("every vector has a shieldedAddress");
        let network = network_from_fixture(vec.network_id.as_deref());
        let expected_bytes: [u8; 64] = hex::decode(&field.hex)
            .unwrap()
            .try_into()
            .expect("shielded address hex must be 64 bytes");

        if field.bech32m.len() > 90 {
            saw_over_90_chars = true;
        }
        if matches!(network, Network::Mainnet) {
            assert_eq!(
                field.bech32m.len(),
                124,
                "mainnet shielded address must be 124 chars"
            );
        }

        let decoded = ShieldedAddress::from_bech32m(&field.bech32m, &network)
            .unwrap_or_else(|err| panic!("vector {idx} ({network:?}) failed to decode: {err:?}"));
        assert_eq!(decoded, ShieldedAddress::from_bytes(expected_bytes));
        assert_eq!(decoded.coin_public_key, expected_bytes[..32]);
        assert_eq!(decoded.encryption_public_key, expected_bytes[32..]);
        assert_eq!(decoded.to_bytes(), expected_bytes);

        let reencoded = decoded
            .to_bech32m(&network)
            .unwrap_or_else(|err| panic!("vector {idx} ({network:?}) failed to reencode: {err:?}"));
        assert_eq!(reencoded, field.bech32m, "vector {idx} ({network:?})");

        // All-uppercase Bech32m must also decode to the exact same address.
        let upper = field.bech32m.to_ascii_uppercase();
        let decoded_upper = ShieldedAddress::from_bech32m(&upper, &network)
            .unwrap_or_else(|err| panic!("uppercase vector {idx} failed: {err:?}"));
        assert_eq!(decoded_upper, decoded);

        checked += 1;
    }

    assert_eq!(checked, 100, "expected 100 shielded vectors");
    assert!(
        saw_over_90_chars,
        "must verify BIP-173 90-char cap does not apply"
    );
}

#[test]
fn preprod_and_preview_hrps_match_spec() {
    let unshielded_bytes = [0x11u8; 32];
    let unshielded = UnshieldedAddress::from_bytes(unshielded_bytes);

    let shielded = ShieldedAddress {
        coin_public_key: [0x22u8; 32],
        encryption_public_key: [0x33u8; 32],
    };
    let shielded_bytes = shielded.to_bytes();

    for (network, suffix) in [
        (Network::Mainnet, ""),
        (Network::Preprod, "_preprod"),
        (Network::Preview, "_preview"),
    ] {
        let addr_hrp = format!("mn_addr{suffix}");
        let expected_unshielded = encode_bech32m(&addr_hrp, &unshielded_bytes);
        let actual_unshielded = unshielded.to_bech32m(&network).unwrap();
        assert_eq!(actual_unshielded, expected_unshielded);
        assert!(actual_unshielded.starts_with(&format!("{addr_hrp}1")));
        assert_eq!(
            UnshieldedAddress::from_bech32m(&actual_unshielded, &network).unwrap(),
            unshielded
        );

        let shield_hrp = format!("mn_shield-addr{suffix}");
        let expected_shielded = encode_bech32m(&shield_hrp, &shielded_bytes);
        let actual_shielded = shielded.to_bech32m(&network).unwrap();
        assert_eq!(actual_shielded, expected_shielded);
        assert!(actual_shielded.starts_with(&format!("{shield_hrp}1")));
        assert_eq!(
            ShieldedAddress::from_bech32m(&actual_shielded, &network).unwrap(),
            shielded
        );
    }
}

#[test]
fn address_decoders_reject_wrong_network() {
    let vectors = load_official_vectors();
    let mainnet_unshielded = vectors
        .iter()
        .find(|v| v.network_id.is_none() && v.unshielded_address.is_some())
        .unwrap()
        .unshielded_address
        .as_ref()
        .unwrap();
    let devnet_unshielded = vectors
        .iter()
        .find(|v| v.network_id.as_deref() == Some("devnet") && v.unshielded_address.is_some())
        .unwrap()
        .unshielded_address
        .as_ref()
        .unwrap();

    for wrong_net in [
        Network::Preprod,
        Network::Preview,
        Network::Custom("devnet".into()),
    ] {
        assert_invalid_bech32(
            UnshieldedAddress::from_bech32m(&mainnet_unshielded.bech32m, &wrong_net),
            "mainnet unshielded decoded on non-mainnet",
        );
    }
    for wrong_net in [
        Network::Mainnet,
        Network::Preprod,
        Network::Preview,
        Network::Custom("testnet".into()),
    ] {
        assert_invalid_bech32(
            UnshieldedAddress::from_bech32m(&devnet_unshielded.bech32m, &wrong_net),
            "devnet unshielded decoded on wrong network",
        );
    }

    let mainnet_shielded = vectors
        .iter()
        .find(|v| v.network_id.is_none())
        .unwrap()
        .shielded_address
        .as_ref()
        .unwrap();
    let devnet_shielded = vectors
        .iter()
        .find(|v| v.network_id.as_deref() == Some("devnet"))
        .unwrap()
        .shielded_address
        .as_ref()
        .unwrap();

    for wrong_net in [
        Network::Preprod,
        Network::Preview,
        Network::Custom("devnet".into()),
    ] {
        assert_invalid_bech32(
            ShieldedAddress::from_bech32m(&mainnet_shielded.bech32m, &wrong_net),
            "mainnet shielded decoded on non-mainnet",
        );
    }
    for wrong_net in [
        Network::Mainnet,
        Network::Preprod,
        Network::Custom("testnet".into()),
    ] {
        assert_invalid_bech32(
            ShieldedAddress::from_bech32m(&devnet_shielded.bech32m, &wrong_net),
            "devnet shielded decoded on wrong network",
        );
    }

    // Mainnet must omit `_mainnet`; an explicit `_mainnet` HRP is always invalid.
    let fake_addr_mainnet = encode_bech32m("mn_addr_mainnet", &[0xaa; 32]);
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&fake_addr_mainnet, &Network::Mainnet),
        "mn_addr_mainnet with Mainnet",
    );
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&fake_addr_mainnet, &Network::Custom("mainnet".into())),
        "mn_addr_mainnet with Custom(mainnet)",
    );

    let fake_shield_mainnet = encode_bech32m("mn_shield-addr_mainnet", &[0xbb; 64]);
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(&fake_shield_mainnet, &Network::Mainnet),
        "mn_shield-addr_mainnet with Mainnet",
    );
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(&fake_shield_mainnet, &Network::Custom("mainnet".into())),
        "mn_shield-addr_mainnet with Custom(mainnet)",
    );
}

#[test]
fn address_decoders_reject_wrong_credential_type() {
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

    let unshielded = &sample.unshielded_address.as_ref().unwrap().bech32m;
    let shielded = &sample.shielded_address.as_ref().unwrap().bech32m;
    let esk = &sample.shielded_esk.as_ref().unwrap().bech32m;
    let dust = &sample.dust_address.as_ref().unwrap().bech32m;
    let cpk = &sample.shielded_cpk.as_ref().unwrap().bech32m;

    // Cross-type decode rejections on Mainnet.
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(unshielded, &Network::Mainnet),
        "mn_addr decoded as ShieldedAddress",
    );
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(shielded, &Network::Mainnet),
        "mn_shield-addr decoded as UnshieldedAddress",
    );

    for (label, encoded) in [
        ("mn_shield-esk", esk),
        ("mn_dust", dust),
        ("mn_shield-cpk", cpk),
    ] {
        assert_invalid_bech32(
            UnshieldedAddress::from_bech32m(encoded, &Network::Mainnet),
            &format!("{label} decoded as UnshieldedAddress"),
        );
        assert_invalid_bech32(
            ShieldedAddress::from_bech32m(encoded, &Network::Mainnet),
            &format!("{label} decoded as ShieldedAddress"),
        );
    }

    // Even when a wrong credential type happens to carry a 32- or 64-byte payload.
    let fake_prefix_32 = encode_bech32m("mn_shield-cpk", &[0x44; 32]);
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&fake_prefix_32, &Network::Mainnet),
        "mn_shield-cpk 32-byte payload decoded as UnshieldedAddress",
    );
    let non_mn_32 = encode_bech32m("addr", &[0x44; 32]);
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&non_mn_32, &Network::Mainnet),
        "missing mn_ prefix",
    );
    let fake_prefix_64 = encode_bech32m("mn_shield-cpk", &[0x55; 64]);
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(&fake_prefix_64, &Network::Mainnet),
        "mn_shield-cpk 64-byte payload decoded as ShieldedAddress",
    );
}

#[test]
fn address_decoders_reject_bad_checksum_bech32_v1_mixed_case_and_malformed_strings() {
    let unshielded_bytes = [0xab; 32];
    let shielded_bytes = [0xcd; 64];

    let valid_unshielded = encode_bech32m("mn_addr", &unshielded_bytes);
    let valid_shielded = encode_bech32m("mn_shield-addr", &shielded_bytes);

    // Corrupted checksums.
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&corrupt_checksum(&valid_unshielded), &Network::Mainnet),
        "corrupted unshielded checksum",
    );
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(&corrupt_checksum(&valid_shielded), &Network::Mainnet),
        "corrupted shielded checksum",
    );

    // BIP-173 Bech32 (v1) checksum instead of BIP-350 Bech32m.
    let bech32_v1_unshielded = encode_bech32_v1("mn_addr", &unshielded_bytes);
    let bech32_v1_shielded = encode_bech32_v1("mn_shield-addr", &shielded_bytes);
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&bech32_v1_unshielded, &Network::Mainnet),
        "Bech32 v1 unshielded",
    );
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(&bech32_v1_shielded, &Network::Mainnet),
        "Bech32 v1 shielded",
    );

    // Mixed case (both HRP and data).
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&make_mixed_case(&valid_unshielded), &Network::Mainnet),
        "mixed-case unshielded HRP",
    );
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(&make_mixed_case(&valid_shielded), &Network::Mainnet),
        "mixed-case shielded HRP",
    );

    let flip_last_alpha = |s: &str| {
        let mut chars: Vec<char> = s.chars().collect();
        for ch in chars.iter_mut().rev() {
            if ch.is_ascii_lowercase() {
                *ch = ch.to_ascii_uppercase();
                break;
            }
        }
        chars.into_iter().collect::<String>()
    };
    assert_invalid_bech32(
        UnshieldedAddress::from_bech32m(&flip_last_alpha(&valid_unshielded), &Network::Mainnet),
        "mixed-case unshielded data",
    );
    assert_invalid_bech32(
        ShieldedAddress::from_bech32m(&flip_last_alpha(&valid_shielded), &Network::Mainnet),
        "mixed-case shielded data",
    );

    let replace_first_data_char = |s: &str, ch: char| {
        let (hrp, data) = s.rsplit_once('1').expect("valid Bech32m has separator");
        let mut chars = data.chars();
        chars.next().expect("valid Bech32m has data");
        let mutated = format!("{hrp}1{ch}{}", chars.as_str());
        assert_ne!(mutated, s);
        mutated
    };

    // Leading/trailing whitespace, empty, missing separator, invalid charset chars.
    for garbage in [
        "".to_string(),
        "mn_addr".to_string(),
        "mn_addr1".to_string(),
        format!(" {valid_unshielded}"),
        format!("{valid_unshielded} "),
        format!("{valid_unshielded}\n"),
        replace_first_data_char(&valid_unshielded, 'b'),
        replace_first_data_char(&valid_unshielded, 'o'),
        replace_first_data_char(&valid_unshielded, 'i'),
    ] {
        assert_invalid_bech32(
            UnshieldedAddress::from_bech32m(&garbage, &Network::Mainnet),
            &format!("malformed unshielded: {garbage:?}"),
        );
    }
    for garbage in [
        "".to_string(),
        "mn_shield-addr".to_string(),
        "mn_shield-addr1".to_string(),
        format!(" {valid_shielded}"),
        format!("{valid_shielded} "),
        format!("{valid_shielded}\n"),
    ] {
        assert_invalid_bech32(
            ShieldedAddress::from_bech32m(&garbage, &Network::Mainnet),
            &format!("malformed shielded: {garbage:?}"),
        );
    }
}

#[test]
fn address_decoders_reject_wrong_payload_lengths() {
    for len in [0usize, 1, 16, 31, 33, 64] {
        let payload = vec![0x5a; len];
        let encoded = encode_bech32m("mn_addr", &payload);
        assert_invalid_bech32(
            UnshieldedAddress::from_bech32m(&encoded, &Network::Mainnet),
            &format!("unshielded payload length {len}"),
        );
    }

    for len in [0usize, 1, 32, 63, 65, 96] {
        let payload = vec![0x6b; len];
        let encoded = encode_bech32m("mn_shield-addr", &payload);
        assert_invalid_bech32(
            ShieldedAddress::from_bech32m(&encoded, &Network::Mainnet),
            &format!("shielded payload length {len}"),
        );
    }
}

#[test]
fn invalid_custom_network_ids_are_rejected_for_encode_and_decode() {
    let unshielded = UnshieldedAddress::from_bytes([0x12; 32]);
    let shielded = ShieldedAddress::from_bytes([0x34; 64]);
    let valid_mainnet_unshielded = encode_bech32m("mn_addr", &[0x12; 32]);
    let valid_mainnet_shielded = encode_bech32m("mn_shield-addr", &[0x34; 64]);

    for &bad_id in INVALID_CUSTOM_NETWORK_IDS {
        let bad_net = Network::Custom(bad_id.to_string());
        assert_invalid_bech32(
            unshielded.to_bech32m(&bad_net),
            &format!("unshielded to_bech32m with Custom({bad_id:?})"),
        );
        assert_invalid_bech32(
            shielded.to_bech32m(&bad_net),
            &format!("shielded to_bech32m with Custom({bad_id:?})"),
        );
        assert_invalid_bech32(
            UnshieldedAddress::from_bech32m(&valid_mainnet_unshielded, &bad_net),
            &format!("unshielded from_bech32m with Custom({bad_id:?})"),
        );
        assert_invalid_bech32(
            ShieldedAddress::from_bech32m(&valid_mainnet_shielded, &bad_net),
            &format!("shielded from_bech32m with Custom({bad_id:?})"),
        );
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

proptest! {
    #[test]
    fn proptest_unshielded_address_round_trips(
        bytes in any::<[u8; 32]>(),
        network in arb_valid_network(),
    ) {
        let addr = UnshieldedAddress::from_bytes(bytes);
        let encoded = addr.to_bech32m(&network).unwrap();
        let expected_prefix = match network.as_str() {
            None => "mn_addr1".to_string(),
            Some(id) => format!("mn_addr_{id}1"),
        };
        prop_assert!(encoded.starts_with(&expected_prefix));
        prop_assert_eq!(&encoded, &encoded.to_ascii_lowercase());

        let decoded = UnshieldedAddress::from_bech32m(&encoded, &network).unwrap();
        prop_assert_eq!(decoded, addr);
        prop_assert_eq!(decoded.as_bytes(), &bytes);
    }

    #[test]
    fn proptest_shielded_address_round_trips(
        coin_pk in any::<[u8; 32]>(),
        enc_pk in any::<[u8; 32]>(),
        network in arb_valid_network(),
    ) {
        let addr = ShieldedAddress {
            coin_public_key: coin_pk,
            encryption_public_key: enc_pk,
        };
        let encoded = addr.to_bech32m(&network).unwrap();
        let expected_prefix = match network.as_str() {
            None => "mn_shield-addr1".to_string(),
            Some(id) => format!("mn_shield-addr_{id}1"),
        };
        prop_assert!(encoded.starts_with(&expected_prefix));
        prop_assert!(encoded.len() >= 124);
        prop_assert_eq!(&encoded, &encoded.to_ascii_lowercase());

        let decoded = ShieldedAddress::from_bech32m(&encoded, &network).unwrap();
        prop_assert_eq!(decoded, addr);
    }

    #[test]
    fn proptest_address_decoders_never_panic_on_arbitrary_strings(
        input in "\\PC{0,200}",
        network in arb_valid_network(),
    ) {
        if let Err(err) = UnshieldedAddress::from_bech32m(&input, &network) {
            prop_assert!(matches!(err, Error::InvalidBech32(_)));
        }
        if let Err(err) = ShieldedAddress::from_bech32m(&input, &network) {
            prop_assert!(matches!(err, Error::InvalidBech32(_)));
        }
    }
}
