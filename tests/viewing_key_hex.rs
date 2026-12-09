//! Contract and adversarial acceptance tests for `ViewingKey::from_hex`.

#![cfg(any(feature = "ledger-8", feature = "ledger-9"))]

use midnight_decoding::{Error, ViewingKey};
use proptest::prelude::*;

#[path = "common/bech32_support.rs"]
mod bech32_support;
mod common;

use bech32_support::{
    JUBJUB_MODULUS_LE, decode_scale_compact_u256, is_valid_jubjub_scalar, load_official_vectors,
    max_valid_jubjub_scalar,
};
use common::assert_no_tool_name;

fn make_mixed_case_hex(lower_hex: &str) -> String {
    lower_hex
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn assert_invalid_viewing_key(input: &str) {
    let err = ViewingKey::from_hex(input).unwrap_err();
    assert_eq!(err, Error::InvalidViewingKey, "input: {input:?}");
    assert!(!err.is_retryable());
    assert_no_tool_name(&err);

    // Neither Display nor Debug may echo any secret-looking hex input.
    let display = format!("{err}");
    let debug = format!("{err:?}");
    let stripped = input.strip_prefix("0x").unwrap_or(input);
    if stripped.len() >= 16 && stripped.is_ascii() {
        assert!(
            !display.contains(&stripped[..16]),
            "Display leaked input material: {display}"
        );
        assert!(
            !debug.contains(&stripped[..16]),
            "Debug leaked input material: {debug}"
        );
    }
}

#[test]
fn from_hex_accepts_lowercase_uppercase_mixed_case_with_and_without_single_0x() {
    let mut one = [0u8; 32];
    one[0] = 1;

    let mut sample = [0xab; 32];
    sample[31] = 0x05;

    let vectors = load_official_vectors();
    let official_scalar = decode_scale_compact_u256(
        &hex::decode(&vectors[0].shielded_esk.as_ref().unwrap().hex).unwrap(),
    );

    for raw in [
        [0u8; 32],
        one,
        sample,
        max_valid_jubjub_scalar(),
        official_scalar,
    ] {
        let lower = hex::encode(raw);
        let upper = lower.to_ascii_uppercase();
        let mixed = make_mixed_case_hex(&lower);

        for candidate in [
            lower.clone(),
            upper.clone(),
            mixed.clone(),
            format!("0x{lower}"),
            format!("0x{upper}"),
            format!("0x{mixed}"),
        ] {
            let key = ViewingKey::from_hex(&candidate)
                .unwrap_or_else(|err| panic!("expected valid hex {candidate:?}, got {err:?}"));
            let debug = format!("{key:?}");
            assert_eq!(debug, "ViewingKey(<redacted>)");
            assert!(!debug.contains(&lower[..8]));
        }
    }
}

#[test]
fn from_hex_rejects_double_0x_uppercase_0x_wrong_lengths_whitespace_and_non_hex() {
    let valid_lower = hex::encode(max_valid_jubjub_scalar());
    assert_eq!(valid_lower.len(), 64);

    // Double `0x0x` prefix (both 64-char body and 62-char body totaling 66 chars).
    assert_invalid_viewing_key(&format!("0x0x{valid_lower}"));
    assert_invalid_viewing_key(&format!("0x0x{}", &valid_lower[..62]));

    // Uppercase `0X` prefix is rejected because only `strip_prefix("0x")` is permitted.
    assert_invalid_viewing_key(&format!("0X{valid_lower}"));
    assert_invalid_viewing_key(&format!("0X{}", valid_lower.to_ascii_uppercase()));

    // Empty and prefix-only strings.
    assert_invalid_viewing_key("");
    assert_invalid_viewing_key("0x");

    // Wrong lengths (with and without `0x`).
    let wrong_lengths = [
        "00".to_string(),
        "0".repeat(32),
        valid_lower[..62].to_string(),
        valid_lower[..63].to_string(),
        format!("{valid_lower}0"),
        format!("{valid_lower}00"),
        format!("{valid_lower}{valid_lower}"),
    ];
    for bad in wrong_lengths {
        assert_invalid_viewing_key(&bad);
        assert_invalid_viewing_key(&format!("0x{bad}"));
    }

    // Whitespace (leading, trailing, embedded, padded to 64 bytes).
    let whitespace_cases = [
        format!(" {valid_lower}"),
        format!("{valid_lower} "),
        format!("{valid_lower}\n"),
        format!(" 0x{valid_lower}"),
        format!("0x {valid_lower}"),
        format!("0x{valid_lower}\n"),
        format!("{} {}", &valid_lower[..32], &valid_lower[32..]),
        format!("{} {}", &valid_lower[..31], &valid_lower[32..]),
        format!(" {}", &valid_lower[..63]),
        format!("{}\t", &valid_lower[..63]),
    ];
    for bad in whitespace_cases {
        assert_invalid_viewing_key(&bad);
    }

    // Non-hex ASCII characters (including characters immediately adjacent to 0-9, A-F, a-f).
    for ch in ['/', ':', '@', 'G', '`', 'g', 'z', 'Z', '-', '_', '\0', '+'] {
        let mut s = valid_lower.clone();
        s.replace_range(0..1, &ch.to_string());
        assert_invalid_viewing_key(&s);
        assert_invalid_viewing_key(&format!("0x{s}"));

        let mut s_end = valid_lower.clone();
        s_end.replace_range(63..64, &ch.to_string());
        assert_invalid_viewing_key(&s_end);
    }

    // Non-ASCII / multibyte UTF-8 strings whose *byte* length is 64 (or 66 with `0x`).
    let thirty_two_e_acute = "é".repeat(32);
    assert_eq!(thirty_two_e_acute.len(), 64);
    assert_invalid_viewing_key(&thirty_two_e_acute);
    assert_invalid_viewing_key(&format!("0x{thirty_two_e_acute}"));

    let sixty_two_zeros_plus_e_acute = format!("{}é", "0".repeat(62));
    assert_eq!(sixty_two_zeros_plus_e_acute.len(), 64);
    assert_invalid_viewing_key(&sixty_two_zeros_plus_e_acute);
    assert_invalid_viewing_key(&format!("0x{sixty_two_zeros_plus_e_acute}"));

    let fullwidth_zeros = "０".repeat(64);
    assert_invalid_viewing_key(&fullwidth_zeros);
}

#[test]
fn from_hex_rejects_invalid_jubjub_scalars() {
    let mut modulus_plus_one = JUBJUB_MODULUS_LE;
    modulus_plus_one[0] += 1;

    let mut high_byte_over = [0u8; 32];
    high_byte_over[31] = 0x0f;

    for invalid in [
        [0xff; 32],
        JUBJUB_MODULUS_LE,
        modulus_plus_one,
        high_byte_over,
    ] {
        let lower = hex::encode(invalid);
        let upper = lower.to_ascii_uppercase();
        assert_invalid_viewing_key(&lower);
        assert_invalid_viewing_key(&upper);
        assert_invalid_viewing_key(&format!("0x{lower}"));
        assert_invalid_viewing_key(&format!("0x{upper}"));
    }
}

#[cfg(feature = "ledger-8")]
#[test]
fn from_hex_matches_from_bytes_on_ledger_8_ciphertext() {
    use midnight_base_crypto::hash::HashOutput;
    use midnight_coin_structure_v8::coin::{Info as CoinInfo, Nonce, ShieldedTokenType};
    use midnight_coin_structure_v8::transfer::Recipient;
    use midnight_decoding::{
        ContractEvents, DecryptedCoin, DustActions, LedgerVersion, Part, ShieldedCoinKind,
        ShieldedOffer, ShieldedOutput, Transaction, TransactionKind,
    };
    use midnight_serialize::tagged_serialize;
    use midnight_zswap_v8::CoinCiphertext;
    use midnight_zswap_v8::keys::{SecretKeys, Seed};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    let mut rng = StdRng::seed_from_u64(0x19_08);
    let keys = SecretKeys::from(Seed::from([0x42; 32]));
    let raw = keys.encryption_secret_key.repr();
    let owner_cpk = keys.coin_public_key().0.0;

    let coin = CoinInfo {
        nonce: Nonce(HashOutput([0x21; 32])),
        type_: ShieldedTokenType(HashOutput([0x12; 32])),
        value: 987_654,
    };
    let commitment = coin
        .commitment(&Recipient::User(keys.coin_public_key()))
        .0
        .0;
    let ciphertext = CoinCiphertext::new(&mut rng, &coin, keys.enc_public_key());
    let mut ciphertext_bytes = Vec::new();
    tagged_serialize(&ciphertext, &mut ciphertext_bytes).unwrap();

    let tx = Transaction {
        hash: [0; 32],
        ledger_version: LedgerVersion::V8,
        kind: TransactionKind::Standard,
        ttl: None,
        intents: vec![],
        identifiers: vec![],
        contract_actions: vec![],
        unshielded_inputs: vec![],
        unshielded_outputs: vec![],
        shielded_offers: vec![ShieldedOffer {
            segment: 0,
            part: Part::Guaranteed,
            inputs: vec![],
            outputs: vec![ShieldedOutput {
                commitment,
                contract: None,
                ciphertext: Some(ciphertext_bytes),
            }],
            transients: vec![],
            deltas: vec![],
        }],
        dust_actions: DustActions::default(),
        contract_events: ContractEvents::Untyped,
    };

    let expected = vec![DecryptedCoin {
        offer: 0,
        position: 0,
        kind: ShieldedCoinKind::Output,
        value: 987_654,
        token_type: [0x12; 32],
        nonce: [0x21; 32],
    }];

    let from_bytes = ViewingKey::from_bytes(raw).unwrap();
    assert_eq!(
        from_bytes.match_transaction_unchecked(&tx).unwrap(),
        expected
    );
    assert_eq!(
        from_bytes
            .match_transaction_for_owner(&tx, owner_cpk)
            .unwrap(),
        expected
    );

    let lower = hex::encode(raw);
    for candidate in [
        lower.clone(),
        lower.to_ascii_uppercase(),
        make_mixed_case_hex(&lower),
        format!("0x{lower}"),
    ] {
        let from_hex = ViewingKey::from_hex(&candidate).unwrap();
        assert_eq!(from_hex.match_transaction_unchecked(&tx).unwrap(), expected);
        assert_eq!(
            from_hex
                .match_transaction_for_owner(&tx, owner_cpk)
                .unwrap(),
            expected
        );
    }
}

#[cfg(feature = "ledger-9")]
#[test]
fn from_hex_matches_from_bytes_on_ledger_9_ciphertext() {
    use midnight_base_crypto::hash::HashOutput;
    use midnight_coin_structure::coin::{Info as CoinInfo, Nonce, ShieldedTokenType};
    use midnight_coin_structure::transfer::Recipient;
    use midnight_decoding::{
        ContractEvents, DecryptedCoin, DustActions, LedgerVersion, Part, ShieldedCoinKind,
        ShieldedOffer, ShieldedOutput, Transaction, TransactionKind,
    };
    use midnight_serialize::tagged_serialize;
    use midnight_zswap::CoinCiphertext;
    use midnight_zswap::keys::{SecretKeys, Seed};
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    let mut rng = StdRng::seed_from_u64(0x19_09);
    let keys = SecretKeys::from(Seed::from([0x43; 32]));
    let raw = keys.encryption_secret_key.repr();
    let owner_cpk = keys.coin_public_key().0.0;

    let coin = CoinInfo {
        nonce: Nonce(HashOutput([0x31; 32])),
        type_: ShieldedTokenType(HashOutput([0x13; 32])),
        value: 654_321,
    };
    let commitment = coin
        .commitment(&Recipient::User(keys.coin_public_key()))
        .0
        .0;
    let ciphertext = CoinCiphertext::new(&mut rng, &coin, keys.enc_public_key());
    let mut ciphertext_bytes = Vec::new();
    tagged_serialize(&ciphertext, &mut ciphertext_bytes).unwrap();

    let tx = Transaction {
        hash: [0; 32],
        ledger_version: LedgerVersion::V9,
        kind: TransactionKind::Standard,
        ttl: None,
        intents: vec![],
        identifiers: vec![],
        contract_actions: vec![],
        unshielded_inputs: vec![],
        unshielded_outputs: vec![],
        shielded_offers: vec![ShieldedOffer {
            segment: 0,
            part: Part::Guaranteed,
            inputs: vec![],
            outputs: vec![ShieldedOutput {
                commitment,
                contract: None,
                ciphertext: Some(ciphertext_bytes),
            }],
            transients: vec![],
            deltas: vec![],
        }],
        dust_actions: DustActions::default(),
        contract_events: ContractEvents::Untyped,
    };

    let expected = vec![DecryptedCoin {
        offer: 0,
        position: 0,
        kind: ShieldedCoinKind::Output,
        value: 654_321,
        token_type: [0x13; 32],
        nonce: [0x31; 32],
    }];

    let from_bytes = ViewingKey::from_bytes(raw).unwrap();
    assert_eq!(
        from_bytes.match_transaction_unchecked(&tx).unwrap(),
        expected
    );
    assert_eq!(
        from_bytes
            .match_transaction_for_owner(&tx, owner_cpk)
            .unwrap(),
        expected
    );

    let lower = hex::encode(raw);
    for candidate in [
        lower.clone(),
        lower.to_ascii_uppercase(),
        make_mixed_case_hex(&lower),
        format!("0x{lower}"),
    ] {
        let from_hex = ViewingKey::from_hex(&candidate).unwrap();
        assert_eq!(from_hex.match_transaction_unchecked(&tx).unwrap(), expected);
        assert_eq!(
            from_hex
                .match_transaction_for_owner(&tx, owner_cpk)
                .unwrap(),
            expected
        );
    }
}

proptest! {
    #[test]
    fn proptest_from_hex_matches_from_bytes_validity(raw in any::<[u8; 32]>()) {
        // Mask top byte down to increase valid scalar hit rate while keeping
        // full coverage of invalid scalars too.
        let lower = hex::encode(raw);
        let expected_ok = is_valid_jubjub_scalar(&raw);
        prop_assert_eq!(ViewingKey::from_bytes(raw).is_ok(), expected_ok);

        for candidate in [
            lower.clone(),
            lower.to_ascii_uppercase(),
            format!("0x{lower}"),
        ] {
            match ViewingKey::from_hex(&candidate) {
                Ok(key) => {
                    prop_assert!(expected_ok);
                    prop_assert_eq!(format!("{key:?}"), "ViewingKey(<redacted>)");
                }
                Err(err) => {
                    prop_assert!(!expected_ok);
                    prop_assert_eq!(err, Error::InvalidViewingKey);
                }
            }
        }
    }

    #[test]
    fn proptest_from_hex_never_panics_on_arbitrary_strings(input in "\\PC{0,160}") {
        if let Err(err) = ViewingKey::from_hex(&input) {
            prop_assert_eq!(err, Error::InvalidViewingKey);
        }
    }
}
