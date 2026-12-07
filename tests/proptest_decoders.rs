//! Property-based tests using structured mutations of real fixtures and
//! arbitrary inputs against `inspect`, user/system transaction decoders (Read
//! and Typed), and `ViewingKey`.

mod common;

use std::sync::LazyLock;

use common::{
    NamedFixture, V8_SYS_PREFIX, V8_SYSTEM_FIXTURES, V8_TX_PREFIX, V8_USER_FIXTURES, V9_SYS_PREFIX,
    V9_TX_PREFIX, V9_USER_FIXTURES, assert_no_tool_name, unhex,
};
use midnight_decoding::{
    Error, Limits, PayloadKind, inspect, read_system_transaction_with_limits,
    read_transaction_with_limits,
};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

fn decode_fixtures(fixtures: &[NamedFixture]) -> Vec<Vec<u8>> {
    fixtures.iter().map(|f| unhex(f.hex)).collect()
}

static V8_USER_BYTES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| decode_fixtures(V8_USER_FIXTURES));
static V9_USER_BYTES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| decode_fixtures(V9_USER_FIXTURES));
static V8_SYS_BYTES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| decode_fixtures(V8_SYSTEM_FIXTURES));

static ALL_USER_BYTES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    V8_USER_BYTES
        .iter()
        .chain(V9_USER_BYTES.iter())
        .cloned()
        .collect()
});

static ALL_FIXTURE_BYTES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    ALL_USER_BYTES
        .iter()
        .chain(V8_SYS_BYTES.iter())
        .cloned()
        .collect()
});

/// Deterministic, fast proptest configuration for in-process checks.
fn fast_config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Deterministic proptest configuration for thread-contained decoder checks.
fn decoder_config() -> ProptestConfig {
    ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Tight limits for user-transaction mutation testing so worst-case work per
/// proptest input stays bounded while still accepting real fixtures.
fn tight_user_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_transaction_size = 256 << 10;
    limits.max_items = 256;
    limits.max_hashed_bytes = 256 << 10;
    limits.max_intent_hash_bytes = 256 << 10;
    limits.max_transcript_ops = 4_096;
    limits.max_logged_bytes = 64 << 10;
    limits.max_nodes = 4_096;
    limits.max_child_refs = 8_192;
    limits.max_written_out_nodes = 16_384;
    limits
}

/// Tight limits for system-transaction mutation testing.
fn tight_system_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_transaction_size = 64 << 10;
    limits.max_items = 256;
    limits
}

/// Returns the byte offset immediately after a valid `midnight:<tag>:` prefix,
/// or `0` if `bytes` has no such prefix.
fn body_offset(bytes: &[u8]) -> usize {
    let Some(rest) = bytes.strip_prefix(b"midnight:") else {
        return 0;
    };
    let Some(end) = rest.iter().take(512).position(|&b| b == b':') else {
        return 0;
    };
    b"midnight:".len() + end + 1
}

/// Structured mutation applied to a real serialized fixture.
#[derive(Debug, Clone)]
enum FixtureMutation {
    /// Flip 1..=8 individual bits in the payload body (keeping the tag intact).
    BodyBitFlips(Vec<(usize, u8)>),
    /// Flip 1..=4 individual bits anywhere in the buffer (including the tag).
    AnyBitFlips(Vec<(usize, u8)>),
    /// Truncate inside the body (keeping the `midnight:<tag>:` prefix intact).
    TruncateBody(usize),
    /// Truncate anywhere from `0..bytes.len()`.
    TruncateAny(usize),
    /// Append 1..=64 arbitrary trailing bytes after the valid fixture.
    TrailingBytes(Vec<u8>),
    /// Overwrite bytes immediately after `midnight:<tag>:` to target SCALE
    /// length prefixes and enum discriminants.
    MutateLengthPrefix { offset: usize, patch: Vec<u8> },
}

fn fixture_mutation_strategy() -> impl Strategy<Value = FixtureMutation> {
    let length_prefix_patch = prop_oneof![
        // Crafted large SCALE u32/u64 length prefixes right after the tag.
        Just(vec![0xfe, 0xff, 0xff, 0xff]),
        Just(vec![0xff, 0xff, 0xff, 0xff]),
        Just(vec![0x01, 0x00, 0xfe, 0xff, 0xff, 0xff]),
        Just(vec![0x03, 0xfe, 0xff, 0xff, 0xff]),
        Just(vec![0x04, 0xfe, 0xff, 0xff, 0xff]),
        Just(vec![0x06, 0xfe, 0xff, 0xff, 0xff]),
        prop::collection::vec(any::<u8>(), 1..=8),
    ];

    prop_oneof![
        3 => prop::collection::vec((any::<usize>(), 0u8..8u8), 1..=8)
            .prop_map(FixtureMutation::BodyBitFlips),
        1 => prop::collection::vec((any::<usize>(), 0u8..8u8), 1..=4)
            .prop_map(FixtureMutation::AnyBitFlips),
        2 => any::<usize>().prop_map(FixtureMutation::TruncateBody),
        1 => any::<usize>().prop_map(FixtureMutation::TruncateAny),
        2 => prop::collection::vec(any::<u8>(), 1..=64)
            .prop_map(FixtureMutation::TrailingBytes),
        3 => (0usize..=16usize, length_prefix_patch)
            .prop_map(|(offset, patch)| FixtureMutation::MutateLengthPrefix { offset, patch }),
    ]
}

fn apply_mutation(original: &[u8], mutation: &FixtureMutation) -> Vec<u8> {
    let mut out = original.to_vec();
    let body_start = body_offset(&out);
    let body_len = out.len().saturating_sub(body_start);

    match mutation {
        FixtureMutation::BodyBitFlips(flips) => {
            if body_len > 0 {
                for &(pos, bit) in flips {
                    let idx = body_start + (pos % body_len);
                    out[idx] ^= 1u8 << (bit % 8);
                }
            }
        }
        FixtureMutation::AnyBitFlips(flips) => {
            if !out.is_empty() {
                for &(pos, bit) in flips {
                    let idx = pos % out.len();
                    out[idx] ^= 1u8 << (bit % 8);
                }
            }
        }
        FixtureMutation::TruncateBody(cut) => {
            if body_len > 0 {
                let new_len = body_start + (cut % body_len);
                out.truncate(new_len);
            }
        }
        FixtureMutation::TruncateAny(cut) => {
            if !out.is_empty() {
                let new_len = cut % out.len();
                out.truncate(new_len);
            }
        }
        FixtureMutation::TrailingBytes(extra) => {
            out.extend_from_slice(extra);
        }
        FixtureMutation::MutateLengthPrefix { offset, patch } => {
            let start = body_start.saturating_add(*offset);
            if start < out.len() {
                let end = (start + patch.len()).min(out.len());
                let count = end - start;
                out[start..end].copy_from_slice(&patch[..count]);
            } else {
                out.extend_from_slice(patch);
            }
        }
    }

    out
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn assert_inspect_invariants(bytes: &[u8]) {
    match inspect(bytes) {
        Ok(info) => {
            assert_eq!(info.hash, sha256(bytes));
            assert!(bytes.starts_with(b"midnight:"));
            assert!(!info.tag.is_empty());
            assert!(info.tag.len() < 512);
            assert!(info.tag.bytes().all(|b| matches!(b, b' '..=b'~')));
            let after_prefix = &bytes[b"midnight:".len()..];
            assert!(after_prefix.starts_with(info.tag.as_bytes()));
            assert_eq!(after_prefix[info.tag.len()], b':');
            assert_eq!(
                info.ledger_version().is_some(),
                !matches!(info.kind, PayloadKind::Unknown)
            );
        }
        Err(err) => {
            assert_eq!(err, Error::NotTagged);
            assert!(!err.is_retryable());
            assert_no_tool_name(&err);
        }
    }
}

fn arbitrary_payload_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => prop::collection::vec(any::<u8>(), 0..=512),
        1 => (
            prop_oneof![
                Just(vec![0xfe, 0xff, 0xff, 0xff]),
                Just(vec![0x01, 0x00, 0xfe, 0xff, 0xff, 0xff]),
                Just(vec![0x03, 0xfe, 0xff, 0xff, 0xff]),
                Just(vec![0x04, 0xfe, 0xff, 0xff, 0xff]),
                Just(vec![0x06, 0xfe, 0xff, 0xff, 0xff]),
            ],
            prop::collection::vec(any::<u8>(), 0..=64),
        )
            .prop_map(|(mut head, tail)| {
                head.extend_from_slice(&tail);
                head
            }),
    ]
}

fn with_prefix(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + body.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(body);
    out
}

// ---------------------------------------------------------------------------
// 1. `inspect` property tests (run under every feature combination)
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(fast_config())]

    #[test]
    fn inspect_arbitrary_bytes_never_panics_and_matches_sha256(
        bytes in prop::collection::vec(any::<u8>(), 0..=1024),
    ) {
        assert_inspect_invariants(&bytes);
    }

    #[test]
    fn inspect_arbitrary_midnight_prefixes_never_panics_and_matches_sha256(
        tag in prop_oneof![
            prop::collection::vec(b' '..=b'~', 0..=600),
            prop::collection::vec(any::<u8>(), 0..=600),
        ],
        has_closing_colon in any::<bool>(),
        body in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let mut bytes = Vec::with_capacity(b"midnight:".len() + tag.len() + 1 + body.len());
        bytes.extend_from_slice(b"midnight:");
        bytes.extend_from_slice(&tag);
        if has_closing_colon {
            bytes.push(b':');
        }
        bytes.extend_from_slice(&body);

        assert_inspect_invariants(&bytes);
    }

    #[test]
    fn inspect_mutated_real_fixtures_never_panics_and_matches_sha256(
        fixture_idx in 0usize..11usize,
        mutation in fixture_mutation_strategy(),
    ) {
        let fixtures = &*ALL_FIXTURE_BYTES;
        let mutated = apply_mutation(&fixtures[fixture_idx % fixtures.len()], &mutation);
        assert_inspect_invariants(&mutated);
    }
}

// ---------------------------------------------------------------------------
// 2. Neutral `read_transaction_with_limits` & `read_system_transaction_with_limits`
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(decoder_config())]

    #[test]
    fn read_transaction_mutated_real_fixtures_never_panics(
        fixture_idx in any::<usize>(),
        mutation in fixture_mutation_strategy(),
    ) {
        let fixtures = &*ALL_USER_BYTES;
        let mutated = apply_mutation(&fixtures[fixture_idx % fixtures.len()], &mutation);
        if let Err(err) = read_transaction_with_limits(&mutated, tight_user_limits()) {
            assert_no_tool_name(&err);
        }
    }

    #[test]
    fn read_transaction_arbitrary_payload_with_valid_tag_never_panics(
        use_v9 in any::<bool>(),
        payload in arbitrary_payload_strategy(),
    ) {
        let prefix = if use_v9 { V9_TX_PREFIX } else { V8_TX_PREFIX };
        let bytes = with_prefix(prefix, &payload);
        if let Err(err) = read_transaction_with_limits(&bytes, tight_user_limits()) {
            assert_no_tool_name(&err);
        }
    }

    #[test]
    fn read_system_transaction_mutated_real_fixtures_never_panics(
        fixture_idx in any::<usize>(),
        mutation in fixture_mutation_strategy(),
    ) {
        let fixtures = &*V8_SYS_BYTES;
        let mutated = apply_mutation(&fixtures[fixture_idx % fixtures.len()], &mutation);
        if let Err(err) = read_system_transaction_with_limits(&mutated, tight_system_limits()) {
            assert_no_tool_name(&err);
        }
    }

    #[test]
    fn read_system_transaction_arbitrary_payload_with_valid_tag_never_panics(
        use_v9 in any::<bool>(),
        payload in arbitrary_payload_strategy(),
    ) {
        let prefix = if use_v9 { V9_SYS_PREFIX } else { V8_SYS_PREFIX };
        let bytes = with_prefix(prefix, &payload);
        if let Err(err) = read_system_transaction_with_limits(&bytes, tight_system_limits()) {
            assert_no_tool_name(&err);
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Typed Ledger 8 decoder property tests
// ---------------------------------------------------------------------------

#[cfg(feature = "ledger-8")]
mod typed_v8 {
    use midnight_decoding::typed::v8;

    use super::*;

    proptest! {
        #![proptest_config(decoder_config())]

        #[test]
        fn decode_transaction_mutated_v8_fixtures_never_panics(
            fixture_idx in any::<usize>(),
            mutation in fixture_mutation_strategy(),
        ) {
            let fixtures = &*V8_USER_BYTES;
            let mutated = apply_mutation(&fixtures[fixture_idx % fixtures.len()], &mutation);
            if let Err(err) = v8::decode_transaction_with_limits(&mutated, tight_user_limits()) {
                assert_no_tool_name(&err);
            }
        }

        #[test]
        fn decode_transaction_arbitrary_v8_payload_never_panics(
            payload in arbitrary_payload_strategy(),
        ) {
            let bytes = with_prefix(V8_TX_PREFIX, &payload);
            if let Err(err) = v8::decode_transaction_with_limits(&bytes, tight_user_limits()) {
                assert_no_tool_name(&err);
            }
        }

        #[test]
        fn decode_system_transaction_mutated_v8_fixtures_never_panics(
            fixture_idx in any::<usize>(),
            mutation in fixture_mutation_strategy(),
        ) {
            let fixtures = &*V8_SYS_BYTES;
            let mutated = apply_mutation(&fixtures[fixture_idx % fixtures.len()], &mutation);
            let max_size = tight_system_limits().max_transaction_size;
            if let Err(err) = v8::decode_system_transaction_with_max_size(&mutated, max_size) {
                assert_no_tool_name(&err);
            }
        }

        #[test]
        fn decode_system_transaction_arbitrary_v8_payload_never_panics(
            payload in arbitrary_payload_strategy(),
        ) {
            let bytes = with_prefix(V8_SYS_PREFIX, &payload);
            let max_size = tight_system_limits().max_transaction_size;
            if let Err(err) = v8::decode_system_transaction_with_max_size(&bytes, max_size) {
                assert_no_tool_name(&err);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Typed Ledger 9 decoder property tests
// ---------------------------------------------------------------------------

#[cfg(feature = "ledger-9")]
mod typed_v9 {
    use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    use midnight_decoding::typed::midnight_serialize::tagged_serialize;
    use midnight_decoding::typed::v9;

    use super::*;

    static V9_SYS_SAMPLES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
        use v9::midnight_coin_structure::coin::{Nonce, UserAddress};
        use v9::midnight_ledger::structure::{
            ClaimKind, INITIAL_PARAMETERS, OutputInstructionUnshielded, SystemTransaction,
        };

        let samples = [
            SystemTransaction::OverwriteParameters(INITIAL_PARAMETERS),
            SystemTransaction::DistributeNight(
                ClaimKind::Reward,
                vec![OutputInstructionUnshielded {
                    amount: 50_000,
                    target_address: UserAddress(HashOutput([0x11; 32])),
                    nonce: Nonce(HashOutput([0x22; 32])),
                }],
            ),
            SystemTransaction::DistributeReserve { amount: 1_000_000 },
            SystemTransaction::UnlockToTreasury { amount: 250_000 },
        ];

        samples
            .iter()
            .map(|tx| {
                let mut bytes = Vec::new();
                tagged_serialize(tx, &mut bytes).unwrap();
                bytes
            })
            .collect()
    });

    proptest! {
        #![proptest_config(decoder_config())]

        #[test]
        fn decode_transaction_mutated_v9_fixtures_never_panics(
            fixture_idx in any::<usize>(),
            mutation in fixture_mutation_strategy(),
        ) {
            let fixtures = &*V9_USER_BYTES;
            let mutated = apply_mutation(&fixtures[fixture_idx % fixtures.len()], &mutation);
            if let Err(err) = v9::decode_transaction_with_limits(&mutated, tight_user_limits()) {
                assert_no_tool_name(&err);
            }
        }

        #[test]
        fn decode_transaction_arbitrary_v9_payload_never_panics(
            payload in arbitrary_payload_strategy(),
        ) {
            let bytes = with_prefix(V9_TX_PREFIX, &payload);
            if let Err(err) = v9::decode_transaction_with_limits(&bytes, tight_user_limits()) {
                assert_no_tool_name(&err);
            }
        }

        #[test]
        fn decode_system_transaction_mutated_v9_samples_never_panics(
            sample_idx in any::<usize>(),
            mutation in fixture_mutation_strategy(),
        ) {
            let samples = &*V9_SYS_SAMPLES;
            let mutated = apply_mutation(&samples[sample_idx % samples.len()], &mutation);
            let limits = tight_system_limits();
            if let Err(err) = read_system_transaction_with_limits(&mutated, limits) {
                assert_no_tool_name(&err);
            }
            if let Err(err) =
                v9::decode_system_transaction_with_max_size(&mutated, limits.max_transaction_size)
            {
                assert_no_tool_name(&err);
            }
        }

        #[test]
        fn decode_system_transaction_arbitrary_v9_payload_never_panics(
            payload in arbitrary_payload_strategy(),
        ) {
            let bytes = with_prefix(V9_SYS_PREFIX, &payload);
            let max_size = tight_system_limits().max_transaction_size;
            if let Err(err) = v9::decode_system_transaction_with_max_size(&bytes, max_size) {
                assert_no_tool_name(&err);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. `ViewingKey` property tests
// ---------------------------------------------------------------------------

#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
mod viewing_key {
    use midnight_decoding::{Transaction, ViewingKey, read_transaction};

    use super::*;

    static READ_REAL_USER_TXS: LazyLock<Vec<Transaction>> = LazyLock::new(|| {
        let mut txs = Vec::new();
        #[cfg(feature = "ledger-8")]
        for bytes in &*V8_USER_BYTES {
            txs.push(read_transaction(bytes).unwrap());
        }
        #[cfg(feature = "ledger-9")]
        for bytes in &*V9_USER_BYTES {
            txs.push(read_transaction(bytes).unwrap());
        }
        txs
    });

    /// Generates a 32-byte value strictly smaller than the Jubjub scalar field
    /// modulus `r` (`0x0e7db4ea...`), guaranteeing a valid viewing key.
    fn valid_viewing_key_bytes() -> impl Strategy<Value = [u8; 32]> {
        any::<[u8; 32]>().prop_map(|mut raw| {
            raw[31] &= 0x07;
            raw
        })
    }

    proptest! {
        #![proptest_config(fast_config())]

        #[test]
        fn from_bytes_arbitrary_32_bytes_never_panics(raw in any::<[u8; 32]>()) {
            match ViewingKey::from_bytes(raw) {
                Ok(key) => {
                    assert_eq!(format!("{key:?}"), "ViewingKey(<redacted>)");
                    assert!(ViewingKey::try_from(raw).is_ok());
                }
                Err(err) => {
                    assert_eq!(err, Error::InvalidViewingKey);
                    assert!(!err.is_retryable());
                    assert_no_tool_name(&err);
                }
            }
        }
    }

    proptest! {
        #![proptest_config(decoder_config())]

        #[test]
        fn valid_viewing_keys_never_panic_when_matching_real_fixtures(
            key_bytes in valid_viewing_key_bytes(),
            coin_public_key in any::<[u8; 32]>(),
        ) {
            let key = ViewingKey::from_bytes(key_bytes).unwrap();
            for tx in &*READ_REAL_USER_TXS {
                let unchecked = key.match_transaction_unchecked(tx).unwrap();
                let owned = key.match_transaction_for_owner(tx, coin_public_key).unwrap();
                for coin in &owned {
                    assert!(
                        unchecked.contains(coin),
                        "owner-verified match must be a subset of unchecked matches"
                    );
                }
            }
        }
    }
}
