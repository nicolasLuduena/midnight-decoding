//! Shared helpers for integration tests.

#![allow(dead_code)]

use midnight_decoding::Error;

/// Asserts that an error message never names a consuming tool such as Oura.
pub fn assert_no_tool_name(err: &Error) {
    let msg = err.to_string().to_lowercase();
    assert!(!msg.contains("oura"), "error message named Oura: {err}");
}

/// Serialization tags and wire prefixes known to this crate.
pub const V8_TX_TAG: &str = "transaction[v9](signature[v1],proof,pedersen-schnorr[v1])";
pub const V9_TX_TAG: &str = "transaction[v12](signature[v2],proof,pedersen-schnorr[v1])";
pub const V8_SYS_TAG: &str = "system-transaction[v6]";
pub const V9_SYS_TAG: &str = "system-transaction[v9]";

pub const V8_TX_PREFIX: &[u8] =
    b"midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):";
pub const V9_TX_PREFIX: &[u8] =
    b"midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):";
pub const V8_SYS_PREFIX: &[u8] = b"midnight:system-transaction[v6]:";
pub const V9_SYS_PREFIX: &[u8] = b"midnight:system-transaction[v9]:";

/// A real hex-encoded fixture under `tests/fixtures/`.
#[derive(Debug, Clone, Copy)]
pub struct NamedFixture {
    pub file_name: &'static str,
    pub hex: &'static str,
}

/// Real Ledger 8 user transaction fixtures under `tests/fixtures/`.
pub const V8_USER_FIXTURES: &[NamedFixture] = &[
    NamedFixture {
        file_name: "preprod_transaction_ledger_8.hex",
        hex: include_str!("../fixtures/preprod_transaction_ledger_8.hex"),
    },
    NamedFixture {
        file_name: "devnet_claim_rewards_ledger_8.hex",
        hex: include_str!("../fixtures/devnet_claim_rewards_ledger_8.hex"),
    },
    NamedFixture {
        file_name: "devnet_unshielded_transfer_ledger_8.hex",
        hex: include_str!("../fixtures/devnet_unshielded_transfer_ledger_8.hex"),
    },
    NamedFixture {
        file_name: "preprod_shielded_offer_ledger_8.hex",
        hex: include_str!("../fixtures/preprod_shielded_offer_ledger_8.hex"),
    },
    NamedFixture {
        file_name: "devnet_dust_registrations_ledger_8.hex",
        hex: include_str!("../fixtures/devnet_dust_registrations_ledger_8.hex"),
    },
];

/// Real Ledger 9 user transaction fixtures under `tests/fixtures/`.
pub const V9_USER_FIXTURES: &[NamedFixture] = &[
    NamedFixture {
        file_name: "preprod_transaction_ledger_9.hex",
        hex: include_str!("../fixtures/preprod_transaction_ledger_9.hex"),
    },
    NamedFixture {
        file_name: "preprod_fallible_call_multi_dust_ledger_9.hex",
        hex: include_str!("../fixtures/preprod_fallible_call_multi_dust_ledger_9.hex"),
    },
];

/// Real Ledger 8 system transaction fixtures under `tests/fixtures/`.
pub const V8_SYSTEM_FIXTURES: &[NamedFixture] = &[
    NamedFixture {
        file_name: "devnet_system_distribute_reserve_ledger_8.hex",
        hex: include_str!("../fixtures/devnet_system_distribute_reserve_ledger_8.hex"),
    },
    NamedFixture {
        file_name: "devnet_system_distribute_night_ledger_8.hex",
        hex: include_str!("../fixtures/devnet_system_distribute_night_ledger_8.hex"),
    },
    NamedFixture {
        file_name: "devnet_system_overwrite_parameters_ledger_8.hex",
        hex: include_str!("../fixtures/devnet_system_overwrite_parameters_ledger_8.hex"),
    },
    NamedFixture {
        file_name: "devnet_system_cnight_dust_update_ledger_8.hex",
        hex: include_str!("../fixtures/devnet_system_cnight_dust_update_ledger_8.hex"),
    },
];

/// Real Ledger 9 system transaction fixtures under `tests/fixtures/`.
pub const V9_SYSTEM_FIXTURES: &[NamedFixture] = &[];

/// Substrate runtime metadata fixtures under `tests/fixtures/` (SCALE-encoded
/// `state_getMetadata` payloads, not Midnight transactions).
pub const RUNTIME_METADATA_FIXTURES: &[NamedFixture] = &[NamedFixture {
    file_name: "preprod_metadata.hex",
    hex: include_str!("../fixtures/preprod_metadata.hex"),
}];

/// Decodes a trimmed hexadecimal string (with optional `0x` prefix) into bytes.
pub fn unhex(text: &str) -> Vec<u8> {
    let trimmed = text.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped).unwrap()
}

/// Raw bytes of the real Ledger 8 preprod transaction fixture.
pub fn preprod_ledger_8_transaction() -> Vec<u8> {
    unhex(include_str!("../fixtures/preprod_transaction_ledger_8.hex"))
}

/// Raw bytes of the real Ledger 9 preprod transaction fixture.
pub fn preprod_ledger_9_transaction() -> Vec<u8> {
    unhex(include_str!("../fixtures/preprod_transaction_ledger_9.hex"))
}
