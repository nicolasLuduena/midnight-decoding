//! Shared helpers for Bech32m and `ViewingKey::from_hex` integration tests.
//!
//! Includes a self-contained parser for `tests/fixtures/midnight_bech32m_addresses.json`,
//! an independent BIP-173/BIP-350 reference encoder for constructing adversarial
//! test inputs (Bech32 v1 checksums, wrong payload lengths, non-canonical ESK
//! compact encodings, etc.), and SCALE compact-bigint helpers matching
//! `midnight-serialize::ScaleBigInt`.

#![allow(dead_code)]

/// Exact Jubjub scalar field modulus `r` in little-endian byte order:
/// `0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7`.
pub const JUBJUB_MODULUS_LE: [u8; 32] = [
    0xb7, 0x2c, 0xf7, 0xd6, 0x5e, 0x0e, 0x97, 0xd0, 0x82, 0x10, 0xc8, 0xcc, 0x93, 0x20, 0x68, 0xa6,
    0x00, 0x3b, 0x34, 0x01, 0x01, 0x3b, 0x67, 0x06, 0xa9, 0xaf, 0x33, 0x65, 0xea, 0xb4, 0x7d, 0x0e,
];

/// BIP-173 (Bech32) checksum constant.
pub const BECH32_CONST: u32 = 1;

/// BIP-350 (Bech32m) checksum constant.
pub const BECH32M_CONST: u32 = 0x2bc8_30a3;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Custom network identifiers that must be rejected for Midnight Bech32m HRPs.
pub const INVALID_CUSTOM_NETWORK_IDS: &[&str] = &[
    "",
    "_",
    "dev_net",
    "my_private_net",
    "café",
    "dev-π",
    "net🚀",
    "dev net",
    " devnet",
    "devnet ",
    "devnet\n",
    "dev.net",
    "dev/net",
    "dev:net",
    "dev\0net",
    "mainnet",
    "DEVNET",
    "Preprod",
];

/// Returns `true` iff the 256-bit little-endian integer `le` is strictly less
/// than [`JUBJUB_MODULUS_LE`].
pub fn is_valid_jubjub_scalar(le: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        match le[i].cmp(&JUBJUB_MODULUS_LE[i]) {
            std::cmp::Ordering::Less => return true,
            std::cmp::Ordering::Greater => return false,
            std::cmp::Ordering::Equal => {}
        }
    }
    false
}

/// Returns the largest valid Jubjub scalar (`r - 1`) in little-endian byte order.
pub fn max_valid_jubjub_scalar() -> [u8; 32] {
    let mut scalar = JUBJUB_MODULUS_LE;
    scalar[0] -= 1;
    scalar
}

/// A hex/Bech32m pair from `tests/fixtures/midnight_bech32m_addresses.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedField {
    pub hex: String,
    pub bech32m: String,
}

/// One test vector entry from `tests/fixtures/midnight_bech32m_addresses.json`.
///
/// Provenance: copied verbatim from `github.com/midnightntwrk/midnight-wallet`
/// at commit `38c7ac3e60c4f2db3aae8961ef08e4624eb08ec2`, path
/// `packages/spec-reference/test-vectors/addresses.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressVector {
    pub network_id: Option<String>,
    pub unshielded_address: Option<EncodedField>,
    pub shielded_address: Option<EncodedField>,
    pub dust_address: Option<EncodedField>,
    pub shielded_esk: Option<EncodedField>,
    pub shielded_cpk: Option<EncodedField>,
}

/// Loads all 100 official Midnight Bech32m address/key vectors from the
/// vendored fixture without requiring `serde_json`.
pub fn load_official_vectors() -> Vec<AddressVector> {
    let raw = include_str!("../fixtures/midnight_bech32m_addresses.json");
    let mut parser = JsonParser::new(raw);
    let vectors = parser.parse_vector_array();
    parser.skip_ws();
    assert!(
        parser.is_eof(),
        "unexpected trailing bytes in midnight_bech32m_addresses.json"
    );
    assert_eq!(vectors.len(), 100, "expected 100 official vector entries");
    vectors
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) {
        self.skip_ws();
        let actual = self
            .peek()
            .unwrap_or_else(|| panic!("unexpected EOF expecting {:?}", expected as char));
        assert_eq!(
            actual, expected,
            "expected {:?} at byte {}, found {:?}",
            expected as char, self.pos, actual as char
        );
        self.pos += 1;
    }

    fn parse_string(&mut self) -> String {
        self.expect_byte(b'"');
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'"' {
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .expect("fixture JSON must be valid UTF-8")
                    .to_string();
                self.pos += 1;
                return s;
            }
            assert_ne!(b, b'\\', "unexpected escape sequence in fixture JSON");
            self.pos += 1;
        }
        panic!("unterminated JSON string starting at byte {start}");
    }

    fn parse_opt_string(&mut self) -> Option<String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                assert_eq!(
                    self.bytes.get(self.pos..self.pos + 4),
                    Some(&b"null"[..]),
                    "expected `null` at byte {}",
                    self.pos
                );
                self.pos += 4;
                None
            }
            Some(b'"') => Some(self.parse_string()),
            other => panic!(
                "expected string or null at byte {}, found {other:?}",
                self.pos
            ),
        }
    }

    fn parse_encoded_field(&mut self) -> Option<EncodedField> {
        self.expect_byte(b'{');
        let mut hex = None;
        let mut bech32m = None;

        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_string();
            self.expect_byte(b':');
            let val = self.parse_opt_string();
            match key.as_str() {
                "hex" => hex = val,
                "bech32m" => bech32m = val,
                other => panic!("unexpected field `{other}` in encoded pair"),
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else {
                self.expect_byte(b'}');
                break;
            }
        }

        match (hex, bech32m) {
            (Some(hex), Some(bech32m)) => Some(EncodedField { hex, bech32m }),
            (None, None) => None,
            (hex, bech32m) => {
                panic!("mismatched nullability in fixture pair: {hex:?} / {bech32m:?}")
            }
        }
    }

    fn parse_vector_object(&mut self) -> AddressVector {
        self.expect_byte(b'{');
        let mut network_id = None;
        let mut unshielded_address = None;
        let mut shielded_address = None;
        let mut dust_address = None;
        let mut shielded_esk = None;
        let mut shielded_cpk = None;

        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_string();
            self.expect_byte(b':');
            match key.as_str() {
                "seed" => {
                    let _ = self.parse_opt_string();
                }
                "networkId" => network_id = self.parse_opt_string(),
                "unshieldedAddress" => unshielded_address = self.parse_encoded_field(),
                "ecdsaAddress" => {
                    let _ = self.parse_encoded_field();
                }
                "shieldedAddress" => shielded_address = self.parse_encoded_field(),
                "dustAddress" => dust_address = self.parse_encoded_field(),
                "shieldedESK" => shielded_esk = self.parse_encoded_field(),
                "shieldedCPK" => shielded_cpk = self.parse_encoded_field(),
                other => panic!("unexpected top-level field `{other}` in fixture object"),
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else {
                self.expect_byte(b'}');
                break;
            }
        }

        AddressVector {
            network_id,
            unshielded_address,
            shielded_address,
            dust_address,
            shielded_esk,
            shielded_cpk,
        }
    }

    fn parse_vector_array(&mut self) -> Vec<AddressVector> {
        self.expect_byte(b'[');
        let mut out = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            out.push(self.parse_vector_object());
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else {
                self.expect_byte(b']');
                break;
            }
        }
        out
    }
}

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

fn to_base32(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((payload.len() * 8).div_ceil(5));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in payload {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

/// Encodes `(hrp, payload)` with an arbitrary BIP-173/BIP-350 checksum
/// constant (no 90-char cap).
pub fn encode_bech32_raw(hrp: &str, payload: &[u8], checksum_const: u32) -> String {
    let data = to_base32(payload);
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let pm = polymod(&values) ^ checksum_const;

    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(BECH32_CHARSET[usize::from(d)] as char);
    }
    for i in 0..6 {
        let idx = ((pm >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    out
}

/// Independent BIP-350 (Bech32m) reference encoder (no 90-char cap).
pub fn encode_bech32m(hrp: &str, payload: &[u8]) -> String {
    encode_bech32_raw(hrp, payload, BECH32M_CONST)
}

/// Independent BIP-173 (Bech32 v1) reference encoder for testing rejection of
/// non-Bech32m checksums.
pub fn encode_bech32_v1(hrp: &str, payload: &[u8]) -> String {
    encode_bech32_raw(hrp, payload, BECH32_CONST)
}

/// Corrupts the final checksum character of a Bech32/Bech32m string to a
/// different valid Bech32 character.
pub fn corrupt_checksum(encoded: &str) -> String {
    let mut bytes = encoded.as_bytes().to_vec();
    let last = bytes.last_mut().expect("non-empty bech32 string");
    *last = if *last == b'q' { b'p' } else { b'q' };
    String::from_utf8(bytes).unwrap()
}

/// Produces a mixed-case version of a lowercase Bech32m string by uppercasing
/// the first ASCII letter.
pub fn make_mixed_case(encoded: &str) -> String {
    let mut chars: Vec<char> = encoded.chars().collect();
    for ch in &mut chars {
        if ch.is_ascii_lowercase() {
            *ch = ch.to_ascii_uppercase();
            break;
        }
    }
    chars.into_iter().collect()
}

/// Canonical SCALE compact-bigint encoding of a 256-bit little-endian integer,
/// matching `midnight-serialize::ScaleBigInt`.
pub fn encode_scale_compact_u256(le: &[u8; 32]) -> Vec<u8> {
    let trailing_zeros = le.iter().rev().take_while(|&&b| b == 0).count();
    let occupied = 32 - trailing_zeros;
    let can_squeeze = le[occupied.saturating_sub(1)] < 64;

    let top2 = |b: u8| (b & 0b1100_0000) >> 6;
    let bot6 = |b: u8| (b & 0b0011_1111) << 2;

    match (occupied, can_squeeze) {
        (0, _) | (1, true) => vec![bot6(le[0])],
        (1, false) | (2, true) => vec![bot6(le[0]) | 0b01, top2(le[0]) | bot6(le[1])],
        (2, false) | (3, _) | (4, true) => vec![
            bot6(le[0]) | 0b10,
            top2(le[0]) | bot6(le[1]),
            top2(le[1]) | bot6(le[2]),
            top2(le[2]) | bot6(le[3]),
        ],
        (n, _) => {
            let mut out = Vec::with_capacity(n + 1);
            out.push((((n - 4) as u8) << 2) | 0b11);
            out.extend_from_slice(&le[..n]);
            out
        }
    }
}

/// Decodes a canonical SCALE compact-bigint payload (up to 33 bytes) into a
/// 32-byte little-endian scalar representation.
pub fn decode_scale_compact_u256(bytes: &[u8]) -> [u8; 32] {
    assert!(!bytes.is_empty(), "empty SCALE compact payload");
    let first = bytes[0];
    let top6 = |b: u8| (b & 0b1111_1100) >> 2;
    let bot2 = |b: u8| (b & 0b0000_0011) << 6;
    let mut out = [0u8; 32];

    match first & 0b11 {
        0b00 => {
            assert_eq!(bytes.len(), 1, "unexpected trailing bytes in 1-byte mode");
            out[0] = top6(first);
        }
        0b01 => {
            assert_eq!(bytes.len(), 2, "invalid length for 2-byte mode");
            assert_ne!(bytes[1], 0, "non-canonical 2-byte mode");
            out[0] = top6(first) | bot2(bytes[1]);
            out[1] = top6(bytes[1]);
        }
        0b10 => {
            assert_eq!(bytes.len(), 4, "invalid length for 4-byte mode");
            assert!(bytes[2] != 0 || bytes[3] != 0, "non-canonical 4-byte mode");
            out[0] = top6(first) | bot2(bytes[1]);
            out[1] = top6(bytes[1]) | bot2(bytes[2]);
            out[2] = top6(bytes[2]) | bot2(bytes[3]);
            out[3] = top6(bytes[3]);
        }
        0b11 => {
            let n = usize::from(top6(first)) + 4;
            assert!(n <= 32, "SCALE compact bigint exceeds 32 bytes: {n}");
            assert_eq!(bytes.len(), n + 1, "mismatched SCALE compact bigint length");
            out[..n].copy_from_slice(&bytes[1..]);
            assert_ne!(out[n - 1], 0, "non-canonical trailing zero in bigint mode");
            assert!(!(n == 4 && out[3] < 64), "non-canonical 4-byte bigint mode");
        }
        _ => unreachable!(),
    }

    out
}
