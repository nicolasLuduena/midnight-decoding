//! Raw Midnight blocks and headers, as the chain stores them in SCALE and as
//! a Substrate JSON-RPC node renders them.
//!
//! A block as the chain stores it is the SCALE encoding of its header, then
//! the number of extrinsics, then each extrinsic. The hash of a block is the
//! BLAKE2b-256 hash of its encoded header.

use parity_scale_codec::{Compact, Decode};
use serde_json::Value;

use super::DecodeError;

/// The kinds of digest log a header can hold, by the byte that starts one.
mod log {
    pub const OTHER: u8 = 0;
    pub const CONSENSUS: u8 = 4;
    pub const SEAL: u8 = 5;
    pub const PRE_RUNTIME: u8 = 6;
    pub const RUNTIME_ENVIRONMENT_UPDATED: u8 = 8;
}

/// The engine id under which a Midnight node writes, in a consensus log of
/// each header, the spec version of the runtime that built the block.
const RUNTIME_VERSION_ENGINE: &[u8; 4] = b"MNSV";

/// A 32-byte block or state hash.
pub type Hash = [u8; 32];

/// A block named by its height and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BlockRef {
    /// Block height (0 for genesis).
    pub height: u64,
    /// BLAKE2b-256 hash of the SCALE-encoded block header.
    pub hash: Hash,
}

impl std::fmt::Display for BlockRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "block {} at height {}",
            hex::encode(self.hash),
            self.height
        )
    }
}

/// A raw Midnight block header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Header {
    /// Hash of the parent block (all zeroes for genesis).
    pub parent_hash: Hash,
    /// The block's height: how many blocks come before it.
    pub number: u64,
    /// Root hash of the state trie after executing this block.
    pub state_root: Hash,
    /// Root hash of the extrinsics trie for this block.
    pub extrinsics_root: Hash,
    /// The digest logs, each one SCALE-encoded.
    pub digest: Vec<Vec<u8>>,
}

impl Header {
    /// Parses a header from the JSON object returned by a Substrate JSON-RPC
    /// node (e.g., `chain_getBlock` or `chain_newHead`).
    ///
    /// Each digest log must be one well-formed SCALE digest item with no
    /// bytes left over, so [`Header::hash`] only ever hashes valid SCALE.
    pub fn from_json(value: &Value) -> Result<Self, DecodeError> {
        let logs = value
            .pointer("/digest/logs")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("a header has no digest logs"))?;

        Ok(Self {
            parent_hash: json_hash(field(value, "parentHash")?)?,
            number: json_number(field(value, "number")?)?,
            state_root: json_hash(field(value, "stateRoot")?)?,
            extrinsics_root: json_hash(field(value, "extrinsicsRoot")?)?,
            digest: logs
                .iter()
                .map(|log| json_scale(log, "a digest log", |input| input.digest_log()))
                .collect::<Result<_, _>>()?,
        })
    }

    /// Encodes the header as the chain stores it in SCALE.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();

        out.extend_from_slice(&self.parent_hash);
        compact(self.number, &mut out);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.extrinsics_root);
        compact(self.digest.len() as u64, &mut out);

        for log in &self.digest {
            out.extend_from_slice(log);
        }

        out
    }

    /// The spec version of the runtime that built the block, as the header
    /// says it: a consensus log of the `MNSV` engine holding the version as a
    /// little-endian `u32`. Returns `None` when the header has no such log.
    pub fn runtime_version(&self) -> Option<u32> {
        self.digest.iter().find_map(|log| {
            let [log::CONSENSUS, engine @ .., length, a, b, c, d] = log.as_slice() else {
                return None;
            };

            // The length is 4 bytes, in compact form.
            (engine == RUNTIME_VERSION_ENGINE && *length == 4 << 2)
                .then(|| u32::from_le_bytes([*a, *b, *c, *d]))
        })
    }

    /// The hash of the block whose state this header's block was built on:
    /// its parent, or the block itself for the genesis block, which has no
    /// parent. That state holds the runtime that built the block.
    pub fn built_on(&self) -> Hash {
        match self.number {
            0 => self.hash(),
            _ => self.parent_hash,
        }
    }

    /// The BLAKE2b-256 hash of this SCALE-encoded header.
    pub fn hash(&self) -> Hash {
        let digest = blake2b_simd::Params::new()
            .hash_length(32)
            .hash(&self.encode());
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_bytes());
        out
    }

    /// The block this header belongs to, by height and hash.
    pub fn block_ref(&self) -> BlockRef {
        BlockRef {
            height: self.number,
            hash: self.hash(),
        }
    }

    /// Whether this header's block is the direct child of `parent`: it names
    /// `parent`'s hash as its parent, and it is one block higher.
    pub fn follows(&self, parent: &BlockRef) -> bool {
        self.parent_hash == parent.hash && parent.height.checked_add(1) == Some(self.number)
    }

    /// Checks that this header's block is the child of `parent`, as
    /// [`Header::follows`] tells, and says why not when it is not.
    pub fn check_follows(&self, parent: &BlockRef) -> Result<(), String> {
        if self.follows(parent) {
            return Ok(());
        }

        Err(format!(
            "{} does not follow {parent}: it names block {} as its parent, one height lower",
            self.block_ref(),
            hex::encode(self.parent_hash),
        ))
    }
}

/// A raw Midnight block: its header and its SCALE-encoded extrinsics.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Block {
    /// Block header.
    pub header: Header,
    /// Each extrinsic SCALE-encoded, with its compact length prefix in front,
    /// as the chain stores it and as `chain_getBlock` returns it.
    pub extrinsics: Vec<Vec<u8>>,
}

impl Block {
    /// Parses a block from the JSON value returned by `chain_getBlock`.
    ///
    /// Each extrinsic must be one compact-length-prefixed byte run whose length
    /// matches the entry exactly, and each digest log is checked as in
    /// [`Header::from_json`], so the parsed block reads back from
    /// [`Block::encode`] through [`Block::decode`].
    pub fn from_json(value: &Value) -> Result<Self, DecodeError> {
        let block = value
            .get("block")
            .ok_or_else(|| malformed("the answer has no block"))?;

        let extrinsics = block
            .get("extrinsics")
            .and_then(Value::as_array)
            .ok_or_else(|| malformed("a block has no extrinsics"))?;

        Ok(Self {
            header: Header::from_json(field(block, "header")?)?,
            extrinsics: extrinsics
                .iter()
                .map(|extrinsic| json_scale(extrinsic, "an extrinsic", |input| input.extrinsic()))
                .collect::<Result<_, _>>()?,
        })
    }

    /// The BLAKE2b-256 hash of this block's header.
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    /// Decodes a block from its SCALE bytes, matching [`Block::encode`].
    ///
    /// Every length and count in the untrusted input is checked against the
    /// remaining bytes before allocating. Fails with
    /// [`DecodeError::TooLarge`] when `bytes` is longer than
    /// [`super::DEFAULT_MAX_BLOCK_SIZE`]; use [`Block::decode_with_max_size`]
    /// to choose the limit.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_with_max_size(bytes, super::DEFAULT_MAX_BLOCK_SIZE)
    }

    /// Like [`Block::decode`], failing with [`DecodeError::TooLarge`] before
    /// decoding anything when `bytes` is longer than `max_size`.
    pub fn decode_with_max_size(bytes: &[u8], max_size: usize) -> Result<Self, DecodeError> {
        super::check_size(bytes, max_size)?;

        let mut input = Input(bytes);

        let header = Header {
            parent_hash: input.hash("the parent hash")?,
            number: input.compact("the block number")?,
            state_root: input.hash("the state root")?,
            extrinsics_root: input.hash("the extrinsics root")?,
            digest: input.list("the digest logs", Input::digest_log)?,
        };

        let extrinsics = input.list("the extrinsics", Input::extrinsic)?;

        if !input.0.is_empty() {
            return Err(malformed(format!(
                "{} bytes are left over after the last extrinsic of a block",
                input.0.len()
            )));
        }

        Ok(Self { header, extrinsics })
    }

    /// Encodes the block as the chain stores it in SCALE.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.encode();

        compact(self.extrinsics.len() as u64, &mut out);

        for extrinsic in &self.extrinsics {
            out.extend_from_slice(extrinsic);
        }

        out
    }
}

/// The bytes of a block not read yet.
///
/// Every length and count comes from the untrusted bytes. None is trusted to
/// size an allocation: an item is taken only once its bytes are present, and a
/// count only bounds a loop that consumes at least one byte per iteration.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn cut_short(what: &str) -> DecodeError {
        malformed(format!("a block ends in the middle of {what}"))
    }

    fn take_byte(&mut self, what: &str) -> Result<u8, DecodeError> {
        let (&first, rest) = self.0.split_first().ok_or_else(|| Self::cut_short(what))?;
        self.0 = rest;
        Ok(first)
    }

    fn take(&mut self, count: usize, what: &str) -> Result<&'a [u8], DecodeError> {
        let Some((taken, rest)) = self.0.split_at_checked(count) else {
            return Err(Self::cut_short(what));
        };
        self.0 = rest;
        Ok(taken)
    }

    fn hash(&mut self, what: &str) -> Result<Hash, DecodeError> {
        let bytes = self.take(32, what)?;
        bytes.try_into().map_err(|_| Self::cut_short(what))
    }

    fn compact(&mut self, what: &str) -> Result<u64, DecodeError> {
        Compact::<u64>::decode(&mut self.0)
            .map(|n| n.0)
            .map_err(|_| Self::cut_short(what))
    }

    /// A length or count, in compact form.
    fn length(&mut self, what: &str) -> Result<usize, DecodeError> {
        let n = self.compact(what)?;

        usize::try_from(n).map_err(|_| malformed(format!("{what} is too long: {n}")))
    }

    /// A list: how many items, then each item, which `item` reads and returns
    /// with its raw bytes. Each item consumes at least one byte, so a count
    /// larger than the remaining bytes ends immediately with an error rather
    /// than pre-allocating or looping.
    fn list(
        &mut self,
        what: &str,
        item: fn(&mut Self) -> Result<(), DecodeError>,
    ) -> Result<Vec<Vec<u8>>, DecodeError> {
        let count = self.length(what)?;
        if count > self.0.len() {
            return Err(Self::cut_short(what));
        }
        let mut items = Vec::new();

        for _ in 0..count {
            let start = self.0;
            item(self)?;

            let taken = start.len().saturating_sub(self.0.len());
            let slice = start.get(..taken).ok_or_else(|| Self::cut_short(what))?;
            items.push(slice.to_vec());
        }

        Ok(items)
    }

    /// A run of bytes with its compact length in front.
    fn bytes(&mut self, what: &str) -> Result<(), DecodeError> {
        let length = self.length(what)?;
        self.take(length, what)?;

        Ok(())
    }

    fn digest_log(&mut self) -> Result<(), DecodeError> {
        const WHAT: &str = "a digest log";

        match self.take_byte(WHAT)? {
            log::OTHER => self.bytes(WHAT),
            log::CONSENSUS | log::SEAL | log::PRE_RUNTIME => {
                // The engine id, then its data.
                self.take(4, WHAT)?;
                self.bytes(WHAT)
            }
            log::RUNTIME_ENVIRONMENT_UPDATED => Ok(()),
            other => Err(malformed(format!(
                "a block header holds a digest log of unknown kind {other}"
            ))),
        }
    }

    fn extrinsic(&mut self) -> Result<(), DecodeError> {
        self.bytes("an extrinsic")
    }
}

/// Parses a 32-byte hash written in hex, with or without a `0x` prefix.
///
/// Returns `None` when the text is not valid hex or does not decode to 32
/// bytes.
pub fn parse_hash(text: &str) -> Option<Hash> {
    let hex_str = text.strip_prefix("0x").unwrap_or(text);

    hex::decode(hex_str).ok()?.try_into().ok()
}

/// Formats a 32-byte hash as `0x`-prefixed lowercase hex, as Substrate JSON-RPC
/// expects.
pub fn hex_hash(hash: &Hash) -> String {
    format!("0x{}", hex::encode(hash))
}

fn malformed(message: impl Into<String>) -> DecodeError {
    DecodeError::Malformed(message.into())
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, DecodeError> {
    value
        .get(name)
        .ok_or_else(|| malformed(format!("a header has no `{name}`")))
}

fn json_bytes(value: &Value) -> Result<Vec<u8>, DecodeError> {
    let text = value
        .as_str()
        .ok_or_else(|| malformed(format!("expected hex, got {value}")))?;

    hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|error| malformed(format!("invalid hex: {error}")))
}

/// Parses one SCALE item from a JSON hex string: `item` must read the bytes
/// exactly, with none left over, so that a block parsed from JSON encodes to
/// SCALE that [`Block::decode`] reads back.
fn json_scale(
    value: &Value,
    what: &str,
    item: impl for<'a> Fn(&mut Input<'a>) -> Result<(), DecodeError>,
) -> Result<Vec<u8>, DecodeError> {
    let bytes = json_bytes(value)?;
    let mut input = Input(&bytes);
    item(&mut input)?;

    if !input.0.is_empty() {
        return Err(malformed(format!(
            "{} bytes are left over after {what}",
            input.0.len()
        )));
    }

    Ok(bytes)
}

/// Parses a 32-byte hash from a JSON value.
pub fn json_hash(value: &Value) -> Result<Hash, DecodeError> {
    value
        .as_str()
        .and_then(parse_hash)
        .ok_or_else(|| malformed(format!("expected a hash, 32 bytes in hex, got {value}")))
}

/// Parses a block number from a JSON hex string or unsigned integer.
fn json_number(value: &Value) -> Result<u64, DecodeError> {
    match value {
        Value::String(text) => u64::from_str_radix(text.strip_prefix("0x").unwrap_or(text), 16)
            .map_err(|error| malformed(format!("invalid block number {text}: {error}"))),
        other => other
            .as_u64()
            .ok_or_else(|| malformed(format!("invalid block number {other}"))),
    }
}

/// SCALE's compact encoding of an unsigned number.
fn compact(n: u64, out: &mut Vec<u8>) {
    match n {
        0..=0x3f => out.push((n as u8) << 2),
        0x40..=0x3fff => out.extend_from_slice(&(((n as u16) << 2) | 0b01).to_le_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(((n as u32) << 2) | 0b10).to_le_bytes()),
        _ => {
            let bytes = n.to_le_bytes();
            let len = 8usize.saturating_sub(n.leading_zeros() as usize / 8);
            out.push((((len.saturating_sub(4)) as u8) << 2) | 0b11);
            out.extend(bytes.into_iter().take(len));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compacted(n: u64) -> Vec<u8> {
        let mut out = vec![];
        compact(n, &mut out);
        out
    }

    #[test]
    fn compact_numbers_match_the_scale_examples() {
        assert_eq!(compacted(0), [0x00]);
        assert_eq!(compacted(1), [0x04]);
        assert_eq!(compacted(42), [0xa8]);
        assert_eq!(compacted(69), [0x15, 0x01]);
        assert_eq!(compacted(65535), [0xfe, 0xff, 0x03, 0x00]);
        assert_eq!(
            compacted(100_000_000_000_000),
            [0x0b, 0x00, 0x40, 0x7a, 0x10, 0xf3, 0x5a]
        );
    }

    #[test]
    fn hashes_are_read_from_hex_with_or_without_0x() {
        let hex_str = "643c732bf76f363ea2268357de53f36e547d08c8ee775f6ae30c9551e47c42d6";
        let hash: Hash = hex::decode(hex_str).unwrap().try_into().unwrap();

        assert_eq!(parse_hash(hex_str), Some(hash));
        assert_eq!(parse_hash(&format!("0x{hex_str}")), Some(hash));

        assert_eq!(parse_hash("abcd"), None, "too short");
        assert_eq!(parse_hash(&"zz".repeat(32)), None, "not hex");
        assert_eq!(parse_hash(&format!("0x0x{hex_str}")), None, "0x twice");
    }

    fn small_block() -> Block {
        Block {
            header: Header {
                parent_hash: [0x11; 32],
                number: 7,
                state_root: [0x22; 32],
                extrinsics_root: [0x33; 32],
                // A consensus log of the `MNSV` engine: runtime version 2001100.
                digest: vec![hex::decode("044d4e535610cc881e00").unwrap()],
            },
            // Length 3, then 3 bytes.
            extrinsics: vec![vec![0x0c, 0x04, 0x01, 0x02]],
        }
    }

    #[test]
    fn a_block_reads_back_from_its_bytes() {
        let block = small_block();

        assert_eq!(Block::decode(&block.encode()).unwrap(), block);
    }

    #[test]
    fn the_runtime_version_is_read_from_the_mnsv_digest() {
        assert_eq!(small_block().header.runtime_version(), Some(2001100));

        let mut header = small_block().header;
        header.digest = vec![hex::decode("066175726120bc72d31100000000").unwrap()];
        assert_eq!(header.runtime_version(), None, "an Aura digest");

        header.digest = vec![];
        assert_eq!(header.runtime_version(), None, "no digest");
    }

    #[test]
    fn a_block_cut_short_is_an_error() {
        let bytes = small_block().encode();

        for end in 0..bytes.len() {
            assert!(Block::decode(&bytes[..end]).is_err(), "cut at {end}");
        }
    }

    #[test]
    fn bytes_after_the_last_extrinsic_are_an_error() {
        let mut bytes = small_block().encode();
        bytes.push(0);

        let error = Block::decode(&bytes).unwrap_err();

        assert!(error.to_string().contains("left over"), "{error}");
    }

    #[test]
    fn a_huge_extrinsic_count_is_an_error_not_an_allocation() {
        let mut bytes = small_block().header.encode();
        // u32::MAX extrinsics, in compact form, and no extrinsic.
        bytes.extend([0x03, 0xff, 0xff, 0xff, 0xff]);

        assert!(Block::decode(&bytes).is_err());
    }

    #[test]
    fn a_huge_extrinsic_length_is_an_error_not_an_allocation() {
        let mut bytes = small_block().header.encode();
        // One extrinsic, u32::MAX bytes long, of which there are 2.
        bytes.extend([0x04, 0x03, 0xff, 0xff, 0xff, 0xff, 0x01, 0x02]);

        assert!(Block::decode(&bytes).is_err());
    }

    #[test]
    fn an_unknown_kind_of_digest_log_is_an_error() {
        let mut block = small_block();
        block.header.digest = vec![vec![0x07, 0x00]];

        let error = Block::decode(&block.encode()).unwrap_err();

        assert!(error.to_string().contains("digest"), "{error}");
    }

    #[test]
    fn numbers_are_read_from_hex_text() {
        assert_eq!(json_number(&Value::from("0x3392bb")).unwrap(), 3_379_899);
        assert_eq!(json_number(&Value::from(7)).unwrap(), 7);
        assert!(json_number(&Value::from("0xzz")).is_err());
    }
}

#[cfg(test)]
mod hex_prefix_tests {
    use serde_json::json;

    use super::*;

    fn header_json(number: &str, log: &str) -> Value {
        let hash = format!("0x{}", "00".repeat(32));
        json!({
            "parentHash": hash,
            "number": number,
            "stateRoot": hash,
            "extrinsicsRoot": hash,
            "digest": { "logs": [log] },
        })
    }

    #[test]
    fn a_header_with_one_0x_prefix_reads() {
        let header = Header::from_json(&header_json("0x10", "0x0000")).unwrap();

        assert_eq!(header.number, 16);
        assert_eq!(header.digest, vec![vec![0x00, 0x00]]);
    }

    #[test]
    fn a_block_number_prefixed_0x_twice_is_malformed() {
        let error = Header::from_json(&header_json("0x0x10", "0x0000")).unwrap_err();

        assert!(matches!(error, DecodeError::Malformed(_)), "{error:?}");
    }

    #[test]
    fn a_digest_log_or_extrinsic_prefixed_0x_twice_is_malformed() {
        let error = Header::from_json(&header_json("0x10", "0x0x0000")).unwrap_err();
        assert!(matches!(error, DecodeError::Malformed(_)), "{error:?}");

        let block = json!({
            "block": {
                "header": header_json("0x10", "0x0000"),
                "extrinsics": ["0x0x0400"],
            }
        });
        let error = Block::from_json(&block).unwrap_err();
        assert!(matches!(error, DecodeError::Malformed(_)), "{error:?}");
    }
}
