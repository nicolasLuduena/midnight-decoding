//! Network-aware Midnight Bech32m address encoding (the opt-in `bech32`
//! feature).
//!
//! Midnight encodes addresses and keys as [Bech32m] strings whose
//! human-readable part is `mn_<type>` on Mainnet and `mn_<type>_<network>` on
//! every other network (the Midnight wallet specification, "Address format").
//! Unlike BIP-173, no 90-character limit applies: each credential type fixes
//! the length of its own payload instead.
//!
//! [Bech32m]: https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki

use ::bech32::primitives::decode::CheckedHrpstring;
use ::bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
use ::bech32::{Bech32m, Checksum, Hrp};

use crate::Error;

/// The constant first segment of every Midnight human-readable part.
const PREFIX: &str = "mn";

/// Credential type of an unshielded payment address.
const UNSHIELDED_ADDRESS_TYPE: &str = "addr";

/// Credential type of a shielded payment address.
const SHIELDED_ADDRESS_TYPE: &str = "shield-addr";

/// Longest human-readable part Bech32m allows (BIP-173).
const MAX_HRP_LENGTH: usize = 83;

/// A Midnight network, which selects the network segment of a Bech32m
/// human-readable part.
///
/// Mainnet has no network segment (`mn_addr1…`); every other network appends
/// its identifier (`mn_addr_preprod1…`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Network {
    /// Midnight Mainnet, encoded without a network segment.
    Mainnet,
    /// The Preprod test network, network identifier `preprod`.
    Preprod,
    /// The Preview test network, network identifier `preview`.
    Preview,
    /// Any other network, by its network identifier (such as `devnet` or
    /// `undeployed`).
    ///
    /// The identifier must be non-empty and use only lowercase ASCII letters,
    /// digits, and hyphens. `mainnet` is not a valid custom identifier, since
    /// Mainnet omits its network segment; use [`Network::Mainnet`]. Encoding
    /// or decoding with an invalid identifier returns an error.
    Custom(String),
}

impl Network {
    /// Returns the network identifier written in the human-readable part, or
    /// `None` for [`Network::Mainnet`], which has no network segment.
    ///
    /// The identifier of [`Network::Custom`] is returned as given, whether or
    /// not it is valid.
    ///
    /// # Examples
    ///
    /// ```
    /// use midnight_decoding::Network;
    ///
    /// assert_eq!(Network::Mainnet.as_str(), None);
    /// assert_eq!(Network::Preprod.as_str(), Some("preprod"));
    /// assert_eq!(Network::Custom("devnet".into()).as_str(), Some("devnet"));
    /// ```
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Mainnet => None,
            Self::Preprod => Some("preprod"),
            Self::Preview => Some("preview"),
            Self::Custom(id) => Some(id),
        }
    }
}

/// A Midnight unshielded payment address: 32 bytes, Bech32m credential type
/// `addr` (`mn_addr1…` on Mainnet, `mn_addr_<network>1…` elsewhere).
///
/// # Examples
///
/// ```
/// use midnight_decoding::{Network, UnshieldedAddress};
///
/// let address = UnshieldedAddress::from_bytes([7; 32]);
/// let encoded = address.to_bech32m(&Network::Preprod)?;
/// assert!(encoded.starts_with("mn_addr_preprod1"));
/// assert_eq!(UnshieldedAddress::from_bech32m(&encoded, &Network::Preprod)?, address);
/// # Ok::<(), midnight_decoding::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnshieldedAddress(pub [u8; 32]);

impl UnshieldedAddress {
    /// Wraps the 32 address bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the 32 address bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the address as a lowercase Midnight Bech32m string for
    /// `network`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidBech32`] if `network` is a
    /// [`Network::Custom`] with an invalid identifier or one too long for a
    /// Bech32m human-readable part.
    pub fn to_bech32m(&self, network: &Network) -> Result<String, Error> {
        let hrp = hrp(UNSHIELDED_ADDRESS_TYPE, network)?;
        encode(hrp, &self.0)
    }

    /// Decodes a Midnight Bech32m unshielded address for `network`.
    ///
    /// Accepts an all-lowercase or all-uppercase string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidBech32`] if `encoded` is not valid Bech32m,
    /// its human-readable part is not `mn_addr` for `network`, its payload is
    /// not exactly 32 bytes, or `network` has an invalid custom identifier.
    pub fn from_bech32m(encoded: &str, network: &Network) -> Result<Self, Error> {
        let checked = decode(encoded, UNSHIELDED_ADDRESS_TYPE, network)?;
        let mut bytes = [0u8; 32];
        fill_exact(&checked, &mut bytes)?;
        Ok(Self(bytes))
    }
}

/// A Midnight shielded payment address: the 32-byte coin public key followed
/// by the 32-byte encryption public key, Bech32m credential type
/// `shield-addr` (`mn_shield-addr1…` on Mainnet,
/// `mn_shield-addr_<network>1…` elsewhere).
///
/// Decoding checks the Bech32m framing and payload length only; it does not
/// check that the encryption public key is a valid curve point.
///
/// # Examples
///
/// ```
/// use midnight_decoding::{Network, ShieldedAddress};
///
/// let address = ShieldedAddress {
///     coin_public_key: [1; 32],
///     encryption_public_key: [2; 32],
/// };
/// let encoded = address.to_bech32m(&Network::Mainnet)?;
/// assert!(encoded.starts_with("mn_shield-addr1"));
/// assert_eq!(ShieldedAddress::from_bech32m(&encoded, &Network::Mainnet)?, address);
/// # Ok::<(), midnight_decoding::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShieldedAddress {
    /// The 32-byte Zswap coin public key.
    pub coin_public_key: [u8; 32],
    /// The 32-byte encryption public key.
    pub encryption_public_key: [u8; 32],
}

impl ShieldedAddress {
    /// Splits 64 address bytes into the coin public key (first 32 bytes) and
    /// the encryption public key (last 32 bytes).
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        let mut address = Self {
            coin_public_key: [0; 32],
            encryption_public_key: [0; 32],
        };
        let (coin, encryption) = bytes.split_at(32);
        address
            .coin_public_key
            .iter_mut()
            .zip(coin)
            .for_each(|(d, s)| *d = *s);
        address
            .encryption_public_key
            .iter_mut()
            .zip(encryption)
            .for_each(|(d, s)| *d = *s);
        address
    }

    /// Returns the 64 address bytes: the coin public key followed by the
    /// encryption public key.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes
            .iter_mut()
            .zip(
                self.coin_public_key
                    .iter()
                    .chain(&self.encryption_public_key),
            )
            .for_each(|(d, s)| *d = *s);
        bytes
    }

    /// Encodes the address as a lowercase Midnight Bech32m string for
    /// `network`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidBech32`] if `network` is a
    /// [`Network::Custom`] with an invalid identifier or one too long for a
    /// Bech32m human-readable part.
    pub fn to_bech32m(&self, network: &Network) -> Result<String, Error> {
        let hrp = hrp(SHIELDED_ADDRESS_TYPE, network)?;
        encode(hrp, &self.to_bytes())
    }

    /// Decodes a Midnight Bech32m shielded address for `network`.
    ///
    /// Accepts an all-lowercase or all-uppercase string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidBech32`] if `encoded` is not valid Bech32m,
    /// its human-readable part is not `mn_shield-addr` for `network`, its
    /// payload is not exactly 64 bytes, or `network` has an invalid custom
    /// identifier.
    pub fn from_bech32m(encoded: &str, network: &Network) -> Result<Self, Error> {
        let checked = decode(encoded, SHIELDED_ADDRESS_TYPE, network)?;
        let mut bytes = [0u8; 64];
        fill_exact(&checked, &mut bytes)?;
        Ok(Self::from_bytes(bytes))
    }
}

fn invalid(message: &str) -> Error {
    Error::InvalidBech32(message.to_owned())
}

/// Checks a custom network identifier: non-empty, lowercase ASCII letters,
/// digits, and hyphens, and not `mainnet`.
fn validate_network_id(id: &str) -> Result<(), Error> {
    if id.is_empty() {
        return Err(invalid("the custom network identifier is empty"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(invalid(
            "a custom network identifier may contain only lowercase ASCII letters, digits, and hyphens",
        ));
    }
    if id == "mainnet" {
        return Err(invalid(
            "`mainnet` is not a custom network identifier: Mainnet has no network segment",
        ));
    }
    Ok(())
}

/// Builds the human-readable part `mn_<kind>[_<network>]`.
pub(crate) fn hrp(kind: &str, network: &Network) -> Result<Hrp, Error> {
    let text = match network {
        Network::Mainnet => format!("{PREFIX}_{kind}"),
        Network::Preprod => format!("{PREFIX}_{kind}_preprod"),
        Network::Preview => format!("{PREFIX}_{kind}_preview"),
        Network::Custom(id) => {
            // Refuse an identifier that cannot fit the human-readable part
            // `mn_<kind>_<id>` before scanning or copying it.
            let max_id_length = MAX_HRP_LENGTH.saturating_sub(PREFIX.len() + kind.len() + 2);
            if id.len() > max_id_length {
                return Err(invalid(
                    "the network identifier is too long for a Bech32m human-readable part",
                ));
            }
            validate_network_id(id)?;
            format!("{PREFIX}_{kind}_{id}")
        }
    };
    Hrp::parse(&text).map_err(|_| invalid("not a valid Bech32m human-readable part"))
}

/// Encodes `data` as lowercase Bech32m under `hrp`, streaming characters
/// into a string allocated once at its final length, so no intermediate
/// buffer (such as the stack array `bech32::encode_lower_to_fmt` uses) holds
/// a copy of a secret payload.
pub(crate) fn encode(hrp: Hrp, data: &[u8]) -> Result<String, Error> {
    let length = ::bech32::encoded_length::<Bech32m>(hrp, data)
        .map_err(|_| invalid("the encoded string would exceed the Bech32m length limit"))?;
    let mut out = String::with_capacity(length);
    out.extend(
        data.iter()
            .copied()
            .bytes_to_fes()
            .with_checksum::<Bech32m>(&hrp)
            .chars(),
    );
    Ok(out)
}

/// Parses `encoded` as Bech32m and checks that its human-readable part is
/// `mn_<kind>[_<network>]` and that its padding is canonical. The caller reads
/// the payload with [`CheckedHrpstring::byte_iter`].
pub(crate) fn decode<'s>(
    encoded: &'s str,
    kind: &str,
    network: &Network,
) -> Result<CheckedHrpstring<'s>, Error> {
    let expected = hrp(kind, network)?;
    // Bech32m strings are at most this long; refuse longer input before the
    // parser scans it.
    if encoded.len() > Bech32m::CODE_LENGTH {
        return Err(invalid("the string is longer than any Bech32m string"));
    }
    let checked = CheckedHrpstring::new::<Bech32m>(encoded).map_err(|_| {
        invalid("not a valid Bech32m string (checksum, characters, case, or separator)")
    })?;
    // `Hrp` equality ignores case; mixed case was already rejected.
    if checked.hrp() != expected {
        return Err(Error::InvalidBech32(format!(
            "expected the human-readable part `{expected}`"
        )));
    }
    // BIP-173 conversion rule: at most 4 padding bits, all zero.
    checked
        .validate_segwit_padding()
        .map_err(|_| invalid("the Bech32m data has non-canonical padding"))?;
    Ok(checked)
}

/// Copies the payload into `out`, requiring exactly `out.len()` bytes.
fn fill_exact(checked: &CheckedHrpstring<'_>, out: &mut [u8]) -> Result<(), Error> {
    let found = checked.byte_iter().len();
    if found != out.len() {
        return Err(Error::InvalidBech32(format!(
            "expected a {}-byte payload, found {found} bytes",
            out.len()
        )));
    }
    for (slot, byte) in out.iter_mut().zip(checked.byte_iter()) {
        *slot = byte;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_ids_follow_the_spec_grammar() {
        for good in ["preprod", "devnet", "my-private-net-5", "0", "-"] {
            assert!(validate_network_id(good).is_ok(), "{good}");
        }
        for bad in ["", "mainnet", "Dev", "dev_net", "dev net", "café"] {
            assert!(validate_network_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn overlong_custom_network_is_an_error_not_a_panic() {
        let network = Network::Custom("a".repeat(200));
        let err = UnshieldedAddress::from_bytes([0; 32])
            .to_bech32m(&network)
            .unwrap_err();
        assert!(matches!(err, Error::InvalidBech32(_)));
    }

    #[test]
    fn custom_network_length_is_bounded_exactly_by_the_hrp_limit() {
        let too_long = Error::InvalidBech32(
            "the network identifier is too long for a Bech32m human-readable part".into(),
        );
        for kind in [UNSHIELDED_ADDRESS_TYPE, SHIELDED_ADDRESS_TYPE] {
            // `mn_` + kind + `_` + id fills the 83-character limit exactly.
            let max = MAX_HRP_LENGTH - "mn_".len() - kind.len() - "_".len();
            let fits = Network::Custom("a".repeat(max));
            let hrp = hrp(kind, &fits).unwrap();
            assert_eq!(hrp.as_str().len(), MAX_HRP_LENGTH);

            let over = Network::Custom("a".repeat(max + 1));
            assert_eq!(super::hrp(kind, &over).unwrap_err(), too_long);
        }
    }

    #[test]
    fn input_of_exactly_the_code_length_reaches_the_parser() {
        let length_error =
            Error::InvalidBech32("the string is longer than any Bech32m string".into());
        let exact = format!(
            "mn_addr1{}",
            "q".repeat(Bech32m::CODE_LENGTH - "mn_addr1".len())
        );
        assert_eq!(exact.len(), Bech32m::CODE_LENGTH);
        let err = UnshieldedAddress::from_bech32m(&exact, &Network::Mainnet).unwrap_err();
        assert!(matches!(err, Error::InvalidBech32(_)));
        assert_ne!(err, length_error);
    }

    #[test]
    fn huge_inputs_are_refused_before_parsing() {
        let network = Network::Custom("a".repeat(MAX_HRP_LENGTH + 1));
        let err = UnshieldedAddress::from_bech32m("mn_addr1", &network).unwrap_err();
        assert!(matches!(err, Error::InvalidBech32(_)));

        let long = format!("mn_addr1{}", "q".repeat(Bech32m::CODE_LENGTH));
        let err = UnshieldedAddress::from_bech32m(&long, &Network::Mainnet).unwrap_err();
        assert_eq!(
            err,
            Error::InvalidBech32("the string is longer than any Bech32m string".into())
        );
    }

    #[test]
    fn streaming_encoder_matches_the_crate_encoder() {
        for network in [Network::Mainnet, Network::Custom("my-private-net-5".into())] {
            let hrp = hrp(SHIELDED_ADDRESS_TYPE, &network).unwrap();
            let data: Vec<u8> = (0..64).collect();
            let expected = ::bech32::encode::<Bech32m>(hrp, &data).unwrap();
            let actual = encode(hrp, &data).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(actual.capacity(), actual.len());
        }
    }

    #[test]
    fn non_zero_padding_is_rejected() {
        // 32 bytes = 256 bits -> 52 five-bit groups with 4 padding bits.
        let hrp = hrp(UNSHIELDED_ADDRESS_TYPE, &Network::Mainnet).unwrap();
        let valid = encode(hrp, &[0u8; 32]).unwrap();
        assert!(UnshieldedAddress::from_bech32m(&valid, &Network::Mainnet).is_ok());

        // Re-encode the same five-bit groups with the last one's padding bit
        // set, and a fresh checksum.
        use ::bech32::Fe32;
        let mut groups: Vec<Fe32> = [0u8; 32].iter().copied().bytes_to_fes().collect();
        let last = groups.len() - 1;
        groups[last] = Fe32::try_from(1u8).unwrap();
        let bad: String = groups
            .into_iter()
            .with_checksum::<Bech32m>(&hrp)
            .chars()
            .collect();
        let err = UnshieldedAddress::from_bech32m(&bad, &Network::Mainnet).unwrap_err();
        assert!(matches!(err, Error::InvalidBech32(_)), "{err:?}");
    }
}
