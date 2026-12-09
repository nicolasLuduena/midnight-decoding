//! Bech32m encoding of viewing keys (Midnight credential type `shield-esk`).
//!
//! The payload is the ledger's untagged serialization of the encryption
//! secret key: its 32-byte little-endian scalar as a SCALE compact big
//! integer (`midnight-serialize`'s `ScaleBigInt`), so 1 to 33 bytes long. A
//! full-width key is `0x73` followed by its 32 bytes.

use std::fmt;
use std::ops::Deref;

use zeroize::{Zeroize, Zeroizing};

use super::ViewingKey;
use crate::Error;
use crate::address::{self, Network};

/// Credential type of a shielded encryption secret key (viewing key).
const VIEWING_KEY_TYPE: &str = "shield-esk";

/// Longest canonical payload: a one-byte header and 32 scalar bytes.
const MAX_PAYLOAD: usize = 33;

/// A viewing key encoded as a Midnight Bech32m string, returned by
/// [`ViewingKey::to_bech32m`].
///
/// The string is secret: it is wiped from memory when dropped, and its
/// [`fmt::Debug`] output does not reveal it. Read it with
/// [`EncodedViewingKey::as_str`] (or through [`Deref`] to `str`).
pub struct EncodedViewingKey(Zeroizing<String>);

impl EncodedViewingKey {
    /// Returns the Bech32m string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for EncodedViewingKey {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for EncodedViewingKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EncodedViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncodedViewingKey(<redacted>)")
    }
}

impl ViewingKey {
    /// Encodes this viewing key as a lowercase Midnight Bech32m string for
    /// `network`: `mn_shield-esk1…` on Mainnet and
    /// `mn_shield-esk_<network>1…` elsewhere, the format the Midnight wallet
    /// and indexer use.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidBech32`] if `network` is a
    /// [`Network::Custom`] with an invalid identifier or one too long for a
    /// Bech32m human-readable part. The error never contains key material.
    ///
    /// # Examples
    ///
    /// ```
    /// use midnight_decoding::{Network, ViewingKey};
    ///
    /// let mut key_bytes = [0u8; 32];
    /// key_bytes[0] = 1;
    /// let key = ViewingKey::from_bytes(key_bytes)?;
    /// let encoded = key.to_bech32m(&Network::Preprod)?;
    /// assert!(encoded.starts_with("mn_shield-esk_preprod1"));
    /// assert_eq!(format!("{encoded:?}"), "EncodedViewingKey(<redacted>)");
    /// # Ok::<(), midnight_decoding::Error>(())
    /// ```
    pub fn to_bech32m(&self, network: &Network) -> Result<EncodedViewingKey, Error> {
        let hrp = address::hrp(VIEWING_KEY_TYPE, network)?;
        let mut payload = Zeroizing::new([0u8; MAX_PAYLOAD]);
        let len = compact_encode(&self.bytes, &mut payload);
        let data = payload.get(..len).ok_or(Error::InvalidViewingKey)?;
        address::encode(hrp, data).map(|encoded| EncodedViewingKey(Zeroizing::new(encoded)))
    }

    /// Decodes a viewing key from a Midnight Bech32m string for `network`
    /// (`mn_shield-esk1…` on Mainnet, `mn_shield-esk_<network>1…`
    /// elsewhere), and validates it like [`ViewingKey::from_bytes`].
    ///
    /// Accepts an all-lowercase or all-uppercase string. The decoded key
    /// bytes are held in buffers that are wiped when dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidViewingKey`] for every failure, without
    /// echoing the input: invalid Bech32m, a human-readable part other than
    /// `mn_shield-esk` for `network`, an invalid custom network identifier, a
    /// non-canonical or truncated payload, trailing bytes, or a scalar that is
    /// not a valid encryption secret key.
    ///
    /// # Examples
    ///
    /// ```
    /// use midnight_decoding::{Network, ViewingKey};
    ///
    /// let network = Network::Custom("undeployed".into());
    /// let key = ViewingKey::from_bech32m(
    ///     "mn_shield-esk_undeployed1dlyj7u8juj68fd4psnkqhjxh32sec0q480vzswg8kd485e2kljcs9ete5h",
    ///     &network,
    /// )?;
    /// assert_eq!(format!("{key:?}"), "ViewingKey(<redacted>)");
    /// # Ok::<(), midnight_decoding::Error>(())
    /// ```
    pub fn from_bech32m(encoded: &str, network: &Network) -> Result<Self, Error> {
        let checked = address::decode(encoded, VIEWING_KEY_TYPE, network)
            .map_err(|_| Error::InvalidViewingKey)?;
        let len = checked.byte_iter().len();
        if len > MAX_PAYLOAD {
            return Err(Error::InvalidViewingKey);
        }
        let mut payload = Zeroizing::new([0u8; MAX_PAYLOAD]);
        for (slot, byte) in payload.iter_mut().zip(checked.byte_iter()) {
            *slot = byte;
        }
        let data = payload.get(..len).ok_or(Error::InvalidViewingKey)?;
        let scalar = compact_decode(data).ok_or(Error::InvalidViewingKey)?;
        Self::from_bytes(*scalar)
    }
}

/// Writes the canonical SCALE compact big-integer encoding of the 32-byte
/// little-endian `scalar` into `out` and returns its length.
fn compact_encode(scalar: &[u8; 32], out: &mut [u8; MAX_PAYLOAD]) -> usize {
    let occupied = scalar.len() - scalar.iter().rev().take_while(|b| **b == 0).count();
    if occupied <= 4 {
        let mut low = [0u8; 4];
        low.iter_mut()
            .zip(scalar)
            .for_each(|(dst, src)| *dst = *src);
        let value = Zeroizing::new(u32::from_le_bytes(low));
        low.zeroize();
        if *value < 1 << 6 {
            return write_prefix(out, &[(*value << 2) as u8]);
        }
        if *value < 1 << 14 {
            return write_prefix(out, &(((*value << 2) | 0b01) as u16).to_le_bytes());
        }
        if *value < 1 << 30 {
            return write_prefix(out, &((*value << 2) | 0b10).to_le_bytes());
        }
    }
    // Big-integer mode: a header carrying `occupied - 4`, then the occupied
    // bytes. Here `4 <= occupied <= 32`.
    let header = ((occupied.saturating_sub(4) as u8) << 2) | 0b11;
    let (first, rest) = out.split_at_mut(1);
    first.fill(header);
    rest.iter_mut()
        .zip(scalar.iter().take(occupied))
        .for_each(|(dst, src)| *dst = *src);
    occupied + 1
}

fn write_prefix(out: &mut [u8; MAX_PAYLOAD], bytes: &[u8]) -> usize {
    out.iter_mut().zip(bytes).for_each(|(dst, src)| *dst = *src);
    bytes.len()
}

/// Decodes a canonical SCALE compact big integer of at most 32 bytes,
/// consuming all of `payload`, with the same canonicity rules as
/// `midnight-serialize`'s `ScaleBigInt`.
fn compact_decode(payload: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let (&first, rest) = payload.split_first()?;
    let mut out = Zeroizing::new([0u8; 32]);
    match first & 0b11 {
        0b00 => {
            if !rest.is_empty() {
                return None;
            }
            write_low(&mut out, &[first >> 2]);
        }
        0b01 => {
            let &[second] = rest else { return None };
            if second == 0 {
                return None;
            }
            let value = Zeroizing::new((u16::from_le_bytes([first, second]) >> 2).to_le_bytes());
            write_low(&mut out, &*value);
        }
        0b10 => {
            let &[second, third, fourth] = rest else {
                return None;
            };
            if third == 0 && fourth == 0 {
                return None;
            }
            let value = Zeroizing::new(
                (u32::from_le_bytes([first, second, third, fourth]) >> 2).to_le_bytes(),
            );
            write_low(&mut out, &*value);
        }
        _ => {
            let n = usize::from(first >> 2) + 4;
            if n > out.len() || rest.len() != n {
                return None;
            }
            // Trailing zero bytes, or a 4-byte value that fits the 4-byte
            // mode, are not canonical.
            if rest.last().is_none_or(|b| *b == 0)
                || (n == 4 && rest.get(3).is_none_or(|b| *b < 64))
            {
                return None;
            }
            write_low(&mut out, rest);
        }
    }
    Some(out)
}

fn write_low(out: &mut [u8; 32], bytes: &[u8]) {
    out.iter_mut().zip(bytes).for_each(|(dst, src)| *dst = *src);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(scalar: [u8; 32]) -> Vec<u8> {
        let mut out = [0u8; MAX_PAYLOAD];
        let len = compact_encode(&scalar, &mut out);
        let encoded = out[..len].to_vec();
        assert_eq!(*compact_decode(&encoded).unwrap(), scalar);
        encoded
    }

    fn from_u64(v: u64) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&v.to_le_bytes());
        out
    }

    #[test]
    fn compact_encoding_matches_scale_big_int_at_every_mode_boundary() {
        assert_eq!(round_trip(from_u64(0)), [0x00]);
        assert_eq!(round_trip(from_u64(63)), [0xfc]);
        assert_eq!(round_trip(from_u64(64)), [0x01, 0x01]);
        assert_eq!(round_trip(from_u64(16_383)), [0xfd, 0xff]);
        assert_eq!(round_trip(from_u64(16_384)), [0x02, 0x00, 0x01, 0x00]);
        assert_eq!(
            round_trip(from_u64((1 << 30) - 1)),
            [0xfe, 0xff, 0xff, 0xff]
        );
        assert_eq!(
            round_trip(from_u64(1 << 30)),
            [0x03, 0x00, 0x00, 0x00, 0x40]
        );
        assert_eq!(
            round_trip(from_u64(1 << 32)),
            [0x07, 0x00, 0x00, 0x00, 0x00, 0x01]
        );
        let full = [0x0a; 32];
        let encoded = round_trip(full);
        assert_eq!(encoded[0], 0x73);
        assert_eq!(&encoded[1..], &full);
    }

    #[test]
    fn compact_decode_rejects_non_canonical_and_oversized_payloads() {
        for bad in [
            &[][..],
            &[0x00, 0x00],
            &[0x01, 0x00],
            &[0x02, 0x01, 0x00, 0x00],
            &[0x03, 0xff, 0xff, 0xff, 0x3f],
            &[0x07, 0x01, 0x00, 0x00, 0x00, 0x00],
        ] {
            assert!(compact_decode(bad).is_none(), "{bad:02x?}");
        }
        let mut too_long = vec![((33u8 - 4) << 2) | 0b11];
        too_long.extend_from_slice(&[1; 33]);
        assert!(compact_decode(&too_long).is_none());
    }

    #[test]
    fn encoded_viewing_key_debug_is_redacted() {
        let encoded = EncodedViewingKey(Zeroizing::new("mn_shield-esk1secret".to_owned()));
        assert_eq!(format!("{encoded:?}"), "EncodedViewingKey(<redacted>)");
        assert_eq!(encoded.as_str(), "mn_shield-esk1secret");
        assert_eq!(AsRef::<str>::as_ref(&encoded), "mn_shield-esk1secret");
        assert_eq!(&*encoded, "mn_shield-esk1secret");
    }
}
