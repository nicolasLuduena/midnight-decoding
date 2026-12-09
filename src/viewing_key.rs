//! Shielded viewing key and transaction matching across ledger versions.
//!
//! A Midnight shielded viewing key is the 32-byte Zswap encryption secret key.
//! [`ViewingKey::match_transaction_for_owner`] decrypts the shielded outputs
//! and transients of a [`Transaction`] returned by [`crate::read_transaction`]
//! and keeps only coins whose decrypted details match the on-chain commitment
//! for the owner's 32-byte coin public key. [`ViewingKey::match_transaction_unchecked`]
//! decrypts without checking the commitment, for tools that hold only a
//! viewing key and only need to find relevant transactions.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::{Error, LedgerVersion, Transaction};

#[cfg(feature = "bech32")]
mod bech32m;

#[cfg(feature = "bech32")]
pub use bech32m::EncodedViewingKey;

#[cfg(feature = "ledger-8")]
mod v8;

#[cfg(feature = "ledger-9")]
mod v9;

/// Whether a decrypted shielded coin came from an offer's outputs or its
/// transients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ShieldedCoinKind {
    /// A newly created shielded coin in [`crate::ShieldedOffer::outputs`].
    Output,
    /// A shielded coin created and spent in the same offer, in
    /// [`crate::ShieldedOffer::transients`].
    Transient,
}

/// A shielded coin in a [`Transaction`] decrypted by a [`ViewingKey`].
///
/// The coin's enclosing offer is located at
/// `transaction.shielded_offers[coin.offer]`, and the corresponding shielded
/// entry is at `offer.outputs[coin.position]` (for
/// [`ShieldedCoinKind::Output`]) or `offer.transients[coin.position]` (for
/// [`ShieldedCoinKind::Transient`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DecryptedCoin {
    /// Index into [`Transaction::shielded_offers`] of the offer containing
    /// this coin.
    pub offer: usize,
    /// Zero-based index of this coin within the offer's
    /// [`outputs`](crate::ShieldedOffer::outputs) (when [`kind`](Self::kind)
    /// is [`ShieldedCoinKind::Output`]) or
    /// [`transients`](crate::ShieldedOffer::transients) (when
    /// [`kind`](Self::kind) is [`ShieldedCoinKind::Transient`]).
    pub position: usize,
    /// Whether this coin is a shielded output or a shielded transient.
    pub kind: ShieldedCoinKind,
    /// Coin value in the smallest unit of its shielded token.
    pub value: u128,
    /// 32-byte shielded token type (coin color) identifier.
    pub token_type: [u8; 32],
    /// 32-byte coin nonce used by the ledger to derive the coin's commitment
    /// and nullifier.
    pub nonce: [u8; 32],
}

/// A 32-byte Midnight shielded viewing key (the Zswap encryption secret key).
///
/// Built from raw 32-byte key material with [`ViewingKey::from_bytes`], which
/// validates the bytes against the upstream encryption secret key
/// representation so an invalid key is refused up front instead of silently
/// matching no coins.
///
/// The key's bytes are wiped from memory when it is dropped, and its
/// [`fmt::Debug`] output does not reveal them.
#[derive(Clone)]
pub struct ViewingKey {
    bytes: [u8; 32],
}

impl ViewingKey {
    /// Builds a viewing key from its 32-byte encryption secret key
    /// representation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidViewingKey`] if `bytes` is not a valid upstream
    /// encryption secret key (for example, a value not strictly smaller than
    /// the embedded curve's scalar field modulus).
    ///
    /// # Examples
    ///
    /// ```
    /// use midnight_decoding::ViewingKey;
    ///
    /// let mut key_bytes = [0u8; 32];
    /// key_bytes[0] = 1;
    /// let key = ViewingKey::from_bytes(key_bytes)?;
    /// assert_eq!(format!("{key:?}"), "ViewingKey(<redacted>)");
    /// # Ok::<(), midnight_decoding::Error>(())
    /// ```
    pub fn from_bytes(mut bytes: [u8; 32]) -> Result<Self, Error> {
        #[cfg(feature = "ledger-8")]
        if let Err(err) = v8::validate_key(&bytes) {
            bytes.zeroize();
            return Err(err);
        }

        #[cfg(feature = "ledger-9")]
        if let Err(err) = v9::validate_key(&bytes) {
            bytes.zeroize();
            return Err(err);
        }

        Ok(Self { bytes })
    }

    /// Builds a viewing key from its 32 bytes written as 64 hexadecimal
    /// digits, in the same byte order [`ViewingKey::from_bytes`] takes.
    ///
    /// Digits may be lowercase or uppercase, and the string may start with a
    /// single lowercase `0x`. The digits are decoded straight into a buffer
    /// that is wiped when dropped, so no unwiped copy of the key bytes is
    /// left behind, whether the call succeeds or fails.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidViewingKey`], without echoing the input, if
    /// `hex` is not exactly 64 hexadecimal digits after an optional `0x`
    /// (so `0X…`, `0x0x…`, whitespace, and other characters are refused) or
    /// if the bytes are not a valid encryption secret key.
    ///
    /// # Examples
    ///
    /// ```
    /// use midnight_decoding::ViewingKey;
    ///
    /// let key = ViewingKey::from_hex(
    ///     "0x0100000000000000000000000000000000000000000000000000000000000000",
    /// )?;
    /// assert_eq!(format!("{key:?}"), "ViewingKey(<redacted>)");
    /// assert!(ViewingKey::from_hex("0x0x01").is_err());
    /// # Ok::<(), midnight_decoding::Error>(())
    /// ```
    pub fn from_hex(hex: &str) -> Result<Self, Error> {
        let digits = hex.strip_prefix("0x").unwrap_or(hex).as_bytes();
        if digits.len() != 64 {
            return Err(Error::InvalidViewingKey);
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, &[high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (hex_digit(high)? << 4) | hex_digit(low)?;
        }
        Self::from_bytes(*bytes)
    }

    /// Finds every shielded output and transient in `transaction` whose
    /// ciphertext this viewing key can decrypt, without checking the decrypted
    /// coin against the on-chain commitment.
    ///
    /// **Do not trust the returned values for accounting.** The `value`,
    /// `token_type`, and `nonce` in each [`DecryptedCoin`] are what the sender
    /// encrypted and are not checked against the coin on chain: a sender can
    /// encrypt a fake value for a real output. Use this method only to decide
    /// whether a transaction is relevant when you hold only a viewing key, and
    /// use [`ViewingKey::match_transaction_for_owner`] (or the wallet) before
    /// crediting any balance.
    ///
    /// A match is also cheap to forge: anyone who knows the matching public
    /// encryption key can send ciphertexts this key decrypts, so an unchecked
    /// match does not prove the transaction pays this key's owner.
    ///
    /// Dispatches to the upstream crates of [`Transaction::ledger_version`].
    /// Decryption runs inline on the caller's thread (each `CoinCiphertext` has
    /// a small fixed-size layout, so no 64 MiB-stack decoder thread is
    /// needed), with each coin's deserialization and decryption guarded
    /// separately against upstream panics.
    ///
    /// Coins without a ciphertext (`None`) and ciphertexts that fail to
    /// deserialize are skipped rather than treated as errors. If an upstream
    /// ledger crate panics while deserializing or decrypting a ciphertext,
    /// matching stops and returns [`Error::LedgerFailed`] rather than silently
    /// skipping the coin or returning a partial result.
    ///
    /// Matched coins are returned in offer order
    /// (`transaction.shielded_offers`), with each offer's outputs in index
    /// order followed by its transients in index order.
    ///
    /// # Errors
    ///
    /// - [`Error::VersionNotCompiledIn`] if `transaction.ledger_version` was
    ///   not enabled when this crate was compiled.
    /// - [`Error::LedgerFailed`] if an upstream ledger crate panics while
    ///   deserializing or decrypting a ciphertext.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use midnight_decoding::{ViewingKey, read_transaction};
    ///
    /// # fn main() -> Result<(), midnight_decoding::Error> {
    /// let tx_bytes: &[u8] = &[];
    /// let key_bytes = [1u8; 32];
    ///
    /// let key = ViewingKey::from_bytes(key_bytes)?;
    /// let tx = read_transaction(tx_bytes)?;
    /// for coin in key.match_transaction_unchecked(&tx)? {
    ///     println!(
    ///         "offer {} {:?}[{}]: value={} token={:02x?}",
    ///         coin.offer, coin.kind, coin.position, coin.value, coin.token_type,
    ///     );
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn match_transaction_unchecked(
        &self,
        transaction: &Transaction,
    ) -> Result<Vec<DecryptedCoin>, Error> {
        self.match_with_owner(transaction, None)
    }

    /// Finds every shielded output and transient in `transaction` whose
    /// ciphertext this viewing key can decrypt and whose decrypted coin matches
    /// the on-chain commitment for `coin_public_key`.
    ///
    /// Like [`ViewingKey::match_transaction_unchecked`], this dispatches to the upstream
    /// crates of [`Transaction::ledger_version`] and runs inline on the
    /// caller's thread with each coin guarded separately against upstream
    /// panics. After decrypting a ciphertext, it recomputes the coin's
    /// commitment for `coin_public_key` and keeps the coin only when that
    /// commitment equals the output's or transient's on-chain `commitment`.
    ///
    /// Coins without a ciphertext, ciphertexts that fail to deserialize, coins
    /// whose decrypted plaintext does not match the on-chain commitment (such
    /// as a lying ciphertext or a coin belonging to another owner), and
    /// contract-owned outputs are skipped rather than treated as errors.
    ///
    /// `coin_public_key` is the owner's Zswap coin public key (upstream
    /// `SecretKeys::coin_public_key()`). It is a separate key: it cannot be
    /// derived from the viewing key.
    ///
    /// A match says the coin is addressed to the owner, not that the owner's
    /// balance grew. A [`ShieldedCoinKind::Transient`] coin is created and
    /// spent inside the same offer, so it never adds to a balance. Credit only
    /// [`ShieldedCoinKind::Output`] coins, and only from offers the chain
    /// applied: a fallible offer takes effect only when its segment succeeded,
    /// which the transaction bytes alone do not say.
    ///
    /// Matched coins are returned in offer order
    /// (`transaction.shielded_offers`), with each offer's outputs in index
    /// order followed by its transients in index order.
    ///
    /// # Errors
    ///
    /// - [`Error::VersionNotCompiledIn`] if `transaction.ledger_version` was
    ///   not enabled when this crate was compiled.
    /// - [`Error::LedgerFailed`] if an upstream ledger crate panics while
    ///   deserializing, decrypting, or checking a coin.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use midnight_decoding::{ViewingKey, read_transaction};
    ///
    /// # fn main() -> Result<(), midnight_decoding::Error> {
    /// let tx_bytes: &[u8] = &[];
    /// let key_bytes = [1u8; 32];
    /// let coin_public_key = [2u8; 32];
    ///
    /// let key = ViewingKey::from_bytes(key_bytes)?;
    /// let tx = read_transaction(tx_bytes)?;
    /// for coin in key.match_transaction_for_owner(&tx, coin_public_key)? {
    ///     println!(
    ///         "offer {} {:?}[{}]: value={} token={:02x?}",
    ///         coin.offer, coin.kind, coin.position, coin.value, coin.token_type,
    ///     );
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn match_transaction_for_owner(
        &self,
        transaction: &Transaction,
        coin_public_key: [u8; 32],
    ) -> Result<Vec<DecryptedCoin>, Error> {
        self.match_with_owner(transaction, Some(coin_public_key))
    }

    fn match_with_owner(
        &self,
        transaction: &Transaction,
        coin_public_key: Option<[u8; 32]>,
    ) -> Result<Vec<DecryptedCoin>, Error> {
        match transaction.ledger_version {
            LedgerVersion::V8 => {
                #[cfg(feature = "ledger-8")]
                {
                    v8::match_transaction(&self.bytes, transaction, coin_public_key)
                }
                #[cfg(not(feature = "ledger-8"))]
                {
                    let _ = coin_public_key;
                    Err(Error::VersionNotCompiledIn(LedgerVersion::V8))
                }
            }
            LedgerVersion::V9 => {
                #[cfg(feature = "ledger-9")]
                {
                    v9::match_transaction(&self.bytes, transaction, coin_public_key)
                }
                #[cfg(not(feature = "ledger-9"))]
                {
                    let _ = coin_public_key;
                    Err(Error::VersionNotCompiledIn(LedgerVersion::V9))
                }
            }
        }
    }
}

impl TryFrom<[u8; 32]> for ViewingKey {
    type Error = Error;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

impl Drop for ViewingKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for ViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ViewingKey(<redacted>)")
    }
}

/// Decodes one ASCII hexadecimal digit, either case.
fn hex_digit(digit: u8) -> Result<u8, Error> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        b'A'..=b'F' => Ok(digit - b'A' + 10),
        _ => Err(Error::InvalidViewingKey),
    }
}

/// Decrypted coin fields recovered from a single ciphertext.
struct CoinFields {
    value: u128,
    token_type: [u8; 32],
    nonce: [u8; 32],
}

/// Walks every shielded offer in `transaction`, invoking `try_decrypt` with
/// each output and transient ciphertext and its on-chain commitment, and
/// collecting decrypted coins in offer order (outputs before transients within
/// each offer).
fn match_offers(
    transaction: &Transaction,
    mut try_decrypt: impl FnMut(&[u8], &[u8; 32]) -> Result<Option<CoinFields>, Error>,
) -> Result<Vec<DecryptedCoin>, Error> {
    let mut matched = Vec::new();

    for (offer_idx, offer) in transaction.shielded_offers.iter().enumerate() {
        for (position, output) in offer.outputs.iter().enumerate() {
            let Some(bytes) = output.ciphertext.as_deref() else {
                continue;
            };
            if let Some(coin) = try_decrypt(bytes, &output.commitment)? {
                matched.push(DecryptedCoin {
                    offer: offer_idx,
                    position,
                    kind: ShieldedCoinKind::Output,
                    value: coin.value,
                    token_type: coin.token_type,
                    nonce: coin.nonce,
                });
            }
        }

        for (position, transient) in offer.transients.iter().enumerate() {
            let Some(bytes) = transient.ciphertext.as_deref() else {
                continue;
            };
            if let Some(coin) = try_decrypt(bytes, &transient.commitment)? {
                matched.push(DecryptedCoin {
                    offer: offer_idx,
                    position,
                    kind: ShieldedCoinKind::Transient,
                    value: coin.value,
                    token_type: coin.token_type,
                    nonce: coin.nonce,
                });
            }
        }
    }

    Ok(matched)
}

#[cfg(test)]
mod tests {
    use std::mem::ManuallyDrop;
    use std::ptr;

    use super::*;

    #[test]
    fn viewing_key_bytes_are_wiped_on_drop() {
        let mut raw = [0x42u8; 32];
        raw[31] = 0x01;
        let mut key = ManuallyDrop::new(ViewingKey::from_bytes(raw).unwrap());
        assert_eq!(key.bytes, raw);

        let key_ptr: *mut ViewingKey = &mut *key;
        // SAFETY: `key` is wrapped in `ManuallyDrop` and is never accessed
        // again. `drop_in_place` runs `ViewingKey::drop` without deallocating
        // the stack slot, and `[u8; 32]` has no invalid bit patterns.
        let after = unsafe {
            ptr::drop_in_place(key_ptr);
            ptr::read_volatile(ptr::addr_of!((*key_ptr).bytes))
        };

        assert_eq!(after, [0u8; 32]);
    }

    #[test]
    fn invalid_viewing_key_bytes_are_refused() {
        // All-0xff exceeds the Jubjub scalar field modulus r.
        let err = ViewingKey::from_bytes([0xff; 32]).unwrap_err();
        assert_eq!(err, Error::InvalidViewingKey);
        assert!(!err.is_retryable());
        assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");

        // Exact Jubjub scalar field modulus r (little-endian):
        // 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7
        let modulus: [u8; 32] = [
            0xb7, 0x2c, 0xf7, 0xd6, 0x5e, 0x0e, 0x97, 0xd0, 0x82, 0x10, 0xc8, 0xcc, 0x93, 0x20,
            0x68, 0xa6, 0x00, 0x3b, 0x34, 0x01, 0x01, 0x3b, 0x67, 0x06, 0xa9, 0xaf, 0x33, 0x65,
            0xea, 0xb4, 0x7d, 0x0e,
        ];
        assert_eq!(
            ViewingKey::from_bytes(modulus).unwrap_err(),
            Error::InvalidViewingKey
        );

        // r - 1 is the largest valid canonical scalar.
        let mut max_valid = modulus;
        max_valid[0] -= 1;
        assert!(ViewingKey::from_bytes(max_valid).is_ok());
    }

    #[test]
    fn match_offers_guards_each_coin_and_returns_ledger_failed_on_panic() {
        use crate::{
            ContractEvents, DustActions, Part, ShieldedOffer, ShieldedOutput, ShieldedTransient,
            TransactionKind, contained,
        };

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
                outputs: vec![
                    ShieldedOutput {
                        commitment: [1; 32],
                        contract: None,
                        ciphertext: Some(vec![1]),
                    },
                    ShieldedOutput {
                        commitment: [2; 32],
                        contract: None,
                        ciphertext: Some(vec![2]),
                    },
                ],
                transients: vec![ShieldedTransient {
                    nullifier: [3; 32],
                    commitment: [4; 32],
                    contract: None,
                    ciphertext: Some(vec![3]),
                }],
                deltas: vec![],
            }],
            dust_actions: DustActions::default(),
            contract_events: ContractEvents::Untyped,
        };

        let mut seen = Vec::new();
        let err = match_offers(&tx, |bytes, commitment| {
            seen.push((bytes[0], *commitment));
            contained::catch_panic(|| {
                if bytes == [2] {
                    panic!("decrypt boom on second coin");
                }
                Some(CoinFields {
                    value: u128::from(bytes[0]),
                    token_type: [0; 32],
                    nonce: [0; 32],
                })
            })
        })
        .unwrap_err();

        assert_eq!(
            err,
            Error::LedgerFailed("it panicked: decrypt boom on second coin".into())
        );
        assert!(!err.is_retryable());
        // Stopped at the panicking coin rather than continuing with partial results.
        assert_eq!(seen, vec![(1, [1; 32]), (2, [2; 32])]);
    }
}
