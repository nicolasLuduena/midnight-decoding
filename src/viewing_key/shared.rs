//! Shared viewing-key validation and matching body compiled once per
//! compatible ledger version.
//!
//! Each version module (`v8` and `v9`) includes this file with
//! `#[path = "shared.rs"]` and provides its `coin_structure`,
//! `transient_crypto`, and `zswap` crate aliases.

use midnight_base_crypto::hash::HashOutput;
use midnight_serialize::tagged_deserialize;
use zeroize::{Zeroize, Zeroizing};

use super::coin_structure::coin::{Info as CoinInfo, PublicKey as CoinPublicKey};
use super::coin_structure::transfer::Recipient;
use super::transient_crypto::encryption::SecretKey;
use super::zswap::CoinCiphertext;
use crate::viewing_key::{CoinFields, DecryptedCoin, match_offers};
use crate::{Error, Transaction, contained};

/// Validates that `bytes` is a canonical upstream `SecretKey`, zeroizing the
/// temporary key before returning.
pub(crate) fn validate_key(bytes: &[u8; 32]) -> Result<(), Error> {
    let valid = contained::catch_panic(|| Option::<SecretKey>::from(SecretKey::from_repr(bytes)))?;
    let Some(mut key) = valid else {
        return Err(Error::InvalidViewingKey);
    };
    key.zeroize();
    Ok(())
}

/// Attempts to deserialize and decrypt every shielded output and transient
/// ciphertext in `transaction` using `key_bytes`, guarding each coin
/// separately against upstream panics.
///
/// When `coin_public_key` is `Some`, a decrypted coin is kept only if its
/// recomputed commitment for that user matches the coin's on-chain commitment.
pub(crate) fn match_transaction(
    key_bytes: &[u8; 32],
    transaction: &Transaction,
    coin_public_key: Option<[u8; 32]>,
) -> Result<Vec<DecryptedCoin>, Error> {
    let secret_key = Zeroizing::new(
        contained::catch_panic(|| Option::<SecretKey>::from(SecretKey::from_repr(key_bytes)))?
            .ok_or(Error::InvalidViewingKey)?,
    );
    let recipient = coin_public_key.map(|pk| Recipient::User(CoinPublicKey(HashOutput(pk))));

    match_offers(transaction, |mut bytes, commitment| {
        contained::catch_panic(|| {
            let Ok(ciphertext) = tagged_deserialize::<CoinCiphertext>(&mut bytes) else {
                return None;
            };
            let info: CoinInfo = secret_key.decrypt(&ciphertext.into())?;
            if let Some(owner) = &recipient
                && info.commitment(owner).0.0 != *commitment
            {
                return None;
            }
            Some(CoinFields {
                value: info.value,
                token_type: info.type_.0.0,
                nonce: info.nonce.0.0,
            })
        })
    })
}
