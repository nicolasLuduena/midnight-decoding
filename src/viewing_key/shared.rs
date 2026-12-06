//! Shared viewing-key validation and matching body compiled once per
//! compatible ledger version.
//!
//! Each version module (`v8` and `v9`) includes this file with
//! `#[path = "shared.rs"]` and provides its `coin_structure`,
//! `transient_crypto`, and `zswap` crate aliases.

use midnight_serialize::tagged_deserialize;
use zeroize::{Zeroize, Zeroizing};

use super::coin_structure::coin::Info as CoinInfo;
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
pub(crate) fn match_transaction(
    key_bytes: &[u8; 32],
    transaction: &Transaction,
) -> Result<Vec<DecryptedCoin>, Error> {
    let secret_key = Zeroizing::new(
        contained::catch_panic(|| Option::<SecretKey>::from(SecretKey::from_repr(key_bytes)))?
            .ok_or(Error::InvalidViewingKey)?,
    );

    match_offers(transaction, |mut bytes| {
        contained::catch_panic(|| {
            let Ok(ciphertext) = tagged_deserialize::<CoinCiphertext>(&mut bytes) else {
                return None;
            };
            let info: CoinInfo = secret_key.decrypt(&ciphertext.into())?;
            Some(CoinFields {
                value: info.value,
                token_type: info.type_.0.0,
                nonce: info.nonce.0.0,
            })
        })
    })
}
