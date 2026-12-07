//! Viewing-key matching integration tests shared across compatible ledger
//! versions.
//!
//! Included via `#[path = "shared.rs"]` by each version module (`v8` and
//! `v9`), which supplies its crate aliases (`coin_structure`, `ledger`,
//! `storage`, `transient_crypto`, `zswap`), `Signature`, `LEDGER_VERSION`,
//! `SEGMENT`, and `real_bytes`.

use std::sync::Arc;

use midnight_base_crypto::hash::HashOutput;
use midnight_decoding::{
    DecryptedCoin, Part, ShieldedCoinKind, ShieldedOutput, ShieldedTransient, ViewingKey,
    read_transaction,
};
use midnight_serialize::{Serializable, tagged_deserialize, tagged_serialize};
use rand::SeedableRng;
use rand::rngs::StdRng;

use super::coin_structure::coin::{
    Commitment, Info as CoinInfo, Nonce, Nullifier, ShieldedTokenType,
};
use super::coin_structure::contract::ContractAddress;
use super::coin_structure::transfer::Recipient;
use super::ledger::structure::{
    ProofMarker, StandardTransaction, Transaction as LedgerTransaction,
};
use super::storage::DefaultDB;
use super::storage::arena::Sp;
use super::storage::storage::{Array, HashMap};
use super::transient_crypto::commitment::{Pedersen, PureGeneratorPedersen};
use super::transient_crypto::curve::{EmbeddedGroupAffine, Fr};
use super::transient_crypto::proofs::Proof;
use super::zswap::keys::{SecretKeys, Seed};
use super::zswap::{CoinCiphertext, Offer as ShieldedCoins, Output, Transient};
use super::{LEDGER_VERSION, SEGMENT, Signature, real_bytes};

type Full = LedgerTransaction<Signature, ProofMarker, PureGeneratorPedersen, DefaultDB>;
type Standard = StandardTransaction<Signature, ProofMarker, PureGeneratorPedersen, DefaultDB>;

fn real_standard() -> Standard {
    match tagged_deserialize::<Full>(&mut &real_bytes()[..]).unwrap() {
        LedgerTransaction::Standard(standard) => standard,
        other => panic!("expected a standard transaction, got {other:?}"),
    }
}

fn commitment() -> Pedersen {
    real_standard()
        .intents
        .get(&SEGMENT)
        .unwrap()
        .binding_commitment
        .commitment
}

fn proof() -> Arc<Proof> {
    Arc::new(Proof(vec![0xab; 8]))
}

fn serialize_standard(standard: Standard) -> Vec<u8> {
    let mut out = Vec::new();
    tagged_serialize(&LedgerTransaction::Standard(standard), &mut out).unwrap();
    out
}

fn wallet_keys(seed_byte: u8) -> SecretKeys {
    SecretKeys::from(Seed::from([seed_byte; 32]))
}

fn coin_info(value: u128, token_type: [u8; 32], nonce: [u8; 32]) -> CoinInfo {
    CoinInfo {
        nonce: Nonce(HashOutput(nonce)),
        type_: ShieldedTokenType(HashOutput(token_type)),
        value,
    }
}

fn shielded_output(byte: u8, ciphertext: Option<CoinCiphertext>) -> Output<Proof, DefaultDB> {
    shielded_output_with_commitment(Commitment(HashOutput([byte; 32])), None, ciphertext)
}

fn shielded_output_with_commitment(
    coin_com: Commitment,
    contract_address: Option<ContractAddress>,
    ciphertext: Option<CoinCiphertext>,
) -> Output<Proof, DefaultDB> {
    Output {
        coin_com,
        value_commitment: commitment(),
        contract_address: contract_address.map(Sp::new),
        ciphertext: ciphertext.map(Sp::new),
        proof: proof(),
    }
}

fn shielded_transient(byte: u8, ciphertext: Option<CoinCiphertext>) -> Transient<Proof, DefaultDB> {
    shielded_transient_with_commitment(
        byte,
        Commitment(HashOutput([byte.wrapping_add(1); 32])),
        None,
        ciphertext,
    )
}

fn shielded_transient_with_commitment(
    byte: u8,
    coin_com: Commitment,
    contract_address: Option<ContractAddress>,
    ciphertext: Option<CoinCiphertext>,
) -> Transient<Proof, DefaultDB> {
    Transient {
        nullifier: Nullifier(HashOutput([byte; 32])),
        coin_com,
        value_commitment_input: commitment(),
        value_commitment_output: commitment(),
        contract_address: contract_address.map(Sp::new),
        ciphertext: ciphertext.map(Sp::new),
        proof_input: proof(),
        proof_output: proof(),
    }
}

fn shielded_offer(
    outputs: Vec<Output<Proof, DefaultDB>>,
    transients: Vec<Transient<Proof, DefaultDB>>,
) -> ShieldedCoins<Proof, DefaultDB> {
    ShieldedCoins {
        inputs: Array::new(),
        outputs: outputs.into(),
        transient: transients.into(),
        deltas: Array::new(),
    }
}

/// Builds a serialized transaction for this ledger version containing a single
/// guaranteed shielded output encrypted to `keys` with a matching commitment
/// for `keys.coin_public_key()`.
#[allow(dead_code)]
pub fn single_encrypted_output_tx(
    keys: &SecretKeys,
    value: u128,
    token_type: [u8; 32],
    nonce: [u8; 32],
) -> Vec<u8> {
    let mut rng = StdRng::from_seed([0x42; 32]);
    let coin = coin_info(value, token_type, nonce);
    let coin_com = coin.commitment(&Recipient::User(keys.coin_public_key()));
    let ct = CoinCiphertext::new(&mut rng, &coin, keys.enc_public_key());

    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(shielded_offer(
        vec![shielded_output_with_commitment(coin_com, None, Some(ct))],
        vec![],
    )));
    standard.fallible_coins = HashMap::new();
    serialize_standard(standard)
}

#[test]
fn encrypted_outputs_and_transients_are_found_with_their_position_and_coin_info() {
    let alice = wallet_keys(1);
    let bob = wallet_keys(2);
    let carol = wallet_keys(3);

    let mut rng = StdRng::from_seed([0x77; 32]);

    let alice_g_out = coin_info(1_234_567, [0x11; 32], [0xa1; 32]);
    let bob_g_out = coin_info(500, [0x22; 32], [0xb1; 32]);
    let bob_g_tr = coin_info(750, [0x23; 32], [0xb2; 32]);
    let alice_g_tr = coin_info(999, [0x12; 32], [0xa2; 32]);

    let alice_f5_out = coin_info(0, [0x13; 32], [0xa3; 32]);
    let bob_f9_out = coin_info(42, [0x24; 32], [0xb3; 32]);
    let alice_f9_tr = coin_info(u128::MAX, [0x14; 32], [0xa4; 32]);

    let encrypt = |rng: &mut StdRng, coin: &CoinInfo, keys: &SecretKeys| {
        CoinCiphertext::new(rng, coin, keys.enc_public_key())
    };

    let guaranteed = shielded_offer(
        vec![
            shielded_output(1, None),
            shielded_output(2, Some(encrypt(&mut rng, &alice_g_out, &alice))),
            shielded_output(3, Some(encrypt(&mut rng, &bob_g_out, &bob))),
        ],
        vec![
            shielded_transient(4, Some(encrypt(&mut rng, &bob_g_tr, &bob))),
            shielded_transient(5, Some(encrypt(&mut rng, &alice_g_tr, &alice))),
        ],
    );
    let fallible_5 = shielded_offer(
        vec![shielded_output(
            6,
            Some(encrypt(&mut rng, &alice_f5_out, &alice)),
        )],
        vec![shielded_transient(7, None)],
    );
    let fallible_9 = shielded_offer(
        vec![shielded_output(
            8,
            Some(encrypt(&mut rng, &bob_f9_out, &bob)),
        )],
        vec![shielded_transient(
            9,
            Some(encrypt(&mut rng, &alice_f9_tr, &alice)),
        )],
    );

    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(guaranteed));
    standard.fallible_coins = HashMap::new()
        .insert(9u16, fallible_9)
        .insert(5u16, fallible_5);

    let tx = read_transaction(&serialize_standard(standard)).unwrap();
    assert_eq!(tx.ledger_version, LEDGER_VERSION);
    assert_eq!(tx.shielded_offers.len(), 3);
    assert_eq!(
        (tx.shielded_offers[0].segment, tx.shielded_offers[0].part),
        (0, Part::Guaranteed)
    );
    assert_eq!(
        (tx.shielded_offers[1].segment, tx.shielded_offers[1].part),
        (5, Part::Fallible)
    );
    assert_eq!(
        (tx.shielded_offers[2].segment, tx.shielded_offers[2].part),
        (9, Part::Fallible)
    );

    let alice_vk = ViewingKey::from_bytes(alice.encryption_secret_key.repr()).unwrap();
    let bob_vk = ViewingKey::from_bytes(bob.encryption_secret_key.repr()).unwrap();
    let carol_vk = ViewingKey::from_bytes(carol.encryption_secret_key.repr()).unwrap();

    let alice_matches = alice_vk.match_transaction_unchecked(&tx).unwrap();
    assert_eq!(
        alice_matches,
        vec![
            DecryptedCoin {
                offer: 0,
                position: 1,
                kind: ShieldedCoinKind::Output,
                value: 1_234_567,
                token_type: [0x11; 32],
                nonce: [0xa1; 32],
            },
            DecryptedCoin {
                offer: 0,
                position: 1,
                kind: ShieldedCoinKind::Transient,
                value: 999,
                token_type: [0x12; 32],
                nonce: [0xa2; 32],
            },
            DecryptedCoin {
                offer: 1,
                position: 0,
                kind: ShieldedCoinKind::Output,
                value: 0,
                token_type: [0x13; 32],
                nonce: [0xa3; 32],
            },
            DecryptedCoin {
                offer: 2,
                position: 0,
                kind: ShieldedCoinKind::Transient,
                value: u128::MAX,
                token_type: [0x14; 32],
                nonce: [0xa4; 32],
            },
        ]
    );

    // Every returned `(offer, kind, position)` indexes back to a coin carrying
    // a ciphertext in `tx.shielded_offers`.
    for coin in &alice_matches {
        let offer = &tx.shielded_offers[coin.offer];
        match coin.kind {
            ShieldedCoinKind::Output => assert!(offer.outputs[coin.position].ciphertext.is_some()),
            ShieldedCoinKind::Transient => {
                assert!(offer.transients[coin.position].ciphertext.is_some())
            }
        }
    }

    let bob_matches = bob_vk.match_transaction_unchecked(&tx).unwrap();
    assert_eq!(
        bob_matches,
        vec![
            DecryptedCoin {
                offer: 0,
                position: 2,
                kind: ShieldedCoinKind::Output,
                value: 500,
                token_type: [0x22; 32],
                nonce: [0xb1; 32],
            },
            DecryptedCoin {
                offer: 0,
                position: 0,
                kind: ShieldedCoinKind::Transient,
                value: 750,
                token_type: [0x23; 32],
                nonce: [0xb2; 32],
            },
            DecryptedCoin {
                offer: 2,
                position: 0,
                kind: ShieldedCoinKind::Output,
                value: 42,
                token_type: [0x24; 32],
                nonce: [0xb3; 32],
            },
        ]
    );

    // An unrelated key finds nothing.
    assert_eq!(carol_vk.match_transaction_unchecked(&tx).unwrap(), vec![]);
}

#[test]
fn coins_without_a_ciphertext_are_skipped() {
    let alice = wallet_keys(1);
    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(shielded_offer(
        vec![shielded_output(1, None), shielded_output(2, None)],
        vec![shielded_transient(3, None)],
    )));
    standard.fallible_coins = HashMap::new();

    let tx = read_transaction(&serialize_standard(standard)).unwrap();
    let vk = ViewingKey::from_bytes(alice.encryption_secret_key.repr()).unwrap();

    assert_eq!(vk.match_transaction_unchecked(&tx).unwrap(), vec![]);
}

#[test]
fn real_transaction_without_shielded_offers_matches_nothing() {
    let tx = read_transaction(&real_bytes()).unwrap();
    assert_eq!(tx.ledger_version, LEDGER_VERSION);
    let vk = ViewingKey::from_bytes(wallet_keys(1).encryption_secret_key.repr()).unwrap();

    assert_eq!(vk.match_transaction_unchecked(&tx).unwrap(), vec![]);
}

#[test]
fn undeserializable_ciphertexts_are_skipped_without_error_or_panic() {
    let alice = wallet_keys(1);
    let mut rng = StdRng::from_seed([0x99; 32]);

    let valid_out = coin_info(10_000, [0x51; 32], [0xc1; 32]);
    let valid_tr = coin_info(20_000, [0x52; 32], [0xc2; 32]);
    let ct_out = CoinCiphertext::new(&mut rng, &valid_out, alice.enc_public_key());
    let ct_tr = CoinCiphertext::new(&mut rng, &valid_tr, alice.enc_public_key());

    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(shielded_offer(
        vec![shielded_output(1, Some(ct_out))],
        vec![shielded_transient(2, Some(ct_tr))],
    )));
    standard.fallible_coins = HashMap::new();

    let mut tx = read_transaction(&serialize_standard(standard)).unwrap();
    let valid_bytes = tx.shielded_offers[0].outputs[0].ciphertext.clone().unwrap();

    let tag_prefix = b"midnight:zswap-coin-ciphertext[v1]:";

    // Build a ciphertext whose challenge point is the identity element (rejected
    // by `CoinCiphertext::deserialize`).
    let mut identity_ct = tag_prefix.to_vec();
    Serializable::serialize(&EmbeddedGroupAffine::default(), &mut identity_ct).unwrap();
    for _ in 0..6 {
        Serializable::serialize(&Fr::from(0u64), &mut identity_ct).unwrap();
    }

    // Build a ciphertext with an invalid curve point encoding.
    let mut bad_point_ct = tag_prefix.to_vec();
    bad_point_ct.extend([0xff; 32]);
    for _ in 0..6 {
        Serializable::serialize(&Fr::from(0u64), &mut bad_point_ct).unwrap();
    }

    // Build a ciphertext with a valid point followed by non-canonical ScaleBigInt.
    let mut bad_scale_ct = tag_prefix.to_vec();
    Serializable::serialize(&EmbeddedGroupAffine::generator(), &mut bad_scale_ct).unwrap();
    bad_scale_ct.extend([0x01, 0x00]);

    // Build a valid ciphertext with trailing bytes.
    let mut trailing_ct = valid_bytes.clone();
    trailing_ct.extend([0xde, 0xad]);

    let mut bad_ciphertexts: Vec<Vec<u8>> = vec![
        vec![],
        b"garbage".to_vec(),
        b"midnight:wrong-tag[v1]:\x01\x02\x03".to_vec(),
        tag_prefix.to_vec(),
        identity_ct,
        bad_point_ct,
        bad_scale_ct,
        trailing_ct,
    ];
    // Include truncated slices of the valid ciphertext.
    for len in (0..valid_bytes.len())
        .step_by(19)
        .chain([valid_bytes.len() - 1])
    {
        bad_ciphertexts.push(valid_bytes[..len].to_vec());
    }

    let offer = &mut tx.shielded_offers[0];
    let bad_count = bad_ciphertexts.len();
    for bad in &bad_ciphertexts {
        offer.outputs.insert(
            0,
            ShieldedOutput {
                commitment: [0; 32],
                contract: None,
                ciphertext: Some(bad.clone()),
            },
        );
        offer.transients.insert(
            0,
            ShieldedTransient {
                nullifier: [0; 32],
                commitment: [0; 32],
                contract: None,
                ciphertext: Some(bad.clone()),
            },
        );
    }

    let vk = ViewingKey::from_bytes(alice.encryption_secret_key.repr()).unwrap();
    let matched = vk.match_transaction_unchecked(&tx).unwrap();

    // Every bad ciphertext was skipped; only the valid output and valid
    // transient (now shifted to index `bad_count`) were decrypted.
    assert_eq!(
        matched,
        vec![
            DecryptedCoin {
                offer: 0,
                position: bad_count,
                kind: ShieldedCoinKind::Output,
                value: 10_000,
                token_type: [0x51; 32],
                nonce: [0xc1; 32],
            },
            DecryptedCoin {
                offer: 0,
                position: bad_count,
                kind: ShieldedCoinKind::Transient,
                value: 20_000,
                token_type: [0x52; 32],
                nonce: [0xc2; 32],
            },
        ]
    );
}

#[test]
fn lying_ciphertext_is_rejected_by_match_transaction_for_owner() {
    let victim = wallet_keys(10);
    let victim_cpk = victim.coin_public_key();
    let mut rng = StdRng::from_seed([0xaa; 32]);

    let real_coin = coin_info(1, [0x11; 32], [0x22; 32]);
    let lying_coin = coin_info(1_000_000, [0x11; 32], [0x22; 32]);

    let real_commitment = real_coin.commitment(&Recipient::User(victim_cpk));
    let lying_ct = CoinCiphertext::new(&mut rng, &lying_coin, victim.enc_public_key());

    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(shielded_offer(
        vec![shielded_output_with_commitment(
            real_commitment,
            None,
            Some(lying_ct),
        )],
        vec![],
    )));
    standard.fallible_coins = HashMap::new();

    let tx = read_transaction(&serialize_standard(standard)).unwrap();
    let vk = ViewingKey::from_bytes(victim.encryption_secret_key.repr()).unwrap();

    // Unchecked matching still returns what the sender encrypted.
    assert_eq!(
        vk.match_transaction_unchecked(&tx).unwrap(),
        vec![DecryptedCoin {
            offer: 0,
            position: 0,
            kind: ShieldedCoinKind::Output,
            value: 1_000_000,
            token_type: [0x11; 32],
            nonce: [0x22; 32],
        }]
    );

    // Owner-checked matching skips the coin because the decrypted plaintext
    // does not commit to the on-chain commitment for the owner's coin public key.
    assert_eq!(
        vk.match_transaction_for_owner(&tx, victim_cpk.0.0).unwrap(),
        vec![]
    );
}

#[test]
fn lying_transient_ciphertext_is_rejected_by_match_transaction_for_owner() {
    let victim = wallet_keys(11);
    let victim_cpk = victim.coin_public_key();
    let mut rng = StdRng::from_seed([0xab; 32]);

    let real_coin = coin_info(1, [0x12; 32], [0x23; 32]);
    let lying_coin = coin_info(1_000_000, [0x12; 32], [0x23; 32]);

    let real_commitment = real_coin.commitment(&Recipient::User(victim_cpk));
    let lying_ct = CoinCiphertext::new(&mut rng, &lying_coin, victim.enc_public_key());

    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(shielded_offer(
        vec![],
        vec![shielded_transient_with_commitment(
            1,
            real_commitment,
            None,
            Some(lying_ct),
        )],
    )));
    standard.fallible_coins = HashMap::new();

    let tx = read_transaction(&serialize_standard(standard)).unwrap();
    let vk = ViewingKey::from_bytes(victim.encryption_secret_key.repr()).unwrap();

    assert_eq!(
        vk.match_transaction_unchecked(&tx).unwrap(),
        vec![DecryptedCoin {
            offer: 0,
            position: 0,
            kind: ShieldedCoinKind::Transient,
            value: 1_000_000,
            token_type: [0x12; 32],
            nonce: [0x23; 32],
        }]
    );
    assert_eq!(
        vk.match_transaction_for_owner(&tx, victim_cpk.0.0).unwrap(),
        vec![]
    );
}

#[test]
fn honest_output_and_transient_are_returned_for_owner() {
    let alice = wallet_keys(20);
    let alice_cpk = alice.coin_public_key();
    let mut rng = StdRng::from_seed([0xbb; 32]);

    let honest_out = coin_info(123_456, [0x31; 32], [0xd1; 32]);
    let honest_tr = coin_info(654_321, [0x32; 32], [0xd2; 32]);
    let contract_out = coin_info(999_999, [0x33; 32], [0xd3; 32]);
    let contract_addr = ContractAddress(HashOutput([0x99; 32]));

    let out_com = honest_out.commitment(&Recipient::User(alice_cpk));
    let tr_com = honest_tr.commitment(&Recipient::User(alice_cpk));
    let contract_com = contract_out.commitment(&Recipient::Contract(contract_addr));

    let out_ct = CoinCiphertext::new(&mut rng, &honest_out, alice.enc_public_key());
    let tr_ct = CoinCiphertext::new(&mut rng, &honest_tr, alice.enc_public_key());
    let contract_ct = CoinCiphertext::new(&mut rng, &contract_out, alice.enc_public_key());

    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(shielded_offer(
        vec![
            shielded_output_with_commitment(out_com, None, Some(out_ct)),
            shielded_output_with_commitment(contract_com, Some(contract_addr), Some(contract_ct)),
        ],
        vec![shielded_transient_with_commitment(
            1,
            tr_com,
            None,
            Some(tr_ct),
        )],
    )));
    standard.fallible_coins = HashMap::new();

    let tx = read_transaction(&serialize_standard(standard)).unwrap();
    let vk = ViewingKey::from_bytes(alice.encryption_secret_key.repr()).unwrap();

    // Unchecked matching returns all three ciphertexts (including the contract output).
    assert_eq!(vk.match_transaction_unchecked(&tx).unwrap().len(), 3);

    // Owner-checked matching returns only the honest user output and transient,
    // skipping the contract-owned output whose commitment is for a contract.
    assert_eq!(
        vk.match_transaction_for_owner(&tx, alice_cpk.0.0).unwrap(),
        vec![
            DecryptedCoin {
                offer: 0,
                position: 0,
                kind: ShieldedCoinKind::Output,
                value: 123_456,
                token_type: [0x31; 32],
                nonce: [0xd1; 32],
            },
            DecryptedCoin {
                offer: 0,
                position: 0,
                kind: ShieldedCoinKind::Transient,
                value: 654_321,
                token_type: [0x32; 32],
                nonce: [0xd2; 32],
            },
        ]
    );
}

#[test]
fn wrong_coin_public_key_returns_nothing() {
    let alice = wallet_keys(30);
    let bob = wallet_keys(31);
    let alice_cpk = alice.coin_public_key();
    let bob_cpk = bob.coin_public_key();
    assert_ne!(alice_cpk, bob_cpk);

    let mut rng = StdRng::from_seed([0xcc; 32]);
    let honest_out = coin_info(500, [0x41; 32], [0xe1; 32]);
    let honest_tr = coin_info(700, [0x42; 32], [0xe2; 32]);

    let out_com = honest_out.commitment(&Recipient::User(alice_cpk));
    let tr_com = honest_tr.commitment(&Recipient::User(alice_cpk));
    let out_ct = CoinCiphertext::new(&mut rng, &honest_out, alice.enc_public_key());
    let tr_ct = CoinCiphertext::new(&mut rng, &honest_tr, alice.enc_public_key());

    let mut standard = real_standard();
    standard.guaranteed_coins = Some(Sp::new(shielded_offer(
        vec![shielded_output_with_commitment(out_com, None, Some(out_ct))],
        vec![shielded_transient_with_commitment(
            1,
            tr_com,
            None,
            Some(tr_ct),
        )],
    )));
    standard.fallible_coins = HashMap::new();

    let tx = read_transaction(&serialize_standard(standard)).unwrap();
    let alice_vk = ViewingKey::from_bytes(alice.encryption_secret_key.repr()).unwrap();

    // Another user's coin public key matches nothing.
    assert_eq!(
        alice_vk
            .match_transaction_for_owner(&tx, bob_cpk.0.0)
            .unwrap(),
        vec![]
    );

    // Even a single-bit change in Alice's coin public key matches nothing.
    let mut perturbed_cpk = alice_cpk.0.0;
    perturbed_cpk[0] ^= 1;
    assert_eq!(
        alice_vk
            .match_transaction_for_owner(&tx, perturbed_cpk)
            .unwrap(),
        vec![]
    );
}
