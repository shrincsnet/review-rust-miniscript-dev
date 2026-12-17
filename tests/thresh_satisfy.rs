// SPDX-License-Identifier: CC0-1.0

//! Tests for satisfying `thresh` and `multi` fragments with partial or excess signatures.

use std::collections::BTreeMap;
use std::str::FromStr;

use miniscript::bitcoin::ecdsa::Signature;
use miniscript::bitcoin::secp256k1::{self, Message, Secp256k1, SecretKey};
use miniscript::bitcoin::sighash::EcdsaSighashType;
use miniscript::bitcoin::PublicKey;
use miniscript::{Miniscript, Segwitv0};

fn key_and_sig(byte: u8) -> (PublicKey, Signature) {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[byte; 32]).unwrap();
    let pk = PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, &sk));
    let msg = Message::from_digest_slice(&[7u8; 32]).unwrap();
    let signature = secp.sign_ecdsa(&msg, &sk);
    (pk, Signature { signature, sighash_type: EcdsaSighashType::All })
}

#[test]
fn thresh_with_enough_signatures_is_satisfiable() {
    let (k1, s1) = key_and_sig(1);
    let (k2, s2) = key_and_sig(2);
    let (k3, _) = key_and_sig(3);
    let ms = Miniscript::<PublicKey, Segwitv0>::from_str(&format!(
        "thresh(2,pk({}),s:pk({}),s:pk({}))",
        k1, k2, k3
    ))
    .unwrap();

    let mut sigs = BTreeMap::new();
    sigs.insert(k1, s1);
    sigs.insert(k2, s2);

    let witness = ms.satisfy(&sigs).expect("two of three signatures is enough");
    assert_eq!(witness.len(), 3);
}

#[test]
fn thresh_with_too_few_signatures_is_not_satisfiable() {
    let (k1, s1) = key_and_sig(1);
    let (k2, _) = key_and_sig(2);
    let (k3, _) = key_and_sig(3);
    let ms = Miniscript::<PublicKey, Segwitv0>::from_str(&format!(
        "thresh(2,pk({}),s:pk({}),s:pk({}))",
        k1, k2, k3
    ))
    .unwrap();

    let mut sigs = BTreeMap::new();
    sigs.insert(k1, s1);

    assert!(ms.satisfy(&sigs).is_err());
}

#[test]
fn multi_with_excess_signatures_uses_exactly_k() {
    let (k1, s1) = key_and_sig(1);
    let (k2, s2) = key_and_sig(2);
    let (k3, s3) = key_and_sig(3);
    let ms = Miniscript::<PublicKey, Segwitv0>::from_str(&format!(
        "multi(2,{},{},{})",
        k1, k2, k3
    ))
    .unwrap();

    let mut sigs = BTreeMap::new();
    sigs.insert(k1, s1);
    sigs.insert(k2, s2);
    sigs.insert(k3, s3);

    let witness = ms.satisfy(&sigs).expect("all signatures available");
    // Dummy element for CHECKMULTISIG plus exactly k signatures.
    assert_eq!(witness.len(), 3);
    assert!(witness[0].is_empty());
    let all = [s1.to_vec(), s2.to_vec(), s3.to_vec()];
    for item in &witness[1..] {
        assert!(all.contains(item));
    }
}
