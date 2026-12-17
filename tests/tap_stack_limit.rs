// SPDX-License-Identifier: CC0-1.0

//! Boundary tests for the Tapscript stack-size limit applied to `multi_a`.

use std::str::FromStr;

use miniscript::bitcoin::secp256k1::{self, XOnlyPublicKey};
use miniscript::{Miniscript, Tap};

fn x_only_keys(n: usize) -> Vec<XOnlyPublicKey> {
    let secp = secp256k1::Secp256k1::new();
    let mut sk = [0u8; 32];
    (1..=n)
        .map(|i| {
            sk[0] = i as u8;
            sk[1] = (i >> 8) as u8;
            sk[2] = (i >> 16) as u8;
            let secret = secp256k1::SecretKey::from_slice(&sk[..]).expect("valid secret key");
            secp256k1::PublicKey::from_secret_key(&secp, &secret)
                .x_only_public_key()
                .0
        })
        .collect()
}

fn multi_a_str(k: usize, n: usize) -> String {
    let keys: Vec<String> = x_only_keys(n).iter().map(|k| k.to_string()).collect();
    format!("multi_a({},{})", k, keys.join(","))
}

#[test]
fn multi_a_999_keys_is_accepted() {
    let s = multi_a_str(500, 999);
    Miniscript::<XOnlyPublicKey, Tap>::from_str(&s).expect("999-key multi_a is valid");
}

#[test]
fn multi_a_1000_keys_is_rejected() {
    let s = multi_a_str(500, 1000);
    assert!(Miniscript::<XOnlyPublicKey, Tap>::from_str(&s).is_err());
}
