// SPDX-License-Identifier: CC0-1.0

//! Checks that `PsbtInputSatisfier` resolves Taproot raw pubkey hashes from `tap_key_origins`.

use core::str::FromStr;

use miniscript::bitcoin::bip32::{DerivationPath, Fingerprint};
use miniscript::bitcoin::hashes::{hash160, Hash};
use miniscript::bitcoin::psbt::Psbt;
use miniscript::bitcoin::secp256k1::XOnlyPublicKey;
use miniscript::bitcoin::{absolute, transaction, Transaction, TxIn};
use miniscript::psbt::PsbtInputSatisfier;
use miniscript::Satisfier;

fn empty_psbt() -> Psbt {
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![],
    };
    Psbt::from_unsigned_tx(tx).unwrap()
}

#[test]
fn lookup_raw_pkh_x_only_pk_uses_tap_key_origins() {
    let x_only = XOnlyPublicKey::from_str(
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .unwrap();
    let pkh = hash160::Hash::hash(&x_only.serialize());

    // Without tap_key_origins the key stays unavailable.
    let mut psbt = empty_psbt();
    {
        let sat = PsbtInputSatisfier::new(&psbt, 0);
        assert_eq!(Satisfier::<bitcoin_pk::Pk>::lookup_raw_pkh_x_only_pk(&sat, &pkh), None);
    }

    // With tap_key_origins populated the key is found.
    psbt.inputs[0]
        .tap_key_origins
        .insert(x_only, (vec![], (Fingerprint::default(), DerivationPath::default())));
    let sat = PsbtInputSatisfier::new(&psbt, 0);
    assert_eq!(
        Satisfier::<bitcoin_pk::Pk>::lookup_raw_pkh_x_only_pk(&sat, &pkh),
        Some(x_only)
    );

    // An unrelated hash does not match.
    let other = hash160::Hash::hash(b"unrelated");
    assert_eq!(Satisfier::<bitcoin_pk::Pk>::lookup_raw_pkh_x_only_pk(&sat, &other), None);
}

mod bitcoin_pk {
    pub type Pk = miniscript::bitcoin::PublicKey;
}
