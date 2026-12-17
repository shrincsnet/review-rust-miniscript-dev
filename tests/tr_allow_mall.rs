// SPDX-License-Identifier: CC0-1.0

//! Checks that the malleable and non-malleable Taproot satisfaction entry points
//! both complete a simple script-path spend.

use std::collections::BTreeMap;
use std::str::FromStr;

use miniscript::bitcoin::key::XOnlyPublicKey;
use miniscript::bitcoin::taproot::{LeafVersion, Signature, TapLeafHash};
use miniscript::descriptor::Tr;
use miniscript::{Miniscript, Tap};

const INTERNAL: &str = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115";
const LEAF_KEY: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

#[test]
fn script_path_spend_works_in_both_modes() {
    let tr = Tr::<XOnlyPublicKey>::from_str(&format!("tr({},pk({}))", INTERNAL, LEAF_KEY))
        .unwrap();
    let key = XOnlyPublicKey::from_str(LEAF_KEY).unwrap();
    let ms = Miniscript::<XOnlyPublicKey, Tap>::from_str(&format!("pk({})", LEAF_KEY)).unwrap();
    let leaf_hash = TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript);

    let sig = Signature::from_slice(&[1u8; 64]).unwrap();
    let mut sigs = BTreeMap::new();
    sigs.insert((key, leaf_hash), sig);

    let (wit, script_sig) = tr.get_satisfaction(&sigs).unwrap();
    let (wit_mall, script_sig_mall) = tr.get_satisfaction_mall(&sigs).unwrap();

    // signature, leaf script and control block
    assert_eq!(wit.len(), 3);
    assert!(script_sig.is_empty());
    assert_eq!(wit, wit_mall);
    assert_eq!(script_sig, script_sig_mall);
}
