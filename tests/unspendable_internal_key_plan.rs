// SPDX-License-Identifier: CC0-1.0

//! A taproot internal key that nobody can sign for must never be planned as a key-path spend.

use std::str::FromStr;

use miniscript::plan::Assets;
use miniscript::{DefiniteDescriptorKey, Descriptor, DescriptorPublicKey};

const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const LEAF_KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

#[test]
fn plan_uses_script_path_when_internal_key_is_unspendable() {
    let desc =
        Descriptor::<DefiniteDescriptorKey>::from_str(&format!("tr({},pk({}))", NUMS, LEAF_KEY))
            .unwrap();

    // The assets (wrongly) claim to be able to sign for both the NUMS key and the leaf key.
    let assets = Assets::new().add(vec![
        DescriptorPublicKey::from_str(NUMS).unwrap(),
        DescriptorPublicKey::from_str(LEAF_KEY).unwrap(),
    ]);

    let plan = desc.plan(&assets).unwrap();

    // A key-path spend would be a single signature element. A script-path spend is
    // signature + leaf script + control block.
    assert_eq!(plan.witness_template().len(), 3);
}
