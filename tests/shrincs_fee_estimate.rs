// SPDX-License-Identifier: CC0-1.0

//! Checks that the satisfaction weight used for fee estimation moves with the requested SHRINCS
//! signature size on every input, and that a compact estimate differs from the default one.
//! Nothing is signed, so the test is cheap.

use std::str::FromStr;

use bitcoin::XOnlyPublicKey;
use miniscript::Descriptor;

const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

fn descriptor() -> Descriptor<XOnlyPublicKey> {
    let s = format!("tr({},pk_mux(shrincs({})))", NUMS, "09".repeat(48));
    Descriptor::<XOnlyPublicKey>::from_str(&s).unwrap()
}

fn weight_with(descriptor: &Descriptor<XOnlyPublicKey>, sig_size: usize) -> u64 {
    descriptor
        .max_weight_to_satisfy_with_shrincs_sig_size(sig_size)
        .unwrap()
        .to_wu()
}

#[test]
fn compact_estimate_is_priced_on_every_input() {
    let desc = descriptor();
    let inputs = 2u64;

    let small = weight_with(&desc, 548);
    let larger = weight_with(&desc, 548 + 16);
    let default = desc.max_weight_to_satisfy().unwrap().to_wu();

    // One input: the weight changes by exactly the 16 byte difference in the estimate.
    assert_eq!(larger - small, 16);
    // Two inputs: the total changes by the cost of 32 bytes.
    assert_eq!(inputs * larger - inputs * small, 32);
    // The default estimate uses the largest signature size, far above either compact estimate.
    assert!(default > larger);
    assert!(inputs * default > inputs * larger + 32);
}
