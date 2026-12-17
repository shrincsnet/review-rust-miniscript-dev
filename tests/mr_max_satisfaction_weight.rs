// SPDX-License-Identifier: CC0-1.0

//! The deprecated `max_satisfaction_weight` must count the witness stack length byte for `mr()`.

#![allow(deprecated)]

use std::str::FromStr;

use miniscript::{Descriptor, DescriptorPublicKey};

#[test]
fn mr_max_satisfaction_weight_counts_stack_length_byte() {
    let a = "11".repeat(48);
    let b = "22".repeat(48);
    let s = format!("mr({{pk_mr(shrincs({})),pk_mr(shrincs({}))}})", a, b);
    let desc = Descriptor::<DescriptorPublicKey>::from_str(&s).unwrap();

    let to_satisfy = desc.max_weight_to_satisfy().unwrap().to_wu() as usize;
    assert_eq!(desc.max_satisfaction_weight().unwrap(), to_satisfy + 5);
}
