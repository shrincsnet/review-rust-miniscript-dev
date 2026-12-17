// SPDX-License-Identifier: CC0-1.0

//! Tests that `mr({...})` descriptors need exactly two children in every brace group.

use std::str::FromStr;

use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey};

fn leaf(byte: &str) -> String { format!("pk_mr(shrincs({}))", byte.repeat(48)) }

#[test]
fn mr_two_children_parses() {
    let s = format!("mr({{{},{}}})", leaf("11"), leaf("22"));
    let desc = Descriptor::<DescriptorPublicKey>::from_str(&s).expect("two leaves are valid");
    assert_eq!(desc.desc_type(), DescriptorType::Mr);
}

#[test]
fn mr_one_child_is_an_error() {
    let s = format!("mr({{{}}})", leaf("11"));
    assert!(Descriptor::<DescriptorPublicKey>::from_str(&s).is_err());
}

#[test]
fn mr_three_children_is_an_error() {
    let s = format!("mr({{{},{},{}}})", leaf("11"), leaf("22"), leaf("33"));
    assert!(Descriptor::<DescriptorPublicKey>::from_str(&s).is_err());
}
