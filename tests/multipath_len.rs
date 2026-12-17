// SPDX-License-Identifier: CC0-1.0

//! Descriptors whose multipath keys have different numbers of derivation
//! paths must be rejected when parsing.

use std::str::FromStr;

use miniscript::descriptor::DescriptorPublicKey;
use miniscript::{Descriptor, Miniscript, Segwitv0};

const X: &str = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";

#[test]
fn miniscript_mismatched_multipath_lengths_rejected() {
    let ok = format!("multi(2,{x}/<0;1>/*,{x}/1/<0;1>/*)", x = X);
    assert!(Miniscript::<DescriptorPublicKey, Segwitv0>::from_str(&ok).is_ok());

    let bad = format!("multi(2,{x}/<0;1>/*,{x}/1/<0;1;2>/*)", x = X);
    assert!(Miniscript::<DescriptorPublicKey, Segwitv0>::from_str(&bad).is_err());
}

#[test]
fn tr_mismatched_multipath_lengths_rejected() {
    let ok = format!("tr({x}/<0;1>/*,pk({x}/1/<0;1>/*))", x = X);
    assert!(Descriptor::<DescriptorPublicKey>::from_str(&ok).is_ok());

    // Internal key and leaf disagree.
    let bad = format!("tr({x}/<0;1>/*,pk({x}/1/<0;1;2>/*))", x = X);
    assert!(Descriptor::<DescriptorPublicKey>::from_str(&bad).is_err());

    // Two leaves disagree.
    let bad_leaves = format!("tr({x}/<0;1>/*,{{pk({x}/1/<0;1>/*),pk({x}/2/<0;1;2>/*)}})", x = X);
    assert!(Descriptor::<DescriptorPublicKey>::from_str(&bad_leaves).is_err());
}
