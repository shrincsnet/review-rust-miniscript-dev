// SPDX-License-Identifier: CC0-1.0

//! Regression test for parsing descriptors with a long derivation path
//! followed by a wide multipath step.

use std::str::FromStr;

use miniscript::{Descriptor, DescriptorPublicKey};

const XPUB: &str = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";

#[test]
fn large_multipath_descriptor_splits_correctly() {
    // d plain derivation steps followed by one multipath step with m indices.
    let d = 200;
    let m = 200;

    let indices: Vec<String> = (0..m).map(|i| i.to_string()).collect();
    let desc_str = format!("tr({}{}/<{}>)", XPUB, "/0".repeat(d), indices.join(";"));

    let desc = Descriptor::<DescriptorPublicKey>::from_str(&desc_str).unwrap();
    let singles = desc.into_single_descriptors().unwrap();
    assert_eq!(singles.len(), m);

    for (i, single) in singles.iter().enumerate() {
        let expected = format!("tr({}{}/{})", XPUB, "/0".repeat(d), i);
        let expected = Descriptor::<DescriptorPublicKey>::from_str(&expected).unwrap();
        assert_eq!(single, &expected);
    }
}
