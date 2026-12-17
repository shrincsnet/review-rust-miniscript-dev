// SPDX-License-Identifier: CC0-1.0

//! A plain key-path `tr()` descriptor must not be reported as having a mux leaf, so that
//! exporters can safely use `Tr::has_mux_leaf` to tell it apart from mux-leaf descriptors.

use std::str::FromStr;

use miniscript::{Descriptor, DescriptorPublicKey};

#[test]
fn plain_tr_descriptor_has_no_mux_leaf() {
    let s = "tr(xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/0/*)";
    let desc = Descriptor::<DescriptorPublicKey>::from_str(s).expect("valid tr descriptor");
    match desc {
        Descriptor::Tr(tr) => assert!(!tr.has_mux_leaf()),
        _ => panic!("expected a tr descriptor"),
    }
}
