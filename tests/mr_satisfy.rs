// SPDX-License-Identifier: CC0-1.0

//! `MrLeaf::satisfy` with more signatures than the threshold of a `multi_mr` leaf.

use miniscript::bitcoin::taproot::TapLeafHash;
use miniscript::descriptor::{MrKey, MrLeaf, P521Pk};
use miniscript::Satisfier;

struct SigSet(Vec<(MrKey, Vec<u8>)>);

impl Satisfier<miniscript::bitcoin::PublicKey> for SigSet {
    fn lookup_mr_sig(&self, key: &MrKey, _leaf_hash: &TapLeafHash) -> Option<Vec<u8>> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, sig)| sig.clone())
    }
}

fn key(byte: u8) -> MrKey { MrKey::P521(P521Pk::from_bytes([byte; 66])) }

#[test]
fn multi_mr_satisfy_keeps_k_smallest_signatures() {
    let keys = vec![key(1), key(2), key(3)];
    let leaf = MrLeaf::multi(2, keys.clone()).unwrap();

    let sig0 = vec![0xa0; 10];
    let sig1 = vec![0xa1; 5];
    let sig2 = vec![0xa2; 7];
    let satisfier = SigSet(vec![
        (keys[0], sig0),
        (keys[1], sig1.clone()),
        (keys[2], sig2.clone()),
    ]);

    let items = leaf
        .satisfy::<miniscript::bitcoin::PublicKey, _>(&satisfier)
        .expect("three signatures satisfy a 2-of-3 leaf");

    // The signature of the first key is the top of the stack, so items are in reverse key order.
    // The largest signature (the first key's) is dropped and replaced by an empty item.
    assert_eq!(items, vec![sig2, sig1, Vec::new()]);
}

#[test]
fn multi_mr_satisfy_needs_k_signatures() {
    let keys = vec![key(1), key(2), key(3)];
    let leaf = MrLeaf::multi(2, keys.clone()).unwrap();
    let satisfier = SigSet(vec![(keys[1], vec![0xa1; 5])]);
    assert!(leaf
        .satisfy::<miniscript::bitcoin::PublicKey, _>(&satisfier)
        .is_none());
}
