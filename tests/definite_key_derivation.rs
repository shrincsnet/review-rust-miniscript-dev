// SPDX-License-Identifier: CC0-1.0

//! Deriving a definite key must return an error, not panic, on hardened steps.

use core::str::FromStr;

use miniscript::bitcoin::bip32;
use miniscript::descriptor::{ConversionError, DescriptorPublicKey, DescriptorXKey, Wildcard};

const XPUB: &str = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";

fn key_with_path(path: &str, wildcard: Wildcard) -> DescriptorPublicKey {
    DescriptorPublicKey::XPub(DescriptorXKey {
        origin: None,
        xkey: bip32::Xpub::from_str(XPUB).unwrap(),
        derivation_path: bip32::DerivationPath::from_str(path).unwrap(),
        wildcard,
    })
}

#[test]
fn hardened_step_with_wildcard_returns_error() {
    let key = key_with_path("m/0'", Wildcard::Unhardened);
    assert!(key.has_hardened_step());
    assert_eq!(key.at_derivation_index(0), Err(ConversionError::HardenedChild));
}

#[test]
fn hardened_step_without_wildcard_returns_error() {
    let key = key_with_path("m/0'", Wildcard::None);
    assert!(key.has_hardened_step());
    assert_eq!(key.at_derivation_index(0), Err(ConversionError::HardenedChild));
}

#[test]
fn hardened_index_on_unhardened_wildcard_returns_error() {
    let key = key_with_path("m/0", Wildcard::Unhardened);
    assert!(!key.has_hardened_step());
    assert_eq!(key.at_derivation_index(1 << 31), Err(ConversionError::HardenedChild));
}

#[test]
fn hardened_wildcard_is_not_a_hardened_step() {
    let key = key_with_path("m/0", Wildcard::Hardened);
    assert!(!key.has_hardened_step());
}
