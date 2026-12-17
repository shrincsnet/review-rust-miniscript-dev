use std::str::FromStr;

use miniscript::descriptor::{DerivPaths, DescriptorPublicKey, DescriptorSecretKey};

const XPUB: &str = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";
const WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

#[test]
fn wif_key_keeps_origin() {
    let s = format!("[78412e3a/44'/0'/0']{}", WIF);
    let key = DescriptorSecretKey::from_str(&s).unwrap();
    match &key {
        DescriptorSecretKey::Single(sk) => assert!(sk.origin.is_some()),
        _ => panic!("expected a single key"),
    }
    assert_eq!(key.to_string(), s);
}

#[test]
fn origin_rejects_control_characters() {
    for ch in [0x14u8, 0x1b, 0x1f, 0x7f] {
        let s = format!("{}{}", ch as char, WIF);
        let err = DescriptorSecretKey::from_str(&s).unwrap_err();
        assert_eq!(err.to_string(), "Encountered an unprintable character");
    }
}

#[test]
fn multipath_roundtrip() {
    for suffix in ["/<0;1>/*", "/<0;1;2>/*", "/0/<0;1;2;3>"] {
        let s = format!("{}{}", XPUB, suffix);
        let key = DescriptorPublicKey::from_str(&s).unwrap();
        assert!(key.is_multipath());
        assert_eq!(key.to_string(), s);
    }
}

#[test]
fn multipath_rejects_duplicate_indices() {
    for suffix in ["/<0;0;1>/*", "/<0;1;0>/*", "/<1;1>/*"] {
        let s = format!("{}{}", XPUB, suffix);
        assert!(DescriptorPublicKey::from_str(&s).is_err());
    }
}

#[test]
fn deriv_paths_new_validates_lengths() {
    use bitcoin::bip32::DerivationPath;

    let a = DerivationPath::from_str("m/0").unwrap();
    let b = DerivationPath::from_str("m/0/1").unwrap();
    let c = DerivationPath::from_str("m/1").unwrap();

    assert!(DerivPaths::new(vec![]).is_none());
    assert!(DerivPaths::new(vec![a.clone(), b]).is_none());
    assert!(DerivPaths::new(vec![a.clone(), a.clone()]).is_none());
    assert!(DerivPaths::new(vec![a, c]).is_some());
}
