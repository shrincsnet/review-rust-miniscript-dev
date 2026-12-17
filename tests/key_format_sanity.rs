use core::str::FromStr;

use miniscript::bitcoin::PublicKey;
use miniscript::Descriptor;

const UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
const COMPRESSED: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

// Either parsing rejects the descriptor or the sanity check does.
fn assert_rejected(s: &str) {
    if let Ok(desc) = Descriptor::<PublicKey>::from_str(s) {
        assert!(desc.sanity_check().is_err(), "{} should be rejected", s);
    }
}

#[test]
fn uncompressed_key_in_wsh_pkh_is_rejected() {
    assert_rejected(&format!("wsh(pkh({}))", UNCOMPRESSED));
}

#[test]
fn uncompressed_key_in_tr_is_rejected() {
    assert_rejected(&format!("tr({})", UNCOMPRESSED));
}

#[test]
fn compressed_key_in_wsh_pkh_is_accepted() {
    let desc = Descriptor::<PublicKey>::from_str(&format!("wsh(pkh({}))", COMPRESSED)).unwrap();
    desc.sanity_check().unwrap();
}
