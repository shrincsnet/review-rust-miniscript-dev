use bitcoin::{absolute, Script, ScriptBuf, Sequence, Witness};
use miniscript::Interpreter;

fn p2wsh_spk(script: &[u8]) -> ScriptBuf {
    let hash = Script::from_bytes(script).wscript_hash();
    ScriptBuf::new_p2wsh(&hash)
}

#[test]
fn p2wsh_rejects_single_byte_one_as_script() {
    // The real script is [0x01]; the commitment is to the canonical TRUE script [0x51].
    let spk = p2wsh_spk(&[0x51]);
    let witness = Witness::from_slice(&[vec![0x01u8]]);
    let res = Interpreter::from_txdata(
        &spk,
        Script::new(),
        &witness,
        Sequence::ZERO,
        absolute::LockTime::ZERO,
    );
    assert!(res.is_err());
}

#[test]
fn p2wsh_rejects_empty_item_as_script() {
    // The real script is empty; the commitment is to the canonical FALSE script [0x00].
    let spk = p2wsh_spk(&[0x00]);
    let witness = Witness::from_slice(&[Vec::<u8>::new()]);
    let res = Interpreter::from_txdata(
        &spk,
        Script::new(),
        &witness,
        Sequence::ZERO,
        absolute::LockTime::ZERO,
    );
    assert!(res.is_err());
}
