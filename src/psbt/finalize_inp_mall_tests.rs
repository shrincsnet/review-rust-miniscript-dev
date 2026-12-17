// SPDX-License-Identifier: CC0-1.0

//! Tests for the single-input malleable finalizers.

use core::str::FromStr;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::opcodes::all::{
    OP_CHECKSIG, OP_ELSE, OP_ENDIF, OP_EQUAL, OP_EQUALVERIFY, OP_IF, OP_SHA256, OP_SIZE,
};
use bitcoin::psbt::Psbt;
use bitcoin::script::Builder;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{absolute, transaction, Amount, PublicKey, ScriptBuf, Transaction, TxIn, TxOut};

use super::PsbtExt;

// Builds a p2wsh PSBT spending `or_i(pk(A), sha256(H))` where only the preimage for H is
// known. The only available satisfaction does not need a signature, so it is malleable.
fn psbt_with_malleable_satisfaction() -> Psbt {
    let pk = PublicKey::from_str(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .unwrap();
    let preimage = [0x42u8; 32];
    let hash = sha256::Hash::hash(&preimage);

    let witness_script = Builder::new()
        .push_opcode(OP_IF)
        .push_key(&pk)
        .push_opcode(OP_CHECKSIG)
        .push_opcode(OP_ELSE)
        .push_opcode(OP_SIZE)
        .push_int(32)
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(OP_SHA256)
        .push_slice(hash.to_byte_array())
        .push_opcode(OP_EQUAL)
        .push_opcode(OP_ENDIF)
        .into_script();

    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut { value: Amount::from_sat(9_000), script_pubkey: ScriptBuf::new() }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo =
        Some(TxOut { value: Amount::from_sat(10_000), script_pubkey: witness_script.to_p2wsh() });
    psbt.inputs[0].witness_script = Some(witness_script);
    psbt.inputs[0]
        .sha256_preimages
        .insert(hash, preimage.to_vec());
    psbt
}

#[test]
fn finalize_inp_mall_mut_allows_malleable_satisfaction() {
    let secp = Secp256k1::verification_only();
    let psbt = psbt_with_malleable_satisfaction();

    let mut single = psbt.clone();
    single
        .finalize_inp_mall_mut(&secp, 0)
        .expect("malleable satisfaction should be accepted");

    let mut all = psbt;
    all.finalize_mall_mut(&secp).unwrap();

    assert_eq!(single, all);
    single.extract(&secp).unwrap();
}

#[test]
fn finalize_inp_mall_allows_malleable_satisfaction() {
    let secp = Secp256k1::verification_only();
    let psbt = psbt_with_malleable_satisfaction();

    let finalized = psbt
        .finalize_inp_mall(&secp, 0)
        .map_err(|(_, e)| e)
        .expect("malleable satisfaction should be accepted");
    assert!(finalized.inputs[0].final_script_witness.is_some());
}
