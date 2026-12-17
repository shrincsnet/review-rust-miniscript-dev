// SPDX-License-Identifier: CC0-1.0

use core::convert::TryFrom;

use bitcoin::hashes::Hash;
use bitcoin::script::{self, PushBytes, ScriptBuf};
use bitcoin::PubkeyHash;

use crate::miniscript::context;
use crate::miniscript::satisfy::Placeholder;
use crate::prelude::*;
use crate::{MiniscriptKey, ScriptContext, ToPublicKey};
pub(crate) fn varint_len(n: usize) -> usize { bitcoin::VarInt(n as u64).size() }

pub(crate) trait ItemSize {
    fn size(&self) -> usize;
}

impl<Pk: MiniscriptKey> ItemSize for Placeholder<Pk> {
    fn size(&self) -> usize {
        match self {
            Placeholder::Pubkey(_, size) => *size,
            Placeholder::PubkeyHash(_, size) => *size,
            Placeholder::EcdsaSigPk(_) | Placeholder::EcdsaSigPkHash(_) => 73,
            Placeholder::SchnorrSigPk(_, _, size) | Placeholder::SchnorrSigPkHash(_, _, size) => {
                size + 1
            } // +1 for the OP_PUSH
            Placeholder::HashDissatisfaction
            | Placeholder::Sha256Preimage(_)
            | Placeholder::Hash256Preimage(_)
            | Placeholder::Ripemd160Preimage(_)
            | Placeholder::Hash160Preimage(_) => 33,
            Placeholder::PushOne => 2, // On legacy this should be 1 ?
            Placeholder::PushZero => 1,
            Placeholder::TapScript(s) => s.len(),
            Placeholder::TapControlBlock(cb) => cb.serialize().len(),
        }
    }
}

impl ItemSize for Vec<u8> {
    // The serialized size of a witness item: its CompactSize length prefix plus its bytes.
    fn size(&self) -> usize { varint_len(self.len()) + self.len() }
}

// Helper function to calculate witness size
pub(crate) fn witness_size<T: ItemSize>(wit: &[T]) -> usize {
    wit.iter().map(T::size).sum::<usize>() + varint_len(wit.len())
}

#[cfg(test)]
mod witness_size_tests {
    use super::*;

    #[test]
    fn empty_item_counts_its_length_prefix() {
        let wit: Vec<Vec<u8>> = vec![vec![]];
        // one byte for the stack length, one byte for the empty item's prefix
        assert_eq!(witness_size(&wit), 2);
    }

    #[test]
    fn items_crossing_compact_size_boundary() {
        let small: Vec<Vec<u8>> = vec![vec![0u8; 252]];
        let large: Vec<Vec<u8>> = vec![vec![0u8; 253]];
        assert_eq!(witness_size(&small), 1 + 1 + 252);
        assert_eq!(witness_size(&large), 1 + 3 + 253);
    }

    #[test]
    fn matches_bitcoin_witness_size() {
        let wit: Vec<Vec<u8>> = vec![vec![], vec![1, 2, 3], vec![7u8; 300]];
        let real = bitcoin::Witness::from_slice(&wit);
        assert_eq!(witness_size(&wit), real.size());
    }

    #[test]
    fn selector_picks_truly_smaller_witness() {
        // Four empty items are 5 bytes on the wire; a single two-byte item is 4 bytes.
        // Without item prefixes the first would wrongly look smaller.
        let a: Vec<Vec<u8>> = vec![vec![], vec![], vec![], vec![]];
        let b: Vec<Vec<u8>> = vec![vec![1, 2]];
        let candidates = vec![a.clone(), b.clone()];
        let best = candidates
            .iter()
            .min_by_key(|w| witness_size(w.as_slice()))
            .unwrap();
        assert_eq!(best, &b);
    }
}

pub(crate) fn witness_to_scriptsig(witness: &[Vec<u8>]) -> ScriptBuf {
    let mut b = script::Builder::new();
    for wit in witness {
        if let Ok(n) = script::read_scriptint(wit) {
            b = b.push_int(n);
        } else {
            let push = <&PushBytes>::try_from(wit.as_slice())
                .expect("All pushes in miniscript are <73 bytes");
            b = b.push_slice(push)
        }
    }
    b.into_script()
}

// trait for pushing key that depend on context
pub(crate) trait MsKeyBuilder {
    /// Serialize the key as bytes based on script context. Used when encoding miniscript into bitcoin script
    fn push_ms_key<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext;

    /// Serialize the key hash as bytes based on script context. Used when encoding miniscript into bitcoin script
    fn push_ms_key_hash<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext;
}

impl MsKeyBuilder for script::Builder {
    fn push_ms_key<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext,
    {
        match Ctx::sig_type() {
            context::SigType::Ecdsa => self.push_key(&key.to_public_key()),
            context::SigType::Schnorr => self.push_slice(key.to_x_only_pubkey().serialize()),
        }
    }

    fn push_ms_key_hash<Pk, Ctx>(self, key: &Pk) -> Self
    where
        Pk: ToPublicKey,
        Ctx: ScriptContext,
    {
        match Ctx::sig_type() {
            context::SigType::Ecdsa => self.push_slice(key.to_public_key().pubkey_hash()),
            context::SigType::Schnorr => {
                self.push_slice(PubkeyHash::hash(&key.to_x_only_pubkey().serialize()))
            }
        }
    }
}
