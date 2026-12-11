//! Proof-stripped transactions, for wallets that scan the chain.
//!
//! A wallet finds its coins by reading every delivered transaction: it trial-decrypts the
//! encrypted notes and matches the published nullifiers and a few public header fields. It
//! never reads a proof, and the proofs are almost all of a transaction's bytes (megabytes,
//! against a few kilobytes for everything else).
//!
//! [`strip_proofs`] returns the same transaction with every proof cut out and NOTHING else
//! moved: each field a scanner reads sits where it sat, the length prefixes that enclosed
//! a proof are rewritten to match, and the result decodes with the same parsers as the
//! original. So a scanner needs no second code path, only a different source of bytes.
//!
//! This is a serving format only. A stripped transaction does not verify and is never
//! accepted by a node; consensus does not know this module exists.

use crate::htlc_shield::CoinOpening;
use crate::shield_tx;

const BB: usize = zcrypt_shield::BLIND_BYTES;

/// What stands in for a settlement opening's proof: one byte, because an opening with an
/// empty proof does not decode.
const OPENING_PROOF_STUB: [u8; 1] = [0];

/// The pieces of a transaction a scanner reads, in order, each in its stripped encoding.
type View = Vec<Vec<u8>>;

/// `tx` with its proofs removed, or `tx` unchanged when its layout is not one this module
/// knows from end to end. Unchanged is always correct, only larger.
pub fn strip_proofs(tx: &[u8]) -> Vec<u8> {
    let Some((stripped, view)) = rebuild(tx) else { return tx.to_vec() };
    // The stripped bytes must read back as the same pieces, and stripping them again must
    // change nothing. A layout that reads differently once its proofs are gone (an optional
    // field whose presence is decided by trying to decode it) is served whole instead.
    match rebuild(&stripped) {
        Some((again, view2)) if again == stripped && view2 == view => stripped,
        _ => tx.to_vec(),
    }
}

/// Writes the stripped transaction while walking the original.
struct Walk<'a> {
    rest: &'a [u8],
    out: Vec<u8>,
    view: View,
}

impl<'a> Walk<'a> {
    /// Copy `n` bytes through unchanged.
    fn keep(&mut self, n: usize) -> Option<()> {
        if self.rest.len() < n {
            return None;
        }
        let (head, tail) = self.rest.split_at(n);
        self.out.extend_from_slice(head);
        self.rest = tail;
        Some(())
    }

    /// Copy everything left through unchanged.
    fn keep_rest(&mut self) {
        self.out.extend_from_slice(self.rest);
        self.rest = &[];
    }

    /// A settlement opening: `commitment(64) ‖ enc_note ‖ proof_len(4) ‖ proof`.
    fn opening(&mut self) -> Option<()> {
        let (mut o, n) = CoinOpening::decode(self.rest)?;
        o.proof = OPENING_PROOF_STUB.to_vec();
        let bytes = o.encode();
        self.out.extend_from_slice(&bytes);
        self.view.push(bytes);
        self.rest = &self.rest[n..];
        Some(())
    }

    /// Whether an opening starts here.
    fn at_opening(&self) -> bool {
        CoinOpening::decode(self.rest).is_some()
    }

    /// A gas prefix: `gas_blind(BB) ‖ gas_len(4) ‖ gas_tx`. The length is rewritten.
    fn gas_prefix(&mut self) -> Option<()> {
        if self.rest.len() < BB + 4 {
            return None;
        }
        let gas_len = u32::from_le_bytes(self.rest[BB..BB + 4].try_into().ok()?) as usize;
        let end = (BB + 4).checked_add(gas_len)?;
        if self.rest.len() < end {
            return None;
        }
        let bytes = strip_shield(&self.rest[BB + 4..end])?;
        self.out.extend_from_slice(&self.rest[..BB]);
        self.out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.out.extend_from_slice(&bytes);
        self.view.push(bytes);
        self.rest = &self.rest[end..];
        Some(())
    }

    /// A shield transaction that runs to the end of the transaction.
    fn shield_to_end(&mut self) -> Option<()> {
        let bytes = strip_shield(self.rest)?;
        self.out.extend_from_slice(&bytes);
        self.view.push(bytes);
        self.rest = &[];
        Some(())
    }

    /// `[gas prefix] ‖ shield`: the gassed form if it reads as one, else the bare spend.
    fn gassed_or_bare_shield(&mut self) -> Option<()> {
        let (rest, out_len, view_len) = (self.rest, self.out.len(), self.view.len());
        if self.gas_prefix().is_some() && self.shield_to_end().is_some() {
            return Some(());
        }
        self.rest = rest;
        self.out.truncate(out_len);
        self.view.truncate(view_len);
        self.shield_to_end()
    }
}

/// One shield transaction with an empty proof. The proof is the last field and carries its
/// own length, so everything before it is byte for byte what it was.
fn strip_shield(b: &[u8]) -> Option<Vec<u8>> {
    let mut tx = shield_tx::from_bytes(b)?;
    tx.proof = Vec::new();
    Some(shield_tx::to_bytes(&tx))
}

/// The stripped transaction and the pieces found in it. `None` when any part of the layout
/// does not read exactly as expected; the layouts are the ones a wallet scans.
fn rebuild(tx: &[u8]) -> Option<(Vec<u8>, View)> {
    let (&tag, body) = tx.split_first()?;
    let mut w = Walk { rest: body, out: vec![tag], view: Vec::new() };
    match tag {
        // transfer: gas prefix ‖ main shield
        0x55 => {
            w.gas_prefix()?;
            w.shield_to_end()?;
        }
        // native ZCRYPT transfer: burn_value(8) ‖ burn_blind ‖ shield
        0x6A => {
            w.keep(8 + BB)?;
            w.shield_to_end()?;
        }
        // native swap-lock: header(248) ‖ sponsor_ref(32) ‖ claim opening ‖ refund opening ‖ shield
        0x6B => {
            w.keep(248 + 32)?;
            w.opening()?;
            w.opening()?;
            w.shield_to_end()?;
        }
        // REGISTER: gas prefix ‖ payload
        0x59 => {
            w.gas_prefix()?;
            w.keep_rest();
        }
        // HTLC open: gas prefix ‖ header(120) ‖ [opening] ‖ rest
        0x5A => {
            w.gas_prefix()?;
            if w.keep(120).is_some() && w.at_opening() {
                w.opening()?;
            }
            w.keep_rest();
        }
        // SPV open: header(184) ‖ [opening] ‖ rest
        0x64 => {
            w.keep(184)?;
            if w.at_opening() {
                w.opening()?;
            }
            w.keep_rest();
        }
        // bond: pk(32) stake(8) reward(32) commission(2) nonce(8) sig(64) stake_blind ‖ shield
        0x57 => {
            w.keep(146 + BB)?;
            w.shield_to_end()?;
        }
        // delegate: del_pk(32) target(20) stake(8) reward(32) sig(64) stake_blind ‖ shield
        0x5F => {
            w.keep(156 + BB)?;
            w.shield_to_end()?;
        }
        // burn-lock: [btc key(33)] ‖ header(184) ‖ [opening] ‖ [gas prefix] ‖ shield
        0x5D | 0x67 => {
            w.keep(if tag == 0x67 { 33 + 184 } else { 184 })?;
            if w.at_opening() {
                w.opening()?;
            }
            w.gassed_or_bare_shield()?;
        }
        // swap-lock: header(248) ‖ [claim opening ‖ refund opening] ‖ gas prefix ‖ shield
        0x62 => {
            w.keep(248)?;
            if w.at_opening() {
                w.opening()?;
                w.opening()?;
            }
            w.gas_prefix()?;
            w.shield_to_end()?;
        }
        _ => return None,
    }
    if !w.rest.is_empty() {
        return None;
    }
    Some((w.out, w.view))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::htlc_shield::HiddenCoin;
    use crate::shield_tx::{ShieldInput, ShieldTx};

    const PROOF: usize = 50_000;

    fn limbs(seed: u64) -> [u64; 8] {
        core::array::from_fn(|i| zcrypt_shield::field_limb(seed.wrapping_mul(0x9e37_79b9).wrapping_add(i as u64)))
    }

    fn note(seed: u8) -> Vec<u8> {
        vec![seed; crate::kem::NOTE_WIRE_LEN]
    }

    fn shield(seed: u64) -> ShieldTx {
        ShieldTx {
            inputs: vec![ShieldInput { nullifier: limbs(seed) }, ShieldInput { nullifier: limbs(seed + 1) }],
            output_commitments: vec![limbs(seed + 2), limbs(seed + 3), limbs(seed + 4)],
            enc_notes: vec![note(seed as u8), note(seed as u8 + 1), note(seed as u8 + 2)],
            fee: 10_000,
            root: limbs(seed + 5),
            proof: vec![0xEE; PROOF],
        }
    }

    fn shield_bytes(seed: u64) -> Vec<u8> {
        shield_tx::to_bytes(&shield(seed))
    }

    fn gas_prefix(seed: u64) -> Vec<u8> {
        let tx = shield_bytes(seed);
        let mut v = vec![seed as u8; BB];
        v.extend_from_slice(&(tx.len() as u32).to_le_bytes());
        v.extend_from_slice(&tx);
        v
    }

    fn opening(seed: u64) -> Vec<u8> {
        CoinOpening { coin: HiddenCoin { commitment: limbs(seed), enc_note: note(seed as u8) }, proof: vec![0xEE; PROOF] }.encode()
    }

    fn head(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    fn tx(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
        let mut v = vec![tag];
        for p in parts {
            v.extend_from_slice(p);
        }
        v
    }

    /// Every layout, with how many shield transactions and openings it carries and how many
    /// leading bytes (tag included) must come through untouched.
    fn layouts() -> Vec<(Vec<u8>, usize, usize, usize)> {
        vec![
            (tx(0x55, &[gas_prefix(1), shield_bytes(10)]), 2, 0, 1 + BB),
            (tx(0x6A, &[head(8 + BB), shield_bytes(10)]), 1, 0, 1 + 8 + BB),
            (tx(0x6B, &[head(280), opening(20), opening(30), shield_bytes(10)]), 1, 2, 1 + 280),
            (tx(0x59, &[gas_prefix(1), head(90)]), 1, 0, 1 + BB),
            (tx(0x5A, &[gas_prefix(1), head(120), opening(20), head(40)]), 1, 1, 1 + BB),
            (tx(0x5A, &[gas_prefix(1), head(120)]), 1, 0, 1 + BB),
            (tx(0x64, &[head(184), opening(20), head(700)]), 0, 1, 1 + 184),
            (tx(0x57, &[head(146 + BB), shield_bytes(10)]), 1, 0, 1 + 146 + BB),
            (tx(0x5F, &[head(156 + BB), shield_bytes(10)]), 1, 0, 1 + 156 + BB),
            (tx(0x5D, &[head(184), opening(20), gas_prefix(1), shield_bytes(10)]), 2, 1, 1 + 184),
            (tx(0x5D, &[head(184), opening(20), shield_bytes(10)]), 1, 1, 1 + 184),
            (tx(0x67, &[head(33 + 184), opening(20), gas_prefix(1), shield_bytes(10)]), 2, 1, 1 + 33 + 184),
            (tx(0x62, &[head(248), opening(20), opening(30), gas_prefix(1), shield_bytes(10)]), 2, 2, 1 + 248),
        ]
    }

    #[test]
    fn every_layout_loses_its_proofs_and_nothing_else() {
        for (full, shields, openings, untouched) in layouts() {
            let tag = full[0];
            let small = strip_proofs(&full);
            assert!(small.len() < full.len() / 4, "tag {tag:#x} was not stripped");
            assert!(!small.windows(64).any(|w| w.iter().all(|&b| b == 0xEE)), "tag {tag:#x} still carries proof bytes");
            assert_eq!(small[..untouched], full[..untouched], "tag {tag:#x} moved its header");
            let (_, view) = rebuild(&full).unwrap();
            assert_eq!(view.len(), shields + openings, "tag {tag:#x}");
            // Each piece a scanner reads is in the stripped bytes, whole.
            for piece in &view {
                assert!(small.windows(piece.len()).any(|w| w == piece.as_slice()), "tag {tag:#x} lost a piece");
            }
            assert_eq!(strip_proofs(&small), small, "tag {tag:#x} is not stable");
        }
    }

    #[test]
    fn a_stripped_shield_reads_back_with_the_same_public_fields() {
        let full = shield_bytes(7);
        let small = strip_shield(&full).unwrap();
        let (a, b) = (shield_tx::from_bytes(&full).unwrap(), shield_tx::from_bytes(&small).unwrap());
        let kept = small.len() - 4;
        assert!(small[..kept] == full[..kept] && small[kept..] == [0u8; 4]);
        assert!(b.proof.is_empty());
        assert_eq!(a.enc_notes, b.enc_notes);
        assert_eq!(a.output_commitments, b.output_commitments);
        assert_eq!(a.inputs.iter().map(|i| i.nullifier).collect::<Vec<_>>(), b.inputs.iter().map(|i| i.nullifier).collect::<Vec<_>>());
        assert_eq!((a.fee, a.root), (b.fee, b.root));
    }

    #[test]
    fn what_is_not_understood_is_served_whole() {
        // Types with no proof, an unknown tag, an empty transaction.
        for t in [tx(0x63, &[head(80)]), tx(0x58, &[head(72)]), tx(0x5B, &[head(64)]), tx(0xF0, &[head(300)]), Vec::new()] {
            assert_eq!(strip_proofs(&t), t);
        }
        // A known tag whose body does not read to the end.
        let mut cut = tx(0x6A, &[head(8 + BB), shield_bytes(10)]);
        cut.truncate(cut.len() - 1);
        assert_eq!(strip_proofs(&cut), cut);
        let mut long = tx(0x55, &[gas_prefix(1), shield_bytes(10)]);
        long.push(0);
        assert_eq!(strip_proofs(&long), long);
        let short = tx(0x57, &[head(40)]);
        assert_eq!(strip_proofs(&short), short);
    }
}
