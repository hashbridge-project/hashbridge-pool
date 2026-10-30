//! Binary Merkle tree over leaf hashes, odd node duplicated, internal nodes
//! `SHA256d(left || right)` as in Bitcoin block Merkle trees. Empty tree root is
//! 32 zero bytes. Leaves must be sorted by `miner_npub` before hashing.

use crate::hash::{sha256d, Hash32};
use crate::types::LedgerLeaf;
use crate::util::Key32;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    /// Sibling is on the left: parent = H(sibling || current).
    L,
    /// Sibling is on the right: parent = H(current || sibling).
    R,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    pub h: Key32,
    pub side: Side,
}

fn node(l: &Hash32, r: &Hash32) -> Hash32 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(l);
    b[32..].copy_from_slice(r);
    sha256d(&b)
}

pub fn root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        level = level.chunks(2).map(|p| node(&p[0], &p[1])).collect();
    }
    level[0]
}

pub fn proof(leaves: &[Hash32], mut index: usize) -> Vec<ProofStep> {
    assert!(index < leaves.len());
    let mut steps = Vec::new();
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        let (sib, side) = if index % 2 == 0 {
            (level[index + 1], Side::R)
        } else {
            (level[index - 1], Side::L)
        };
        steps.push(ProofStep {
            h: Key32(sib),
            side,
        });
        level = level.chunks(2).map(|p| node(&p[0], &p[1])).collect();
        index /= 2;
    }
    steps
}

pub fn verify(leaf: &Hash32, steps: &[ProofStep], expected_root: &Hash32) -> bool {
    let mut cur = *leaf;
    for s in steps {
        cur = match s.side {
            Side::L => node(&s.h.0, &cur),
            Side::R => node(&cur, &s.h.0),
        };
    }
    &cur == expected_root
}

/// Sort leaves canonically and return `(leaf_hashes, tree_root)`.
pub fn build(leaves: &mut [LedgerLeaf]) -> (Vec<Hash32>, Hash32) {
    leaves.sort_by(|a, b| a.miner_npub.cmp(&b.miner_npub));
    let hashes: Vec<Hash32> = leaves.iter().map(|l| l.hash()).collect();
    let r = root(&hashes);
    (hashes, r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_leaf_proves() {
        for n in 1..40usize {
            let leaves: Vec<Hash32> = (0..n)
                .map(|i| crate::hash::sha256(&i.to_le_bytes()))
                .collect();
            let r = root(&leaves);
            for (i, l) in leaves.iter().enumerate() {
                let p = proof(&leaves, i);
                assert!(verify(l, &p, &r), "n={n} i={i}");
                let mut wrong = *l;
                wrong[0] ^= 1;
                assert!(!verify(&wrong, &p, &r));
            }
        }
    }

    #[test]
    fn single_leaf_root_is_leaf() {
        let l = [5u8; 32];
        assert_eq!(root(&[l]), l);
        assert!(proof(&[l], 0).is_empty());
    }
}
