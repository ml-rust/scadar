use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chain::encode_hex;
use crate::error::{WormError, WormResult};

/// Position of a sibling node along a Merkle inclusion path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    /// Sibling sits to the left of the running digest.
    Left,
    /// Sibling sits to the right of the running digest.
    Right,
}

/// Single step in a Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleStep {
    /// Side on which the sibling hash is concatenated.
    pub side: Side,
    /// 64-character lowercase SHA-256 hex digest of the sibling node.
    pub sibling_hash: String,
}

/// Inclusion proof binding a leaf hash to a Merkle root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Zero-based index of the proven leaf.
    pub leaf_index: usize,
    /// Leaf hash (64-character lowercase hex).
    pub leaf_hash: String,
    /// Ordered bottom-up sibling steps.
    pub steps: Vec<MerkleStep>,
}

fn hash_leaf(leaf_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(leaf_hex.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    encode_hex(&digest)
}

fn hash_internal(left_hex: &str, right_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left_hex.as_bytes());
    hasher.update(right_hex.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    encode_hex(&digest)
}

/// Compute the domain-separated SHA-256 Merkle root over a non-empty list of leaf hashes.
///
/// Odd levels duplicate the rightmost node so the tree remains binary at every height.
pub fn merkle_root(leaf_hashes: &[&str]) -> WormResult<String> {
    if leaf_hashes.is_empty() {
        return Err(WormError::EmptyRecordSet);
    }

    let mut level: Vec<String> = leaf_hashes.iter().map(|h| hash_leaf(h)).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(hash_internal(left, right));
        }
        level = next;
    }

    Ok(level.swap_remove(0))
}

/// Build an inclusion proof for `leaf_index` in `leaf_hashes`.
pub fn build_merkle_proof(leaf_hashes: &[&str], leaf_index: usize) -> WormResult<MerkleProof> {
    if leaf_hashes.is_empty() {
        return Err(WormError::EmptyRecordSet);
    }
    let Some(leaf) = leaf_hashes.get(leaf_index) else {
        return Err(WormError::InvalidMerkleProof { leaf_index });
    };

    let mut level: Vec<String> = leaf_hashes.iter().map(|h| hash_leaf(h)).collect();
    let mut idx = leaf_index;
    let mut steps = Vec::new();

    while level.len() > 1 {
        let is_right = idx % 2 == 1;
        let sibling_idx = if is_right {
            idx - 1
        } else if idx + 1 < level.len() {
            idx + 1
        } else {
            idx
        };
        let side = if is_right { Side::Left } else { Side::Right };
        steps.push(MerkleStep {
            side,
            sibling_hash: level[sibling_idx].clone(),
        });

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = &pair[0];
            let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
            next.push(hash_internal(left, right));
        }
        level = next;
        idx /= 2;
    }

    Ok(MerkleProof {
        leaf_index,
        leaf_hash: (*leaf).to_owned(),
        steps,
    })
}

/// Verify a [`MerkleProof`] against an expected Merkle root.
pub fn verify_merkle_proof(proof: &MerkleProof, expected_root: &str) -> WormResult<()> {
    let mut current = hash_leaf(&proof.leaf_hash);
    for step in &proof.steps {
        current = match step.side {
            Side::Left => hash_internal(&step.sibling_hash, &current),
            Side::Right => hash_internal(&current, &step.sibling_hash),
        };
    }
    if current == expected_root {
        Ok(())
    } else {
        Err(WormError::InvalidMerkleProof {
            leaf_index: proof.leaf_index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_and_proofs_verify_for_odd_leaf_count() -> WormResult<()> {
        let leaves = ["aaa1", "bbb2", "ccc3", "ddd4", "eee5"];
        let root = merkle_root(&leaves)?;

        for i in 0..leaves.len() {
            let proof = build_merkle_proof(&leaves, i)?;
            verify_merkle_proof(&proof, &root)?;
        }

        let mut bad_proof = build_merkle_proof(&leaves, 2)?;
        bad_proof.leaf_hash = "tampered".to_owned();
        assert!(matches!(
            verify_merkle_proof(&bad_proof, &root),
            Err(WormError::InvalidMerkleProof { leaf_index: 2 })
        ));
        Ok(())
    }
}
