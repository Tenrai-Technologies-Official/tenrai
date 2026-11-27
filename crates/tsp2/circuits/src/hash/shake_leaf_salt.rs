use std::{ops::Range, sync::Arc};

use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use stwo::{
    core::{
        fields::m31::{BaseField, P},
        vcs_lifted::verifier::LEAF_SALT_WORDS,
    },
    prover::{pcs::TreeSalts, vcs_lifted::ops::LeafSalt},
};
use zeroize::Zeroize;

const LABEL: &[u8] = b"TSP2/SHAKE256-384/LEAF-SALT";
const BLOCK_ROWS: usize = 64;

/// Salts of one hiding tree: a pseudorandom function of a secret seed, the tree
/// and the leaf, so that no salt is stored and opening one reveals no other.
pub(crate) struct ShakeLeafSalt {
    seed: [u8; 32],
    tree: u32,
}

impl ShakeLeafSalt {
    fn block(&self, block: usize) -> Vec<BaseField> {
        let mut xof = Shake256::default();
        xof.update(LABEL);
        xof.update(&self.seed);
        xof.update(&self.tree.to_le_bytes());
        xof.update(&(block as u64).to_le_bytes());
        let mut reader = xof.finalize_xof();
        let mut words = Vec::with_capacity(BLOCK_ROWS * LEAF_SALT_WORDS);
        let mut bytes = [0_u8; 4];
        while words.len() < BLOCK_ROWS * LEAF_SALT_WORDS {
            reader.read(&mut bytes);
            let candidate = u32::from_le_bytes(bytes) & P;
            if candidate < P {
                words.push(BaseField::from_u32_unchecked(candidate));
            }
        }
        words
    }
}

impl LeafSalt for ShakeLeafSalt {
    fn salts(&self, rows: Range<usize>) -> Vec<BaseField> {
        let mut out = Vec::with_capacity(rows.len() * LEAF_SALT_WORDS);
        if rows.is_empty() {
            return out;
        }
        for block in rows.start / BLOCK_ROWS..=(rows.end - 1) / BLOCK_ROWS {
            let words = self.block(block);
            let first = rows.start.max(block * BLOCK_ROWS) - block * BLOCK_ROWS;
            let end = rows.end.min((block + 1) * BLOCK_ROWS) - block * BLOCK_ROWS;
            out.extend_from_slice(&words[first * LEAF_SALT_WORDS..end * LEAF_SALT_WORDS]);
        }
        out
    }
}

impl Drop for ShakeLeafSalt {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// Salts every tree after the public preprocessed one.
pub(crate) struct ShakeTreeSalts {
    seed: [u8; 32],
}

impl Drop for ShakeTreeSalts {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ShakeTreeSalts {
    pub(crate) fn new(proof_seed: &[u8; 32]) -> Self {
        let mut xof = Shake256::default();
        xof.update(LABEL);
        xof.update(b"/SEED");
        xof.update(proof_seed);
        let mut seed = [0_u8; 32];
        xof.finalize_xof().read(&mut seed);
        Self { seed }
    }
}

impl TreeSalts for ShakeTreeSalts {
    fn for_tree(&self, tree_index: usize) -> Option<Arc<dyn LeafSalt>> {
        let tree = u32::try_from(tree_index).expect("the tree index fits u32");
        (tree_index >= 1).then(|| {
            Arc::new(ShakeLeafSalt {
                seed: self.seed,
                tree,
            }) as Arc<dyn LeafSalt>
        })
    }
}
