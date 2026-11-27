//! Filter nodes available in an earlier package before issuing RocksDB reads.
//! The walk resolves false positives and fetches those nodes on demand.

use crate::{BootstrapBundlePackage, BootstrapBundlePackageError};
use tenrai_primitives::Hash384;
use tenrai_traidag::SnapshotNamespace;

/// A node's frame in a package is never smaller than this, so the bytes of a namespace bound how
/// many nodes it holds. Frames of the outputs map are about 180 bytes.
const LEAST_NODE_FRAME_BYTES: u64 = 96;
const BITS_PER_NODE: u64 = 8;
/// Cap filter memory. Larger snapshots can incur more reads from false positives.
const MAX_FILTER_BYTES: u64 = 64 << 20;
const MAX_PROBES: u64 = 8;

pub(super) struct EarlierNodes {
    words: Vec<u64>,
    probes: u64,
}

impl EarlierNodes {
    /// The nodes of `namespace` in `package`, read once in their order: all of them, or the error
    /// of the first segment that cannot be read or fails its checks, so that a damaged package is
    /// never taken for a whole one.
    pub(super) fn of(
        package: &BootstrapBundlePackage,
        namespace: SnapshotNamespace,
    ) -> Result<Self, BootstrapBundlePackageError> {
        let nodes = package.namespace_bytes(namespace) / LEAST_NODE_FRAME_BYTES;
        let mut held = Self::for_nodes(nodes);
        package.visit_namespace_keys(namespace, |id| held.insert(id))?;
        Ok(held)
    }

    /// An empty filter for up to `nodes` nodes, within the bound on its size.
    pub(super) fn for_nodes(nodes: u64) -> Self {
        let nodes = nodes.max(1);
        let bits = nodes
            .saturating_mul(BITS_PER_NODE)
            .clamp(64, MAX_FILTER_BYTES * 8);
        let words = usize::try_from(bits.div_ceil(64)).expect("a filter of at most 64 MiB");
        // Use about ln(2) probes per bit per node to minimize false positives.
        let probes = (bits * 7 / 10 / nodes).clamp(1, MAX_PROBES);
        Self {
            words: vec![0; words],
            probes,
        }
    }

    pub(super) fn insert(&mut self, id: Hash384) {
        for (word, mask) in probed_bits(self.words.len(), self.probes, id) {
            self.words[word] |= mask;
        }
    }

    /// Whether the package may hold `id`; `false` only for a node it does not hold.
    pub(super) fn may_hold(&self, id: Hash384) -> bool {
        probed_bits(self.words.len(), self.probes, id)
            .all(|(word, mask)| self.words[word] & mask != 0)
    }

    pub(super) fn bytes(&self) -> usize {
        self.words.len() * 8
    }
}

/// The word and bit of each probe of `id`. Node IDs are hashes, so two parts of one serve as the
/// two hashes the probes are made of.
fn probed_bits(words: usize, probes: u64, id: Hash384) -> impl Iterator<Item = (usize, u64)> {
    let bits = u64::try_from(words).expect("a bounded filter") * 64;
    let part = |at: usize| {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&id.0[at..at + 8]);
        u64::from_le_bytes(bytes)
    };
    let (first, step) = (part(0), part(8) | 1);
    (0..probes).map(move |probe| {
        let bit = first.wrapping_add(probe.wrapping_mul(step)) % bits;
        (
            usize::try_from(bit / 64).expect("a bounded filter"),
            1 << (bit % 64),
        )
    })
}

#[cfg(test)]
#[path = "tests/state/earlier_nodes.rs"]
mod tests;
