use super::FinalizedHead;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const FINALITY_HISTORY_LEAF_DOMAIN: &[u8] = b"TRAI_FINALITY_HISTORY_LEAF_V1";
pub const FINALITY_HISTORY_NODE_DOMAIN: &[u8] = b"TRAI_FINALITY_HISTORY_NODE_V1";
pub const FINALITY_HISTORY_ROOT_DOMAIN: &[u8] = b"TRAI_FINALITY_HISTORY_ROOT_V1";
pub const FINALITY_HISTORY_ACCUMULATOR_VERSION: u8 = 1;
pub const FINALITY_HISTORY_PROOF_VERSION: u8 = 1;
pub const MAX_FINALITY_HISTORY_PROOF_DEPTH: usize = 64;
pub const MAX_FINALITY_HISTORY_PEAKS: usize = 64;
pub const FINALITY_HISTORY_ACCUMULATOR_HEADER_BYTES: usize = 9;
pub const FINALITY_HISTORY_PROOF_HEADER_BYTES: usize = 17;
pub const MAX_FINALITY_HISTORY_ACCUMULATOR_BYTES: usize = FINALITY_HISTORY_ACCUMULATOR_HEADER_BYTES
    + (MAX_FINALITY_HISTORY_PEAKS * core::mem::size_of::<Hash384>());
pub const MAX_FINALITY_HISTORY_PROOF_BYTES: usize = FINALITY_HISTORY_PROOF_HEADER_BYTES
    + ((MAX_FINALITY_HISTORY_PROOF_DEPTH + MAX_FINALITY_HISTORY_PEAKS)
        * core::mem::size_of::<Hash384>());

/// A compact append-only commitment to finalized heads.
///
/// A cut commits its predecessor history before its own head is appended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalityHistoryAccumulator {
    leaf_count: u64,
    peaks: [Option<Hash384>; MAX_FINALITY_HISTORY_PEAKS],
}

/// A membership proof for one finalized head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalityHistoryProof {
    leaf_index: u64,
    leaf_count: u64,
    siblings: Vec<Hash384>,
    peaks: Vec<Hash384>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalityHistoryError {
    #[error("finality history leaf count overflow")]
    LeafCountOverflow,
    #[error("finality history accumulator version is unsupported")]
    UnsupportedAccumulatorVersion,
    #[error("finality history accumulator encoding is invalid")]
    InvalidAccumulatorEncoding,
    #[error("finality history accumulator is inconsistent")]
    InconsistentAccumulator,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalityHistoryProofError {
    #[error("finality history proof version is unsupported")]
    UnsupportedProofVersion,
    #[error("finality history proof encoding is invalid")]
    InvalidProofEncoding,
    #[error("finality history proof leaf is outside the committed range")]
    LeafOutOfRange,
    #[error("finality history proof exceeds the supported depth")]
    ProofDepthExceeded,
    #[error("finality history proof does not match the claimed head or root")]
    ProofMismatch,
}

#[derive(Clone, Copy)]
struct ProofLayout {
    peak_height: u8,
    peak_offset: u64,
    peak_ordinal: usize,
}

impl FinalityHistoryAccumulator {
    pub const fn new() -> Self {
        Self {
            leaf_count: 0,
            peaks: [None; MAX_FINALITY_HISTORY_PEAKS],
        }
    }

    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub fn from_peaks(leaf_count: u64, peaks: &[Hash384]) -> Result<Self, FinalityHistoryError> {
        if peaks.len() != leaf_count.count_ones() as usize {
            return Err(FinalityHistoryError::InvalidAccumulatorEncoding);
        }

        let mut slots = [None; MAX_FINALITY_HISTORY_PEAKS];
        let mut peak_ordinal = 0usize;
        for height in (0..MAX_FINALITY_HISTORY_PEAKS).rev() {
            if bit_is_set(leaf_count, height) {
                slots[height] = Some(peaks[peak_ordinal]);
                peak_ordinal += 1;
            }
        }
        Ok(Self {
            leaf_count,
            peaks: slots,
        })
    }

    /// Returns peaks from the oldest range to the newest range.
    pub fn peaks(&self) -> Vec<Hash384> {
        let mut peaks = Vec::with_capacity(self.leaf_count.count_ones() as usize);
        for height in (0..MAX_FINALITY_HISTORY_PEAKS).rev() {
            if bit_is_set(self.leaf_count, height) {
                peaks.push(self.peaks[height].expect("finality history accumulator invariant"));
            }
        }
        peaks
    }

    pub fn root(&self) -> Hash384 {
        finality_history_root(self.leaf_count, &self.peaks())
    }

    /// Appends a head after the state that commits its predecessor was finalized.
    pub fn append(&mut self, head: FinalizedHead) -> Result<(), FinalityHistoryError> {
        let next_count = self
            .leaf_count
            .checked_add(1)
            .ok_or(FinalityHistoryError::LeafCountOverflow)?;
        let mut carry = finality_history_leaf(head);
        let mut height = 0usize;

        while height < MAX_FINALITY_HISTORY_PEAKS && bit_is_set(self.leaf_count, height) {
            let left = self.peaks[height]
                .take()
                .ok_or(FinalityHistoryError::InconsistentAccumulator)?;
            carry = finality_history_node((height + 1) as u8, left, carry);
            height += 1;
        }
        if height == MAX_FINALITY_HISTORY_PEAKS {
            return Err(FinalityHistoryError::LeafCountOverflow);
        }

        self.peaks[height] = Some(carry);
        self.leaf_count = next_count;
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            FINALITY_HISTORY_ACCUMULATOR_HEADER_BYTES
                + (self.leaf_count.count_ones() as usize * core::mem::size_of::<Hash384>()),
        );
        bytes.push(FINALITY_HISTORY_ACCUMULATOR_VERSION);
        bytes.extend_from_slice(&self.leaf_count.to_be_bytes());
        for height in 0..MAX_FINALITY_HISTORY_PEAKS {
            if bit_is_set(self.leaf_count, height) {
                bytes.extend_from_slice(
                    self.peaks[height]
                        .expect("finality history accumulator invariant")
                        .as_bytes(),
                );
            }
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FinalityHistoryError> {
        if bytes.len() > MAX_FINALITY_HISTORY_ACCUMULATOR_BYTES
            || bytes.len() < FINALITY_HISTORY_ACCUMULATOR_HEADER_BYTES
        {
            return Err(FinalityHistoryError::InvalidAccumulatorEncoding);
        }
        if bytes[0] != FINALITY_HISTORY_ACCUMULATOR_VERSION {
            return Err(FinalityHistoryError::UnsupportedAccumulatorVersion);
        }

        let leaf_count = u64::from_be_bytes(
            bytes[1..FINALITY_HISTORY_ACCUMULATOR_HEADER_BYTES]
                .try_into()
                .expect("fixed finality history accumulator header"),
        );
        let expected_len = FINALITY_HISTORY_ACCUMULATOR_HEADER_BYTES
            + (leaf_count.count_ones() as usize * core::mem::size_of::<Hash384>());
        if bytes.len() != expected_len {
            return Err(FinalityHistoryError::InvalidAccumulatorEncoding);
        }

        let mut peaks = [None; MAX_FINALITY_HISTORY_PEAKS];
        let mut offset = FINALITY_HISTORY_ACCUMULATOR_HEADER_BYTES;
        for (height, peak) in peaks.iter_mut().enumerate() {
            if bit_is_set(leaf_count, height) {
                let next = offset + core::mem::size_of::<Hash384>();
                *peak = Some(Hash384(
                    bytes[offset..next]
                        .try_into()
                        .expect("bounded finality history accumulator peak"),
                ));
                offset = next;
            }
        }

        let ordered_peaks = (0..MAX_FINALITY_HISTORY_PEAKS)
            .rev()
            .filter(|&height| bit_is_set(leaf_count, height))
            .map(|height| peaks[height])
            .collect::<Option<Vec<_>>>()
            .ok_or(FinalityHistoryError::InconsistentAccumulator)?;
        Self::from_peaks(leaf_count, &ordered_peaks)
    }
}

impl Default for FinalityHistoryAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl FinalityHistoryProof {
    pub fn from_parts(
        leaf_index: u64,
        leaf_count: u64,
        siblings: Vec<Hash384>,
        peaks: Vec<Hash384>,
    ) -> Result<Self, FinalityHistoryProofError> {
        let layout = proof_layout(leaf_index, leaf_count)?;
        if usize::from(layout.peak_height) > MAX_FINALITY_HISTORY_PROOF_DEPTH
            || siblings.len() != usize::from(layout.peak_height)
            || peaks.len() != leaf_count.count_ones() as usize
        {
            return Err(FinalityHistoryProofError::InvalidProofEncoding);
        }
        Ok(Self {
            leaf_index,
            leaf_count,
            siblings,
            peaks,
        })
    }

    pub const fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub fn siblings(&self) -> &[Hash384] {
        &self.siblings
    }

    pub fn peaks(&self) -> &[Hash384] {
        &self.peaks
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            FINALITY_HISTORY_PROOF_HEADER_BYTES
                + ((self.siblings.len() + self.peaks.len()) * core::mem::size_of::<Hash384>()),
        );
        bytes.push(FINALITY_HISTORY_PROOF_VERSION);
        bytes.extend_from_slice(&self.leaf_index.to_be_bytes());
        bytes.extend_from_slice(&self.leaf_count.to_be_bytes());
        for sibling in &self.siblings {
            bytes.extend_from_slice(sibling.as_bytes());
        }
        for peak in &self.peaks {
            bytes.extend_from_slice(peak.as_bytes());
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FinalityHistoryProofError> {
        if bytes.len() > MAX_FINALITY_HISTORY_PROOF_BYTES
            || bytes.len() < FINALITY_HISTORY_PROOF_HEADER_BYTES
        {
            return Err(FinalityHistoryProofError::InvalidProofEncoding);
        }
        if bytes[0] != FINALITY_HISTORY_PROOF_VERSION {
            return Err(FinalityHistoryProofError::UnsupportedProofVersion);
        }

        let leaf_index = u64::from_be_bytes(
            bytes[1..9]
                .try_into()
                .expect("fixed finality history proof index"),
        );
        let leaf_count = u64::from_be_bytes(
            bytes[9..FINALITY_HISTORY_PROOF_HEADER_BYTES]
                .try_into()
                .expect("fixed finality history proof count"),
        );
        let layout = proof_layout(leaf_index, leaf_count)?;
        let sibling_count = usize::from(layout.peak_height);
        if sibling_count > MAX_FINALITY_HISTORY_PROOF_DEPTH {
            return Err(FinalityHistoryProofError::ProofDepthExceeded);
        }
        let peak_count = leaf_count.count_ones() as usize;
        let expected_len = FINALITY_HISTORY_PROOF_HEADER_BYTES
            + ((sibling_count + peak_count) * core::mem::size_of::<Hash384>());
        if bytes.len() != expected_len {
            return Err(FinalityHistoryProofError::InvalidProofEncoding);
        }

        let mut offset = FINALITY_HISTORY_PROOF_HEADER_BYTES;
        let mut siblings = Vec::with_capacity(sibling_count);
        for _ in 0..sibling_count {
            let next = offset + core::mem::size_of::<Hash384>();
            siblings.push(Hash384(
                bytes[offset..next]
                    .try_into()
                    .expect("bounded finality history proof sibling"),
            ));
            offset = next;
        }
        let mut peaks = Vec::with_capacity(peak_count);
        for _ in 0..peak_count {
            let next = offset + core::mem::size_of::<Hash384>();
            peaks.push(Hash384(
                bytes[offset..next]
                    .try_into()
                    .expect("bounded finality history proof peak"),
            ));
            offset = next;
        }

        Self::from_parts(leaf_index, leaf_count, siblings, peaks)
    }

    pub fn verify(
        &self,
        head: FinalizedHead,
        expected_root: Hash384,
    ) -> Result<(), FinalityHistoryProofError> {
        let layout = proof_layout(self.leaf_index, self.leaf_count)?;
        if usize::from(layout.peak_height) > MAX_FINALITY_HISTORY_PROOF_DEPTH
            || self.siblings.len() != usize::from(layout.peak_height)
            || self.peaks.len() != self.leaf_count.count_ones() as usize
        {
            return Err(FinalityHistoryProofError::InvalidProofEncoding);
        }

        let mut current = finality_history_leaf(head);
        let local_index = self.leaf_index - layout.peak_offset;
        for (level, sibling) in self.siblings.iter().enumerate() {
            let node_height = (level + 1) as u8;
            current = if ((local_index >> level) & 1) == 0 {
                finality_history_node(node_height, current, *sibling)
            } else {
                finality_history_node(node_height, *sibling, current)
            };
        }

        if self.peaks[layout.peak_ordinal] != current
            || finality_history_root(self.leaf_count, &self.peaks) != expected_root
        {
            return Err(FinalityHistoryProofError::ProofMismatch);
        }
        Ok(())
    }
}

fn bit_is_set(value: u64, height: usize) -> bool {
    value & (1_u64 << height) != 0
}

fn proof_layout(
    leaf_index: u64,
    leaf_count: u64,
) -> Result<ProofLayout, FinalityHistoryProofError> {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return Err(FinalityHistoryProofError::LeafOutOfRange);
    }

    let mut offset = 0_u64;
    let mut peak_ordinal = 0usize;
    for height in (0..MAX_FINALITY_HISTORY_PEAKS).rev() {
        if !bit_is_set(leaf_count, height) {
            continue;
        }
        let width = 1_u64 << height;
        let end = offset
            .checked_add(width)
            .ok_or(FinalityHistoryProofError::InvalidProofEncoding)?;
        if leaf_index < end {
            return Ok(ProofLayout {
                peak_height: height as u8,
                peak_offset: offset,
                peak_ordinal,
            });
        }
        offset = end;
        peak_ordinal += 1;
    }

    Err(FinalityHistoryProofError::InvalidProofEncoding)
}

fn finality_history_leaf(head: FinalizedHead) -> Hash384 {
    let encoded = head.encode();
    sha384_domain_hash(FINALITY_HISTORY_LEAF_DOMAIN, &[&encoded])
}

fn finality_history_node(height: u8, left: Hash384, right: Hash384) -> Hash384 {
    sha384_domain_hash(
        FINALITY_HISTORY_NODE_DOMAIN,
        &[&[height], left.as_bytes(), right.as_bytes()],
    )
}

fn finality_history_root(leaf_count: u64, peaks: &[Hash384]) -> Hash384 {
    debug_assert_eq!(peaks.len(), leaf_count.count_ones() as usize);
    let mut encoded = Vec::with_capacity(
        core::mem::size_of::<u64>() + (peaks.len() * (1 + core::mem::size_of::<Hash384>())),
    );
    encoded.extend_from_slice(&leaf_count.to_be_bytes());
    let mut peak_ordinal = 0usize;
    for height in (0..MAX_FINALITY_HISTORY_PEAKS).rev() {
        if bit_is_set(leaf_count, height) {
            encoded.push(height as u8);
            encoded.extend_from_slice(peaks[peak_ordinal].as_bytes());
            peak_ordinal += 1;
        }
    }
    sha384_domain_hash(FINALITY_HISTORY_ROOT_DOMAIN, &[&encoded])
}

#[cfg(test)]
#[path = "tests/finality_history.rs"]
mod tests;
