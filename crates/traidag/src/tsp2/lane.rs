//! Track private value through public bridge amounts and private fees.
//! The supply check includes this total through the committed TSP-2 inbox root.

use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

const LANE_STATE_DOMAIN: &[u8] = b"TRAI_TSP2_V4_LANE_STATE_V1";
const LANE_STATE_VERSION: u16 = 1;
/// Bytes of the canonical lane state.
pub(crate) const TSP2_LANE_STATE_BYTES: usize = 2 + 16;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Tsp2LaneStateError {
    #[error("the private lane state has the wrong length or version")]
    Malformed,
    #[error("the private lane total overflows")]
    Overflow,
    #[error("more value leaves the private lane than it holds")]
    Underflow,
}

/// The value held in private notes after one cut.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Tsp2LaneState {
    confidential_atoms: u128,
}

impl Tsp2LaneState {
    pub(crate) const fn empty() -> Self {
        Self {
            confidential_atoms: 0,
        }
    }

    pub(crate) const fn confidential_atoms(self) -> u128 {
        self.confidential_atoms
    }

    /// The root the extension's inbox child commits.
    pub(crate) fn root(self) -> Hash384 {
        sha384_domain_hash(LANE_STATE_DOMAIN, &[&self.canonical_bytes()])
    }

    /// Adds `entered` and removes `left`, both public amounts.
    pub(crate) fn advance(self, entered: u128, left: u128) -> Result<Self, Tsp2LaneStateError> {
        let confidential_atoms = self
            .confidential_atoms
            .checked_add(entered)
            .ok_or(Tsp2LaneStateError::Overflow)?
            .checked_sub(left)
            .ok_or(Tsp2LaneStateError::Underflow)?;
        Ok(Self { confidential_atoms })
    }

    pub(crate) fn canonical_bytes(self) -> [u8; TSP2_LANE_STATE_BYTES] {
        let mut bytes = [0; TSP2_LANE_STATE_BYTES];
        bytes[..2].copy_from_slice(&LANE_STATE_VERSION.to_be_bytes());
        bytes[2..].copy_from_slice(&self.confidential_atoms.to_be_bytes());
        bytes
    }

    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2LaneStateError> {
        let bytes: &[u8; TSP2_LANE_STATE_BYTES] = bytes
            .try_into()
            .map_err(|_| Tsp2LaneStateError::Malformed)?;
        if bytes[..2] != LANE_STATE_VERSION.to_be_bytes() {
            return Err(Tsp2LaneStateError::Malformed);
        }
        Ok(Self {
            confidential_atoms: u128::from_be_bytes(
                bytes[2..].try_into().expect("fixed lane state width"),
            ),
        })
    }
}

#[cfg(test)]
mod tests;
