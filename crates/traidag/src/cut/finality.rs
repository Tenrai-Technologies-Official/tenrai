use super::{CertifiedCut, CutValidationError, FinalizedHead};
#[cfg(test)]
use crate::pos::PendingExitQueue;
use tenrai_primitives::Hash384;
use thiserror::Error;

/// In-memory guard for one certified history. It takes cuts a verifier has already checked
/// against the rules of their height.
#[derive(Clone, Debug)]
pub struct FinalityGate {
    parent: FinalizedHead,
    head: FinalizedHead,
    accepted: CertifiedCut,
    conflict: Option<FinalityConflict>,
}

/// Two distinct certificates at one finalized height.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalityConflict {
    accepted: CertifiedCut,
    conflicting: CertifiedCut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinalityInstall {
    Applied,
    Replay,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalityGateError {
    #[error("finality is halted after conflicting certificates")]
    Halted,
    #[error("conflicting certified cuts at the finalized height")]
    Conflict,
    #[error("certified cut belongs to another chain")]
    ForeignChain,
    #[error("certified cut uses another protocol version")]
    ProtocolVersion,
    #[error("certified cut parameters do not match the finalized height")]
    Parameters,
    #[error("certified cut validator set does not match the finalized height")]
    ValidatorSet,
    #[error(
        "stale certified cut at height {received_height}; finalized height is {finalized_height}"
    )]
    Stale {
        finalized_height: u64,
        received_height: u64,
    },
    #[error(
        "certified cut skips finalized height {finalized_height}; expected {expected_height}, got {received_height}"
    )]
    Skipped {
        finalized_height: u64,
        expected_height: u64,
        received_height: u64,
    },
    #[error("certified cut is not a direct successor: {0}")]
    Successor(CutValidationError),
}

impl FinalityGate {
    pub fn from_certified(
        accepted: CertifiedCut,
        parent: FinalizedHead,
    ) -> Result<Self, FinalityGateError> {
        accepted
            .candidate()
            .follows(parent)
            .map_err(FinalityGateError::Successor)?;

        Ok(Self {
            parent,
            head: accepted.head(),
            accepted,
            conflict: None,
        })
    }

    pub const fn head(&self) -> FinalizedHead {
        self.head
    }

    pub const fn parent(&self) -> FinalizedHead {
        self.parent
    }

    pub const fn accepted_cut_id(&self) -> Hash384 {
        self.head.cut_id()
    }

    pub fn accepted(&self) -> &CertifiedCut {
        &self.accepted
    }

    pub const fn is_halted(&self) -> bool {
        self.conflict.is_some()
    }

    pub fn conflict(&self) -> Option<&FinalityConflict> {
        self.conflict.as_ref()
    }

    pub fn install(
        &mut self,
        certified: CertifiedCut,
    ) -> Result<FinalityInstall, FinalityGateError> {
        if self.conflict.is_some() {
            return Err(FinalityGateError::Halted);
        }

        let incoming = certified.head();
        if incoming.chain_id() != self.head.chain_id() {
            return Err(FinalityGateError::ForeignChain);
        }

        if incoming.height() == self.head.height() {
            if incoming.cut_id() == self.head.cut_id() {
                return Ok(FinalityInstall::Replay);
            }

            // Two cuts at one height follow the same rules.
            if incoming.protocol_version() != self.head.protocol_version() {
                return Err(FinalityGateError::ProtocolVersion);
            }
            certified
                .candidate()
                .follows(self.parent)
                .map_err(FinalityGateError::Successor)?;
            if incoming.params_hash() != self.head.params_hash() {
                return Err(FinalityGateError::Parameters);
            }
            if incoming.validator_set_id() != self.head.validator_set_id() {
                return Err(FinalityGateError::ValidatorSet);
            }

            self.conflict = Some(FinalityConflict {
                accepted: self.accepted.clone(),
                conflicting: certified,
            });
            return Err(FinalityGateError::Conflict);
        }

        if incoming.height() < self.head.height() {
            return Err(FinalityGateError::Stale {
                finalized_height: self.head.height(),
                received_height: incoming.height(),
            });
        }

        let expected_height = self
            .head
            .height()
            .checked_add(1)
            .expect("a greater u64 height implies a direct successor is representable");
        if incoming.height() != expected_height {
            return Err(FinalityGateError::Skipped {
                finalized_height: self.head.height(),
                expected_height,
                received_height: incoming.height(),
            });
        }

        certified
            .candidate()
            .follows(self.head)
            .map_err(FinalityGateError::Successor)?;

        self.parent = self.head;
        self.head = incoming;
        self.accepted = certified;
        Ok(FinalityInstall::Applied)
    }
}

impl FinalityConflict {
    pub fn height(&self) -> u64 {
        self.accepted.head().height()
    }

    pub fn accepted_cut_id(&self) -> Hash384 {
        self.accepted.head().cut_id()
    }

    pub fn conflicting_cut_id(&self) -> Hash384 {
        self.conflicting.head().cut_id()
    }

    pub fn accepted(&self) -> &CertifiedCut {
        &self.accepted
    }

    pub fn conflicting(&self) -> &CertifiedCut {
        &self.conflicting
    }
}

#[cfg(test)]
#[path = "tests/finality.rs"]
mod tests;
