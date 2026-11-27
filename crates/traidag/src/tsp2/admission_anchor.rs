//! Finalized-state binding for a TSP-2 admission anchor.
//!
//! It reconstructs the TSP-2 extension from locally verified finality only.

use super::Tsp2StateExtension;
use crate::{FinalizedHead, StateCommitment, disabled_compute_root};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Immutable finality anchor of TSP-2.
///
/// It is reconstructed locally from one finalized head and the complete TSP-2
/// extension before a statement or witness can consume it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2FinalizedAnchor {
    head: FinalizedHead,
    private_state_root: Hash384,
}

impl Tsp2FinalizedAnchor {
    fn new(
        head: FinalizedHead,
        private_state_root: Hash384,
    ) -> Result<Self, Tsp2AdmissionAnchorContextError> {
        if head.cut_id() == Hash384::ZERO {
            return Err(Tsp2AdmissionAnchorContextError::ZeroCutId);
        }
        if head.state_root() == Hash384::ZERO {
            return Err(Tsp2AdmissionAnchorContextError::ZeroStateRoot);
        }
        if private_state_root == Hash384::ZERO {
            return Err(Tsp2AdmissionAnchorContextError::ZeroRoot);
        }
        Ok(Self {
            head,
            private_state_root,
        })
    }

    pub(crate) const fn height(self) -> u64 {
        self.head.height()
    }

    pub(crate) const fn cut_id(self) -> Hash384 {
        self.head.cut_id()
    }

    pub(crate) const fn state_root(self) -> Hash384 {
        self.head.state_root()
    }

    pub(crate) const fn private_state_root(self) -> Hash384 {
        self.private_state_root
    }

    /// Full finalized head retained for lineage proofs, including the pacing slot and
    /// committee ID omitted from the public anchor.
    pub(crate) const fn head(self) -> FinalizedHead {
        self.head
    }
}

/// TSP-2 admission anchor derived from finalized state. Read private state roots
/// through `Self::extension`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2AdmissionAnchorContext {
    chain_id: Hash384,
    rules_hash: Hash384,
    protocol_version: u16,
    anchor: Tsp2FinalizedAnchor,
    extension: Tsp2StateExtension,
}

/// Failures while deriving or matching a finalized TSP-2 admission anchor.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum Tsp2AdmissionAnchorContextError {
    #[error("TSP-2 admission anchor has a zero cut ID")]
    ZeroCutId,
    #[error("TSP-2 admission anchor has a zero state root")]
    ZeroStateRoot,
    #[error("TSP-2 admission anchor has a zero TSP-2 root")]
    ZeroRoot,
    #[error("TSP-2 admission anchor head and state use different protocol versions")]
    ProtocolVersionMismatch,
    #[error("TSP-2 admission anchor head and state use different heights")]
    HeightMismatch,
    #[error("TSP-2 admission anchor head and state use different parameter hashes")]
    ParamsHashMismatch,
    #[error("TSP-2 admission anchor head does not commit to the supplied state")]
    StateRootMismatch,
    #[error("TSP-2 admission anchor requires an active compute-state extension")]
    InactiveComputeRoot,
    #[error("TSP-2 extension does not match the finalized compute root")]
    ExtensionRootMismatch,
}

impl Tsp2AdmissionAnchorContext {
    /// Authenticate the complete TSP-2 extension before deriving the anchor.
    pub fn from_finalized_state(
        head: FinalizedHead,
        state: StateCommitment,
        extension: Tsp2StateExtension,
    ) -> Result<Self, Tsp2AdmissionAnchorContextError> {
        if head.protocol_version() != state.protocol_version() {
            return Err(Tsp2AdmissionAnchorContextError::ProtocolVersionMismatch);
        }
        if head.height() != state.height() {
            return Err(Tsp2AdmissionAnchorContextError::HeightMismatch);
        }
        if head.params_hash() != state.params_hash() {
            return Err(Tsp2AdmissionAnchorContextError::ParamsHashMismatch);
        }
        if head.state_root() != state.root() {
            return Err(Tsp2AdmissionAnchorContextError::StateRootMismatch);
        }
        if state.compute_root() == disabled_compute_root() {
            return Err(Tsp2AdmissionAnchorContextError::InactiveComputeRoot);
        }
        if extension.root() != state.compute_root() {
            return Err(Tsp2AdmissionAnchorContextError::ExtensionRootMismatch);
        }

        Ok(Self {
            chain_id: head.chain_id(),
            rules_hash: head.params_hash(),
            protocol_version: head.protocol_version(),
            anchor: Tsp2FinalizedAnchor::new(head, extension.root())?,
            extension,
        })
    }

    /// Returns the outer anchor accepted for this TSP-2 context.
    pub(crate) const fn anchor(self) -> Tsp2FinalizedAnchor {
        self.anchor
    }

    /// Returns the network identity authenticated by finalized state.
    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    /// Returns the rules commitment authenticated by finalized state.
    pub const fn rules_hash(self) -> Hash384 {
        self.rules_hash
    }

    /// Returns the protocol version authenticated by finalized state.
    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    /// Returns all authenticated TSP-2 extension children.
    pub const fn extension(self) -> Tsp2StateExtension {
        self.extension
    }
}

#[cfg(test)]
mod tests;
