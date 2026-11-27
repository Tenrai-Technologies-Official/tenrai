use super::{
    IncomingHandoffProof, IncomingHandoffProofCodecError, MAX_INCOMING_HANDOFF_PROOF_BYTES,
};
use crate::no_transition_id;
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const CUT_TRANSITION_PROOF_VERSION: u16 = 1;
pub const CUT_TRANSITION_PROOF_HEADER_BYTES: usize = 3;
pub const MAX_CUT_TRANSITION_PROOF_BYTES: usize =
    CUT_TRANSITION_PROOF_HEADER_BYTES + MAX_INCOMING_HANDOFF_PROOF_BYTES;

const ORDINARY_TAG: u8 = 0;
const EPOCH_HANDOFF_TAG: u8 = 1;

/// Evidence committed by a cut when it either remains in or activates an epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CutTransitionProof {
    Ordinary,
    EpochHandoff(Box<IncomingHandoffProof>),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CutTransitionProofError {
    #[error("cut transition proof is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("unsupported cut transition proof version")]
    UnsupportedVersion,
    #[error("unsupported cut transition proof tag")]
    UnsupportedTag,
    #[error(transparent)]
    Handoff(#[from] IncomingHandoffProofCodecError),
}

impl CutTransitionProof {
    pub const fn ordinary() -> Self {
        Self::Ordinary
    }

    pub fn epoch_handoff(proof: IncomingHandoffProof) -> Self {
        Self::EpochHandoff(Box::new(proof))
    }

    /// The identifier committed by the cut header for this transition.
    pub fn transition_id(&self) -> Hash384 {
        match self {
            Self::Ordinary => no_transition_id(),
            Self::EpochHandoff(proof) => proof.descriptor().transition_id(),
        }
    }

    /// Wire layout: version, tag, then an optional descriptor-plus-certificate proof.
    pub fn encode(&self) -> Result<Vec<u8>, CutTransitionProofError> {
        match self {
            Self::Ordinary => {
                let mut bytes = Vec::with_capacity(CUT_TRANSITION_PROOF_HEADER_BYTES);
                bytes.extend_from_slice(&CUT_TRANSITION_PROOF_VERSION.to_be_bytes());
                bytes.push(ORDINARY_TAG);
                Ok(bytes)
            }
            Self::EpochHandoff(proof) => {
                let handoff = proof.encode()?;
                let mut bytes =
                    Vec::with_capacity(CUT_TRANSITION_PROOF_HEADER_BYTES + handoff.len());
                bytes.extend_from_slice(&CUT_TRANSITION_PROOF_VERSION.to_be_bytes());
                bytes.push(EPOCH_HANDOFF_TAG);
                bytes.extend_from_slice(&handoff);
                Ok(bytes)
            }
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CutTransitionProofError> {
        if bytes.len() < CUT_TRANSITION_PROOF_HEADER_BYTES
            || bytes.len() > MAX_CUT_TRANSITION_PROOF_BYTES
        {
            return Err(CutTransitionProofError::NonCanonicalEncoding);
        }

        let version = u16::from_be_bytes(
            bytes[..2]
                .try_into()
                .expect("cut transition proof version has fixed width"),
        );
        if version != CUT_TRANSITION_PROOF_VERSION {
            return Err(CutTransitionProofError::UnsupportedVersion);
        }

        match bytes[2] {
            ORDINARY_TAG if bytes.len() == CUT_TRANSITION_PROOF_HEADER_BYTES => Ok(Self::Ordinary),
            ORDINARY_TAG => Err(CutTransitionProofError::NonCanonicalEncoding),
            EPOCH_HANDOFF_TAG => Ok(Self::epoch_handoff(IncomingHandoffProof::from_bytes(
                &bytes[CUT_TRANSITION_PROOF_HEADER_BYTES..],
            )?)),
            _ => Err(CutTransitionProofError::UnsupportedTag),
        }
    }
}

#[cfg(test)]
#[path = "tests/transition_proof.rs"]
mod tests;
