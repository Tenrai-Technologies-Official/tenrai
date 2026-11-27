use crate::RuleSetId;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const CUT_ID_DOMAIN: &[u8] = b"TRAI_CUT_V1";
pub const CUT_COMMITMENT_BYTES: usize = 546;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CutCommitment {
    chain_id: Hash384,
    protocol_version: u16,
    height: u64,
    pacing_slot: u64,
    previous_cut_id: Hash384,
    execution_id: Hash384,
    registration_root: Hash384,
    post_state_root: Hash384,
    validator_set_id: Hash384,
    params_hash: Hash384,
    transition_id: Hash384,
    availability_outcome_id: Hash384,
    availability_certificate_id: Hash384,
    parent_precommit_receipt_id: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum CutCommitmentError {
    #[error("cut commitment has the wrong length")]
    WrongLength,
}

impl CutCommitment {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        chain_id: Hash384,
        protocol_version: u16,
        height: u64,
        pacing_slot: u64,
        previous_cut_id: Hash384,
        execution_id: Hash384,
        registration_root: Hash384,
        post_state_root: Hash384,
        validator_set_id: Hash384,
        params_hash: Hash384,
        transition_id: Hash384,
        availability_outcome_id: Hash384,
        availability_certificate_id: Hash384,
        parent_precommit_receipt_id: Hash384,
    ) -> Self {
        Self {
            chain_id,
            protocol_version,
            height,
            pacing_slot,
            previous_cut_id,
            execution_id,
            registration_root,
            post_state_root,
            validator_set_id,
            params_hash,
            transition_id,
            availability_outcome_id,
            availability_certificate_id,
            parent_precommit_receipt_id,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CutCommitmentError> {
        let bytes: &[u8; CUT_COMMITMENT_BYTES] = bytes
            .try_into()
            .map_err(|_| CutCommitmentError::WrongLength)?;
        Ok(Self::new(
            Hash384(bytes[0..48].try_into().expect("fixed cut commitment field")),
            u16::from_be_bytes(
                bytes[48..50]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            u64::from_be_bytes(
                bytes[50..58]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            u64::from_be_bytes(
                bytes[58..66]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[66..114]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[114..162]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[162..210]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[210..258]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[258..306]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[306..354]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[354..402]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[402..450]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[450..498]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
            Hash384(
                bytes[498..546]
                    .try_into()
                    .expect("fixed cut commitment field"),
            ),
        ))
    }

    pub fn encode(&self) -> [u8; CUT_COMMITMENT_BYTES] {
        let mut bytes = [0; CUT_COMMITMENT_BYTES];
        bytes[0..48].copy_from_slice(self.chain_id.as_bytes());
        bytes[48..50].copy_from_slice(&self.protocol_version.to_be_bytes());
        bytes[50..58].copy_from_slice(&self.height.to_be_bytes());
        bytes[58..66].copy_from_slice(&self.pacing_slot.to_be_bytes());
        bytes[66..114].copy_from_slice(self.previous_cut_id.as_bytes());
        bytes[114..162].copy_from_slice(self.execution_id.as_bytes());
        bytes[162..210].copy_from_slice(self.registration_root.as_bytes());
        bytes[210..258].copy_from_slice(self.post_state_root.as_bytes());
        bytes[258..306].copy_from_slice(self.validator_set_id.as_bytes());
        bytes[306..354].copy_from_slice(self.params_hash.as_bytes());
        bytes[354..402].copy_from_slice(self.transition_id.as_bytes());
        bytes[402..450].copy_from_slice(self.availability_outcome_id.as_bytes());
        bytes[450..498].copy_from_slice(self.availability_certificate_id.as_bytes());
        bytes[498..546].copy_from_slice(self.parent_precommit_receipt_id.as_bytes());
        bytes
    }

    pub fn id(&self) -> Hash384 {
        sha384_domain_hash(
            CUT_ID_DOMAIN,
            &[
                self.chain_id.as_bytes(),
                &self.protocol_version.to_be_bytes(),
                &self.height.to_be_bytes(),
                &self.pacing_slot.to_be_bytes(),
                self.previous_cut_id.as_bytes(),
                self.execution_id.as_bytes(),
                self.registration_root.as_bytes(),
                self.post_state_root.as_bytes(),
                self.validator_set_id.as_bytes(),
                self.params_hash.as_bytes(),
                self.transition_id.as_bytes(),
                self.availability_outcome_id.as_bytes(),
                self.availability_certificate_id.as_bytes(),
                self.parent_precommit_receipt_id.as_bytes(),
            ],
        )
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn pacing_slot(&self) -> u64 {
        self.pacing_slot
    }

    pub const fn previous_cut_id(&self) -> Hash384 {
        self.previous_cut_id
    }

    pub const fn execution_id(&self) -> Hash384 {
        self.execution_id
    }

    pub const fn registration_root(&self) -> Hash384 {
        self.registration_root
    }

    pub const fn post_state_root(&self) -> Hash384 {
        self.post_state_root
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn params_hash(&self) -> Hash384 {
        self.params_hash
    }

    /// The rules this cut says it follows.
    pub const fn rules(&self) -> RuleSetId {
        RuleSetId {
            protocol_version: self.protocol_version,
            params_hash: self.params_hash,
        }
    }

    pub const fn transition_id(&self) -> Hash384 {
        self.transition_id
    }

    pub const fn availability_outcome_id(&self) -> Hash384 {
        self.availability_outcome_id
    }

    pub const fn availability_certificate_id(&self) -> Hash384 {
        self.availability_certificate_id
    }

    pub const fn parent_precommit_receipt_id(&self) -> Hash384 {
        self.parent_precommit_receipt_id
    }
}

#[cfg(test)]
#[path = "tests/commitment.rs"]
mod tests;
