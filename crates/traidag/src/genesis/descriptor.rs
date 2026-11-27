use crate::{
    ConsensusProfile, DecodedFinalizedHeadRecord, FINALIZED_HEAD_RECORD_BYTES, FinalizedHead,
    FinalizedHeadRecordError, Network,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const GENESIS_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_GENESIS_FINALIZED_HEAD_V1";

/// Immutable network identity derived from the canonical height-zero head record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenesisDescriptor {
    network: Network,
    chain_id: Hash384,
    protocol_version: u16,
    params_hash: Hash384,
    genesis_id: Hash384,
    head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum GenesisDescriptorError {
    #[error("genesis head must use finalized height zero")]
    Height,
    #[error("genesis head must use pacing slot zero")]
    PacingSlot,
    #[error("genesis head chain ID does not match the consensus profile")]
    ChainId,
    #[error("genesis head protocol version does not match the consensus profile")]
    ProtocolVersion,
    #[error("genesis head parameter hash does not match the consensus profile")]
    Parameters,
    #[error("invalid genesis head record: {0}")]
    Record(#[from] FinalizedHeadRecordError),
}

impl GenesisDescriptor {
    pub fn new(
        profile: ConsensusProfile,
        cut_id: Hash384,
        state_root: Hash384,
        validator_set_id: Hash384,
    ) -> Result<Self, GenesisDescriptorError> {
        let rules = profile.execution_rules();
        let params_hash = profile.params_hash();
        let mut record = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
        record[0..48].copy_from_slice(rules.chain_id().as_bytes());
        record[48..50].copy_from_slice(&rules.protocol_version().to_be_bytes());
        record[50..58].copy_from_slice(&0_u64.to_be_bytes());
        record[58..66].copy_from_slice(&0_u64.to_be_bytes());
        record[66..114].copy_from_slice(cut_id.as_bytes());
        record[114..162].copy_from_slice(state_root.as_bytes());
        record[162..210].copy_from_slice(validator_set_id.as_bytes());
        record[210..258].copy_from_slice(params_hash.as_bytes());
        Self::from_record(profile, &record)
    }

    pub fn from_record(
        profile: ConsensusProfile,
        record: &[u8],
    ) -> Result<Self, GenesisDescriptorError> {
        let record: [u8; FINALIZED_HEAD_RECORD_BYTES] = record
            .try_into()
            .map_err(|_| FinalizedHeadRecordError::WrongLength)?;
        let head = FinalizedHead::decode_record(&record)?;
        Self::from_decoded_record(profile, record, head)
    }

    fn from_decoded_record(
        profile: ConsensusProfile,
        head_record: [u8; FINALIZED_HEAD_RECORD_BYTES],
        head: DecodedFinalizedHeadRecord,
    ) -> Result<Self, GenesisDescriptorError> {
        let rules = profile.execution_rules();
        if head.height() != 0 {
            return Err(GenesisDescriptorError::Height);
        }
        if head.pacing_slot() != 0 {
            return Err(GenesisDescriptorError::PacingSlot);
        }
        if head.chain_id() != rules.chain_id() {
            return Err(GenesisDescriptorError::ChainId);
        }
        if head.protocol_version() != rules.protocol_version() {
            return Err(GenesisDescriptorError::ProtocolVersion);
        }
        let params_hash = profile.params_hash();
        if head.params_hash() != params_hash {
            return Err(GenesisDescriptorError::Parameters);
        }

        Ok(Self {
            network: rules.network(),
            chain_id: head.chain_id(),
            protocol_version: head.protocol_version(),
            params_hash,
            genesis_id: sha384_domain_hash(GENESIS_DESCRIPTOR_DOMAIN, &[&head_record]),
            head_record,
        })
    }

    pub const fn network(self) -> Network {
        self.network
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn params_hash(self) -> Hash384 {
        self.params_hash
    }

    pub const fn genesis_id(self) -> Hash384 {
        self.genesis_id
    }

    pub const fn head_record(&self) -> &[u8; FINALIZED_HEAD_RECORD_BYTES] {
        &self.head_record
    }

    /// Returns the canonical height-zero head bound by this descriptor.
    pub fn finalized_head(&self) -> FinalizedHead {
        FinalizedHead::decode_record(&self.head_record)
            .expect("a validated genesis descriptor stores a fixed head record")
            .into_head()
    }

    pub fn decode_head(&self) -> Result<DecodedFinalizedHeadRecord, FinalizedHeadRecordError> {
        FinalizedHead::decode_record(&self.head_record)
    }
}

#[cfg(test)]
#[path = "tests/descriptor.rs"]
mod tests;
