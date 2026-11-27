use super::descriptor::GenesisDescriptor;
use crate::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, Network, RuleSchedule};
use tenrai_primitives::Hash384;
use thiserror::Error;

const MAINNET_FINALIZED_CHECKPOINT: &str =
    include_str!("../../../../config/mainnet.finalized-checkpoint");
const CHECKPOINT_FORMAT: &str = "TRAI_MAINNET_FINALIZED_CHECKPOINT_V1";

/// A finalized cut selected by the mainnet checkpoint ceremony.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedFinalizedCheckpoint {
    genesis_id: Hash384,
    head: FinalizedHead,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum MainnetCheckpointError {
    #[error("compiled mainnet finalized checkpoint is malformed")]
    Malformed,
    #[error("compiled mainnet finalized checkpoint does not match this build's genesis identity")]
    GenesisIdentity,
    #[error("compiled mainnet finalized checkpoint does not match finalized height {height}")]
    Mismatch { height: u64 },
}

impl TrustedFinalizedCheckpoint {
    /// Construct a trusted checkpoint from an already verified bridge anchor.
    pub(crate) const fn from_verified_snapshot_anchor(
        genesis_id: Hash384,
        head: FinalizedHead,
    ) -> Self {
        Self { genesis_id, head }
    }

    pub const fn genesis_id(self) -> Hash384 {
        self.genesis_id
    }

    pub const fn head(self) -> FinalizedHead {
        self.head
    }

    pub const fn height(self) -> u64 {
        self.head.height()
    }

    pub fn require_head(self, head: FinalizedHead) -> Result<(), MainnetCheckpointError> {
        if self.head == head {
            Ok(())
        } else {
            Err(MainnetCheckpointError::Mismatch {
                height: self.height(),
            })
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub const fn for_test(genesis_id: Hash384, head: FinalizedHead) -> Self {
        Self { genesis_id, head }
    }
}

/// Loads the optional finalized checkpoint compiled into a mainnet release. It carries the
/// rules of its own height, which may be those of an upgrade. `NONE` means no checkpoint.
pub fn require_mainnet_finalized_checkpoint(
    rules: RuleSchedule,
    descriptor: GenesisDescriptor,
) -> Result<Option<TrustedFinalizedCheckpoint>, MainnetCheckpointError> {
    let Some(checkpoint) = checkpoint_for(descriptor.network(), MAINNET_FINALIZED_CHECKPOINT)?
    else {
        return Ok(None);
    };
    if checkpoint.genesis_id != descriptor.genesis_id()
        || checkpoint.head.chain_id() != descriptor.chain_id()
        || rules.of_head(checkpoint.head).is_none()
    {
        return Err(MainnetCheckpointError::GenesisIdentity);
    }
    Ok(Some(checkpoint))
}

fn checkpoint_for(
    network: Network,
    source: &str,
) -> Result<Option<TrustedFinalizedCheckpoint>, MainnetCheckpointError> {
    if network != Network::Mainnet || source.trim() == "NONE" {
        return Ok(None);
    }
    parse_checkpoint(source).map(Some)
}

fn parse_checkpoint(source: &str) -> Result<TrustedFinalizedCheckpoint, MainnetCheckpointError> {
    let mut lines = source.lines();
    let Some(first) = lines.next() else {
        return Err(MainnetCheckpointError::Malformed);
    };
    if first != CHECKPOINT_FORMAT {
        return Err(MainnetCheckpointError::Malformed);
    }

    let Some(genesis_id) = lines
        .next()
        .and_then(|line| line.strip_prefix("genesis_id="))
    else {
        return Err(MainnetCheckpointError::Malformed);
    };
    let Some(head) = lines
        .next()
        .and_then(|line| line.strip_prefix("finalized_head="))
    else {
        return Err(MainnetCheckpointError::Malformed);
    };
    if lines.next().is_some() {
        return Err(MainnetCheckpointError::Malformed);
    }

    let genesis_id = parse_hash(genesis_id)?;
    let head = FinalizedHead::decode_record(&decode_head_record(head)?)
        .map_err(|_| MainnetCheckpointError::Malformed)?
        .into_head();
    if head.height() == 0 || head.pacing_slot() != head.height() {
        return Err(MainnetCheckpointError::Malformed);
    }

    Ok(TrustedFinalizedCheckpoint { genesis_id, head })
}

fn parse_hash(value: &str) -> Result<Hash384, MainnetCheckpointError> {
    let hash = Hash384::from_hex(value).map_err(|_| MainnetCheckpointError::Malformed)?;
    (hash.to_hex() == value)
        .then_some(hash)
        .ok_or(MainnetCheckpointError::Malformed)
}

fn decode_head_record(
    value: &str,
) -> Result<[u8; FINALIZED_HEAD_RECORD_BYTES], MainnetCheckpointError> {
    if value.len() != FINALIZED_HEAD_RECORD_BYTES * 2 {
        return Err(MainnetCheckpointError::Malformed);
    }

    let mut record = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    for (index, bytes) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        record[index] = (hex_nibble(bytes[0])? << 4) | hex_nibble(bytes[1])?;
    }
    Ok(record)
}

fn hex_nibble(value: u8) -> Result<u8, MainnetCheckpointError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(MainnetCheckpointError::Malformed),
    }
}

#[cfg(test)]
#[path = "tests/checkpoint.rs"]
mod tests;
