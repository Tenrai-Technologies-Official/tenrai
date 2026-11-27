use tenrai_primitives::Hash384;
use thiserror::Error;

pub const EPOCH_SNAPSHOT_ANCHOR_VERSION: u16 = 1;
pub const EPOCH_SNAPSHOT_ANCHOR_GENESIS_BYTES: usize = 163;
pub const EPOCH_SNAPSHOT_ANCHOR_FINALIZED_BYTES: usize = 267;

/// A finalized state named by an epoch snapshot record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedEpochSnapshotSource {
    height: u64,
    cut_id: Hash384,
    state_root: Hash384,
}

/// Provenance encoded by the canonical epoch snapshot record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochSnapshotAnchorOrigin {
    Genesis,
    Finalized(FinalizedEpochSnapshotSource),
}

/// Index entry for epoch state committed by a finalized cut; the payload stays in the state store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochSnapshotAnchor {
    epoch: u64,
    finalized_height: u64,
    finalized_cut_id: Hash384,
    finalized_state_root: Hash384,
    epoch_state_root: Hash384,
    origin: EpochSnapshotAnchorOrigin,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EpochSnapshotAnchorError {
    #[error("epoch snapshot anchor has the wrong length")]
    WrongLength,
    #[error("epoch snapshot anchor version {0} is unsupported")]
    UnsupportedVersion(u16),
    #[error("epoch snapshot anchor origin {0} is unsupported")]
    UnsupportedOrigin(u8),
}

impl FinalizedEpochSnapshotSource {
    pub const fn new(height: u64, cut_id: Hash384, state_root: Hash384) -> Self {
        Self {
            height,
            cut_id,
            state_root,
        }
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    pub const fn state_root(self) -> Hash384 {
        self.state_root
    }
}

impl EpochSnapshotAnchor {
    pub const fn new(
        epoch: u64,
        finalized_height: u64,
        finalized_cut_id: Hash384,
        finalized_state_root: Hash384,
        epoch_state_root: Hash384,
        origin: EpochSnapshotAnchorOrigin,
    ) -> Self {
        Self {
            epoch,
            finalized_height,
            finalized_cut_id,
            finalized_state_root,
            epoch_state_root,
            origin,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EpochSnapshotAnchorError> {
        if bytes.len() < EPOCH_SNAPSHOT_ANCHOR_GENESIS_BYTES {
            return Err(EpochSnapshotAnchorError::WrongLength);
        }
        let version = u16::from_be_bytes(bytes[0..2].try_into().expect("fixed anchor version"));
        if version != EPOCH_SNAPSHOT_ANCHOR_VERSION {
            return Err(EpochSnapshotAnchorError::UnsupportedVersion(version));
        }
        let origin = match bytes[162] {
            0 if bytes.len() == EPOCH_SNAPSHOT_ANCHOR_GENESIS_BYTES => {
                EpochSnapshotAnchorOrigin::Genesis
            }
            1 if bytes.len() == EPOCH_SNAPSHOT_ANCHOR_FINALIZED_BYTES => {
                EpochSnapshotAnchorOrigin::Finalized(FinalizedEpochSnapshotSource::new(
                    u64::from_be_bytes(bytes[163..171].try_into().expect("fixed source height")),
                    Hash384(bytes[171..219].try_into().expect("fixed source cut ID")),
                    Hash384(bytes[219..267].try_into().expect("fixed source state root")),
                ))
            }
            0 | 1 => return Err(EpochSnapshotAnchorError::WrongLength),
            value => return Err(EpochSnapshotAnchorError::UnsupportedOrigin(value)),
        };
        Ok(Self::new(
            u64::from_be_bytes(bytes[2..10].try_into().expect("fixed anchor epoch")),
            u64::from_be_bytes(bytes[10..18].try_into().expect("fixed finalized height")),
            Hash384(bytes[18..66].try_into().expect("fixed finalized cut ID")),
            Hash384(
                bytes[66..114]
                    .try_into()
                    .expect("fixed finalized state root"),
            ),
            Hash384(bytes[114..162].try_into().expect("fixed epoch root")),
            origin,
        ))
    }

    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(match self.origin {
            EpochSnapshotAnchorOrigin::Genesis => EPOCH_SNAPSHOT_ANCHOR_GENESIS_BYTES,
            EpochSnapshotAnchorOrigin::Finalized(_) => EPOCH_SNAPSHOT_ANCHOR_FINALIZED_BYTES,
        });
        bytes.extend_from_slice(&EPOCH_SNAPSHOT_ANCHOR_VERSION.to_be_bytes());
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.extend_from_slice(&self.finalized_height.to_be_bytes());
        bytes.extend_from_slice(self.finalized_cut_id.as_bytes());
        bytes.extend_from_slice(self.finalized_state_root.as_bytes());
        bytes.extend_from_slice(self.epoch_state_root.as_bytes());
        match self.origin {
            EpochSnapshotAnchorOrigin::Genesis => bytes.push(0),
            EpochSnapshotAnchorOrigin::Finalized(source) => {
                bytes.push(1);
                bytes.extend_from_slice(&source.height.to_be_bytes());
                bytes.extend_from_slice(source.cut_id.as_bytes());
                bytes.extend_from_slice(source.state_root.as_bytes());
            }
        }
        bytes
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn finalized_height(self) -> u64 {
        self.finalized_height
    }

    pub const fn finalized_cut_id(self) -> Hash384 {
        self.finalized_cut_id
    }

    pub const fn finalized_state_root(self) -> Hash384 {
        self.finalized_state_root
    }

    pub const fn epoch_state_root(self) -> Hash384 {
        self.epoch_state_root
    }

    pub const fn origin(self) -> EpochSnapshotAnchorOrigin {
        self.origin
    }
}

#[cfg(test)]
#[path = "tests/epoch_snapshot.rs"]
mod tests;
