use crate::StoreIdentity;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::DecodedFinalizedHeadRecord;
use thiserror::Error;

pub const RETENTION_CHECKPOINT_VERSION: u16 = 1;
pub const RETENTION_CHECKPOINT_DOMAIN: &[u8] = b"TRAI_RETENTION_CHECKPOINT_V1";
pub const RETENTION_CHECKPOINT_BYTES: usize = 444;

/// One independently retained historical stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionDataKind {
    CertifiedCuts,
    Headers,
    Bodies,
    StateSnapshots,
}

/// Oldest retained finalized height for each historical stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionFloors {
    certified_cut: u64,
    header: u64,
    body: u64,
    state_snapshot: u64,
}

/// Finalized state to which a locally stored snapshot is anchored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotAnchor {
    height: u64,
    cut_id: Hash384,
    state_root: Hash384,
    manifest_commitment: Hash384,
}

/// Durable description of a completed retention boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionCheckpoint {
    chain_id: Hash384,
    genesis_id: Hash384,
    params_hash: Hash384,
    protocol_version: u16,
    generation: u64,
    finalized_height: u64,
    finalized_cut_id: Hash384,
    finalized_state_root: Hash384,
    snapshot: SnapshotAnchor,
    floors: RetentionFloors,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RetentionCheckpointError {
    #[error("retention checkpoint has the wrong length")]
    WrongLength,
    #[error("unsupported retention checkpoint version {0}")]
    UnsupportedVersion(u16),
    #[error("retention checkpoint protocol version must be non-zero")]
    ZeroProtocolVersion,
    #[error("retention checkpoint generation must be non-zero")]
    ZeroGeneration,
    #[error("retention checkpoint chain ID must be non-zero")]
    ZeroChainId,
    #[error("retention checkpoint genesis ID must be non-zero")]
    ZeroGenesisId,
    #[error("retention checkpoint parameters hash must be non-zero")]
    ZeroParamsHash,
    #[error("retention checkpoint finalized cut ID must be non-zero")]
    ZeroFinalizedCutId,
    #[error("retention checkpoint finalized state root must be non-zero")]
    ZeroFinalizedStateRoot,
    #[error("retention checkpoint snapshot cut ID must be non-zero")]
    ZeroSnapshotCutId,
    #[error("retention checkpoint snapshot state root must be non-zero")]
    ZeroSnapshotStateRoot,
    #[error("retention checkpoint snapshot manifest commitment must be non-zero")]
    ZeroSnapshotManifestCommitment,
    #[error(
        "retention checkpoint snapshot height {snapshot_height} exceeds finalized height {finalized_height}"
    )]
    SnapshotBeyondFinalized {
        snapshot_height: u64,
        finalized_height: u64,
    },
    #[error("retention checkpoint snapshot cut ID does not match its finalized anchor")]
    SnapshotFinalizedCutMismatch,
    #[error("retention checkpoint snapshot state root does not match its finalized anchor")]
    SnapshotFinalizedStateMismatch,
    #[error(
        "retention checkpoint {kind:?} floor {floor} exceeds finalized height {finalized_height}"
    )]
    FloorBeyondFinalized {
        kind: RetentionDataKind,
        floor: u64,
        finalized_height: u64,
    },
    #[error(
        "retention checkpoint snapshot at height {snapshot_height} is before body floor {body_floor}"
    )]
    SnapshotBeforeBodyFloor {
        snapshot_height: u64,
        body_floor: u64,
    },
    #[error(
        "retention checkpoint snapshot at height {snapshot_height} is not retained by snapshot floor {snapshot_floor}"
    )]
    SnapshotNotRetained {
        snapshot_height: u64,
        snapshot_floor: u64,
    },
    #[error("retention checkpoint does not match the configured chain ID")]
    ChainIdMismatch,
    #[error("retention checkpoint does not match the configured genesis ID")]
    GenesisIdMismatch,
    #[error("retention checkpoint does not match the current finalized head")]
    FinalizedHeadMismatch,
    #[error("retention checkpoint generation does not directly follow its predecessor")]
    GenerationDiscontinuity,
    #[error("retention checkpoint finalized height regresses")]
    FinalizedHeightRegression,
    #[error("retention checkpoint {kind:?} floor regresses from {previous} to {current}")]
    FloorRegression {
        kind: RetentionDataKind,
        previous: u64,
        current: u64,
    },
}

impl RetentionFloors {
    pub const fn new(certified_cut: u64, header: u64, body: u64, state_snapshot: u64) -> Self {
        Self {
            certified_cut,
            header,
            body,
            state_snapshot,
        }
    }

    pub const fn floor(self, kind: RetentionDataKind) -> u64 {
        match kind {
            RetentionDataKind::CertifiedCuts => self.certified_cut,
            RetentionDataKind::Headers => self.header,
            RetentionDataKind::Bodies => self.body,
            RetentionDataKind::StateSnapshots => self.state_snapshot,
        }
    }
}

impl SnapshotAnchor {
    pub fn new(
        height: u64,
        cut_id: Hash384,
        state_root: Hash384,
        manifest_commitment: Hash384,
    ) -> Result<Self, RetentionCheckpointError> {
        if cut_id == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroSnapshotCutId);
        }
        if state_root == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroSnapshotStateRoot);
        }
        if manifest_commitment == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroSnapshotManifestCommitment);
        }
        Ok(Self {
            height,
            cut_id,
            state_root,
            manifest_commitment,
        })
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

    pub const fn manifest_commitment(self) -> Hash384 {
        self.manifest_commitment
    }
}

impl RetentionCheckpoint {
    pub fn from_finalized_head(
        identity: StoreIdentity,
        finalized: DecodedFinalizedHeadRecord,
        snapshot: SnapshotAnchor,
        floors: RetentionFloors,
        generation: u64,
    ) -> Result<Self, RetentionCheckpointError> {
        if finalized.chain_id() != identity.chain_id() {
            return Err(RetentionCheckpointError::ChainIdMismatch);
        }

        let checkpoint = Self {
            chain_id: identity.chain_id(),
            genesis_id: identity.genesis_hash(),
            params_hash: finalized.params_hash(),
            protocol_version: finalized.protocol_version(),
            generation,
            finalized_height: finalized.height(),
            finalized_cut_id: finalized.cut_id(),
            finalized_state_root: finalized.state_root(),
            snapshot,
            floors,
        };
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RetentionCheckpointError> {
        let bytes: &[u8; RETENTION_CHECKPOINT_BYTES] = bytes
            .try_into()
            .map_err(|_| RetentionCheckpointError::WrongLength)?;
        let mut offset = 0;
        let version = u16::from_be_bytes(read(bytes, &mut offset));
        if version != RETENTION_CHECKPOINT_VERSION {
            return Err(RetentionCheckpointError::UnsupportedVersion(version));
        }

        let checkpoint = Self {
            protocol_version: u16::from_be_bytes(read(bytes, &mut offset)),
            chain_id: Hash384(read(bytes, &mut offset)),
            genesis_id: Hash384(read(bytes, &mut offset)),
            params_hash: Hash384(read(bytes, &mut offset)),
            generation: u64::from_be_bytes(read(bytes, &mut offset)),
            finalized_height: u64::from_be_bytes(read(bytes, &mut offset)),
            finalized_cut_id: Hash384(read(bytes, &mut offset)),
            finalized_state_root: Hash384(read(bytes, &mut offset)),
            snapshot: SnapshotAnchor {
                height: u64::from_be_bytes(read(bytes, &mut offset)),
                cut_id: Hash384(read(bytes, &mut offset)),
                state_root: Hash384(read(bytes, &mut offset)),
                manifest_commitment: Hash384(read(bytes, &mut offset)),
            },
            floors: RetentionFloors::new(
                u64::from_be_bytes(read(bytes, &mut offset)),
                u64::from_be_bytes(read(bytes, &mut offset)),
                u64::from_be_bytes(read(bytes, &mut offset)),
                u64::from_be_bytes(read(bytes, &mut offset)),
            ),
        };
        debug_assert_eq!(offset, RETENTION_CHECKPOINT_BYTES);
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    pub fn encode(self) -> [u8; RETENTION_CHECKPOINT_BYTES] {
        let mut bytes = [0; RETENTION_CHECKPOINT_BYTES];
        let mut offset = 0;
        write(
            &mut bytes,
            &mut offset,
            &RETENTION_CHECKPOINT_VERSION.to_be_bytes(),
        );
        write(
            &mut bytes,
            &mut offset,
            &self.protocol_version.to_be_bytes(),
        );
        write(&mut bytes, &mut offset, self.chain_id.as_bytes());
        write(&mut bytes, &mut offset, self.genesis_id.as_bytes());
        write(&mut bytes, &mut offset, self.params_hash.as_bytes());
        write(&mut bytes, &mut offset, &self.generation.to_be_bytes());
        write(
            &mut bytes,
            &mut offset,
            &self.finalized_height.to_be_bytes(),
        );
        write(&mut bytes, &mut offset, self.finalized_cut_id.as_bytes());
        write(
            &mut bytes,
            &mut offset,
            self.finalized_state_root.as_bytes(),
        );
        write(&mut bytes, &mut offset, &self.snapshot.height.to_be_bytes());
        write(&mut bytes, &mut offset, self.snapshot.cut_id.as_bytes());
        write(&mut bytes, &mut offset, self.snapshot.state_root.as_bytes());
        write(
            &mut bytes,
            &mut offset,
            self.snapshot.manifest_commitment.as_bytes(),
        );
        for kind in [
            RetentionDataKind::CertifiedCuts,
            RetentionDataKind::Headers,
            RetentionDataKind::Bodies,
            RetentionDataKind::StateSnapshots,
        ] {
            write(
                &mut bytes,
                &mut offset,
                &self.floors.floor(kind).to_be_bytes(),
            );
        }
        debug_assert_eq!(offset, RETENTION_CHECKPOINT_BYTES);
        bytes
    }

    pub fn commitment(self) -> Hash384 {
        let encoded = self.encode();
        sha384_domain_hash(RETENTION_CHECKPOINT_DOMAIN, &[&encoded])
    }

    pub fn require_identity(self, identity: StoreIdentity) -> Result<(), RetentionCheckpointError> {
        if self.chain_id != identity.chain_id() {
            return Err(RetentionCheckpointError::ChainIdMismatch);
        }
        if self.genesis_id != identity.genesis_hash() {
            return Err(RetentionCheckpointError::GenesisIdMismatch);
        }
        Ok(())
    }

    /// Checks the stored anchor against the durable finalized head before pruning resumes.
    pub fn require_finalized_head(
        self,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<(), RetentionCheckpointError> {
        if self.chain_id != finalized.chain_id()
            || self.params_hash != finalized.params_hash()
            || self.protocol_version != finalized.protocol_version()
            || self.finalized_height != finalized.height()
            || self.finalized_cut_id != finalized.cut_id()
            || self.finalized_state_root != finalized.state_root()
        {
            return Err(RetentionCheckpointError::FinalizedHeadMismatch);
        }
        Ok(())
    }

    /// Checks that a checkpoint belongs to this finalized chain tip or an earlier one.
    pub fn require_not_after_finalized_head(
        self,
        finalized: DecodedFinalizedHeadRecord,
    ) -> Result<(), RetentionCheckpointError> {
        if self.chain_id != finalized.chain_id()
            || self.params_hash != finalized.params_hash()
            || self.protocol_version != finalized.protocol_version()
            || self.finalized_height > finalized.height()
            || (self.finalized_height == finalized.height()
                && (self.finalized_cut_id != finalized.cut_id()
                    || self.finalized_state_root != finalized.state_root()))
        {
            return Err(RetentionCheckpointError::FinalizedHeadMismatch);
        }
        Ok(())
    }

    /// A nonzero body floor is safe only when the current snapshot covers it.
    pub const fn ready_to_prune(self) -> bool {
        self.floors.body != 0
            && self.snapshot.height >= self.floors.body
            && self.floors.state_snapshot <= self.snapshot.height
    }

    pub fn require_successor_of(self, previous: Self) -> Result<(), RetentionCheckpointError> {
        if self.chain_id != previous.chain_id
            || self.genesis_id != previous.genesis_id
            || self.params_hash != previous.params_hash
            || self.protocol_version != previous.protocol_version
            || previous.generation.checked_add(1) != Some(self.generation)
        {
            return Err(RetentionCheckpointError::GenerationDiscontinuity);
        }
        if self.finalized_height < previous.finalized_height {
            return Err(RetentionCheckpointError::FinalizedHeightRegression);
        }
        if self.finalized_height == previous.finalized_height
            && (self.finalized_cut_id != previous.finalized_cut_id
                || self.finalized_state_root != previous.finalized_state_root)
        {
            return Err(RetentionCheckpointError::FinalizedHeadMismatch);
        }
        for kind in [
            RetentionDataKind::CertifiedCuts,
            RetentionDataKind::Headers,
            RetentionDataKind::Bodies,
            RetentionDataKind::StateSnapshots,
        ] {
            let current = self.floors.floor(kind);
            let previous = previous.floors.floor(kind);
            if current < previous {
                return Err(RetentionCheckpointError::FloorRegression {
                    kind,
                    previous,
                    current,
                });
            }
        }
        Ok(())
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn params_hash(self) -> Hash384 {
        self.params_hash
    }

    pub const fn generation(self) -> u64 {
        self.generation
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

    pub const fn snapshot(self) -> SnapshotAnchor {
        self.snapshot
    }

    pub const fn floors(self) -> RetentionFloors {
        self.floors
    }

    fn validate(self) -> Result<(), RetentionCheckpointError> {
        if self.protocol_version == 0 {
            return Err(RetentionCheckpointError::ZeroProtocolVersion);
        }
        if self.generation == 0 {
            return Err(RetentionCheckpointError::ZeroGeneration);
        }
        if self.chain_id == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroChainId);
        }
        if self.genesis_id == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroGenesisId);
        }
        if self.params_hash == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroParamsHash);
        }
        if self.finalized_cut_id == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroFinalizedCutId);
        }
        if self.finalized_state_root == Hash384::ZERO {
            return Err(RetentionCheckpointError::ZeroFinalizedStateRoot);
        }
        SnapshotAnchor::new(
            self.snapshot.height,
            self.snapshot.cut_id,
            self.snapshot.state_root,
            self.snapshot.manifest_commitment,
        )?;
        if self.snapshot.height > self.finalized_height {
            return Err(RetentionCheckpointError::SnapshotBeyondFinalized {
                snapshot_height: self.snapshot.height,
                finalized_height: self.finalized_height,
            });
        }
        if self.snapshot.height == self.finalized_height
            && self.snapshot.cut_id != self.finalized_cut_id
        {
            return Err(RetentionCheckpointError::SnapshotFinalizedCutMismatch);
        }
        if self.snapshot.height == self.finalized_height
            && self.snapshot.state_root != self.finalized_state_root
        {
            return Err(RetentionCheckpointError::SnapshotFinalizedStateMismatch);
        }
        for kind in [
            RetentionDataKind::CertifiedCuts,
            RetentionDataKind::Headers,
            RetentionDataKind::Bodies,
            RetentionDataKind::StateSnapshots,
        ] {
            let floor = self.floors.floor(kind);
            if floor > self.finalized_height {
                return Err(RetentionCheckpointError::FloorBeyondFinalized {
                    kind,
                    floor,
                    finalized_height: self.finalized_height,
                });
            }
        }
        if self.floors.body != 0 && self.snapshot.height < self.floors.body {
            return Err(RetentionCheckpointError::SnapshotBeforeBodyFloor {
                snapshot_height: self.snapshot.height,
                body_floor: self.floors.body,
            });
        }
        if self.floors.state_snapshot > self.snapshot.height {
            return Err(RetentionCheckpointError::SnapshotNotRetained {
                snapshot_height: self.snapshot.height,
                snapshot_floor: self.floors.state_snapshot,
            });
        }
        Ok(())
    }
}

fn write(bytes: &mut [u8], offset: &mut usize, value: &[u8]) {
    let end = *offset + value.len();
    bytes[*offset..end].copy_from_slice(value);
    *offset = end;
}

fn read<const N: usize>(bytes: &[u8], offset: &mut usize) -> [u8; N] {
    let end = *offset + N;
    let value = bytes[*offset..end]
        .try_into()
        .expect("fixed retention checkpoint field");
    *offset = end;
    value
}

#[cfg(test)]
#[path = "tests/retention_checkpoint.rs"]
mod tests;
