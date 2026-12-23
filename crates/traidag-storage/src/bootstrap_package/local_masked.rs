use super::layout::{
    PackageBudget, canonical_package_root, directory_entries, read_file, remove_temporary_segment,
    require_directory, write_new_file, write_new_file_atomically,
};
use super::staging::remove_incomplete_root;
use super::{
    BOOTSTRAP_PACKAGE_FORMAT_VERSION, BOOTSTRAP_PACKAGE_READY_BYTES, BOOTSTRAP_PACKAGE_READY_FILE,
    BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY, BootstrapBundlePackageError,
    BootstrapBundlePackageLimits, BootstrapBundlePackageMetadata, BootstrapPackageSinkStreamError,
    PackageMetadata, create_package_root, parse_metadata, verify_into_sink_with_segments,
};
use crate::{
    BootstrapRecoveryStreamError, VerifiedBootstrapRecoveryStream,
    rocks::local_mask::{LOCAL_MASK_FRAME_OVERHEAD, LocalMask, LocalMaskError},
};
use blake3::Hasher;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error as StdError,
    fs,
    path::{Path, PathBuf},
};
use tenrai_traidag::{
    ActiveCommittee, BootstrapContinuation, GenesisDescriptor, RuleSchedule, SegmentDescriptor,
    SnapshotNamespace, SnapshotSegment, SnapshotSemanticLimits, SnapshotStateNodeSink,
    StateSnapshotManifest, TrustedFinalizedCheckpoint,
};
use thiserror::Error;

#[path = "local_masked/load.rs"]
mod load;
#[path = "local_masked/reuse.rs"]
mod reuse;
#[path = "local_masked/reuse_gc.rs"]
mod reuse_gc;
#[path = "local_masked/stage.rs"]
mod stage;
use stage::*;

const LOCAL_MASK_MODE_FILE: &str = "local-mask-mode.bin";
const LOCAL_MASK_OWNER_FILE: &str = "local-mask-owner.bin";
const LOCAL_MASK_MANIFEST_FILE: &str = "manifest.bin.masked";
const LOCAL_MASK_CONTINUATION_FILE: &str = "continuation.bin.masked";
const LOCAL_MASK_SEGMENT_SUFFIX: &str = ".masked";
const LOCAL_MASK_MODE_MAGIC: &[u8] = b"TRAI_LOCAL_BOOTSTRAP_MASK";
const LOCAL_MASK_MODE_VERSION: u8 = 1;
const LOCAL_MASK_MODE_BINDING_BYTES: usize = 32;
const LOCAL_MASK_MODE_BYTES: usize =
    LOCAL_MASK_MODE_MAGIC.len() + 1 + LOCAL_MASK_MODE_BINDING_BYTES;
const LOCAL_MASK_OWNER_MAGIC: &[u8] = b"TRAI_LOCAL_BOOTSTRAP_OWNER";
const LOCAL_MASK_OWNER_VERSION: u8 = 1;
const LOCAL_MASK_OWNER_BYTES: usize = LOCAL_MASK_OWNER_MAGIC.len() + 1;
const LOCAL_MASK_CONTEXT_DOMAIN: &[u8] = b"tenrai/local-bootstrap-package/v1";
const LOCAL_MASK_BINDING_DOMAIN: &[u8] = b"tenrai/local-bootstrap-package/binding/v1";
const LOCAL_MASK_OWNER_CONTEXT: &[u8] = b"tenrai/local-bootstrap-package/owner/v1";

const ARTIFACT_MANIFEST: &[u8] = b"manifest";
const ARTIFACT_CONTINUATION: &[u8] = b"continuation";

/// Local-only masked bootstrap package cache.
/// Not a portable or peer-serving package format.
pub struct LocalMaskedBootstrapBundlePackage {
    root: PathBuf,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: StateSnapshotManifest,
    manifest_bytes: Vec<u8>,
    continuation: BootstrapContinuation,
    continuation_bytes: crate::ContinuationBlob,
    total_bytes: u64,
    physical_bytes: u64,
    mode: LocalMaskedPackageMode,
    key: LocalMaskKey,
    _metadata_reservation: super::BootstrapMetadataReservation,
}

/// A fresh, incomplete local-only cache for one bootstrap download.
pub struct LocalMaskedBootstrapBundlePackageStaging {
    root: PathBuf,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    limits: BootstrapBundlePackageLimits,
    manifest: StateSnapshotManifest,
    remaining: BTreeMap<(SnapshotNamespace, u32), SegmentDescriptor>,
    written: BTreeSet<(SnapshotNamespace, u32)>,
    budget: PackageBudget,
    physical_reservation_bytes: u64,
    mode: LocalMaskedPackageMode,
    key: LocalMaskKey,
    finalized: bool,
    aborted: bool,
    _metadata_reservation: super::BootstrapMetadataReservation,
}

/// An existing local cache can resume or already be complete.
pub enum LocalMaskedBootstrapBundlePackageStagingOpen {
    Incomplete(LocalMaskedBootstrapBundlePackageStaging),
    Complete(LocalMaskedBootstrapBundlePackage),
}

#[derive(Debug, Error)]
pub enum LocalMaskedBootstrapBundlePackageError {
    #[error("local masked bootstrap package mode is missing or unsupported")]
    Mode,
    #[error("local masked bootstrap package frame is malformed")]
    Frame,
    #[error("local masked bootstrap package frame authentication failed")]
    Authentication,
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
}

impl LocalMaskedBootstrapBundlePackageError {
    /// See [`BootstrapBundlePackageError::is_local_failure`]; a frame that fails its mask is the
    /// package's fault.
    pub fn is_local_failure(&self) -> bool {
        matches!(self, Self::Package(error) if error.is_local_failure())
    }
}

/// Failure while verifying a local masked package into a caller-owned sink.
#[derive(Debug, Error)]
pub enum LocalMaskedBootstrapBundlePackageSinkVerificationError<E>
where
    E: StdError + 'static,
{
    #[error(transparent)]
    Package(#[from] LocalMaskedBootstrapBundlePackageError),
    #[error(transparent)]
    Recovery(#[from] BootstrapRecoveryStreamError<E>),
}

#[derive(Debug, Error)]
pub enum LocalMaskedBootstrapBundlePackageStagingError {
    #[error("local masked bootstrap package staging is already finalized")]
    Finalized,
    #[error("local masked bootstrap package staging cannot continue after a local write failure")]
    Aborted,
    #[error("local masked bootstrap package staging is missing {remaining} segments")]
    Incomplete { remaining: usize },
    #[error("local masked bootstrap package staging does not expect this segment")]
    UndeclaredSegment,
    #[error("local masked bootstrap package segment does not match its manifest descriptor")]
    DescriptorMismatch,
    #[error("local masked bootstrap package staging already contains this segment")]
    DuplicateSegment,
    #[error("local masked bootstrap package staging metadata belongs to another offered package")]
    MetadataMismatch,
    #[error(transparent)]
    Package(#[from] LocalMaskedBootstrapBundlePackageError),
}

impl From<BootstrapBundlePackageError> for LocalMaskedBootstrapBundlePackageStagingError {
    fn from(error: BootstrapBundlePackageError) -> Self {
        Self::Package(error.into())
    }
}

impl LocalMaskedBootstrapBundlePackageStagingError {
    fn replaces_owned_stale_cache(&self) -> bool {
        match self {
            Self::MetadataMismatch => true,
            Self::Package(error) => error.replaces_owned_stale_cache(),
            Self::Finalized
            | Self::Aborted
            | Self::Incomplete { .. }
            | Self::UndeclaredSegment
            | Self::DescriptorMismatch
            | Self::DuplicateSegment => false,
        }
    }
}

impl LocalMaskedBootstrapBundlePackageError {
    fn replaces_owned_stale_cache(&self) -> bool {
        match self {
            Self::Mode | Self::Frame | Self::Authentication => true,
            Self::Package(error) => matches!(
                error,
                BootstrapBundlePackageError::Format
                    | BootstrapBundlePackageError::UnexpectedEntry
                    | BootstrapBundlePackageError::MissingArtifact
                    | BootstrapBundlePackageError::ArtifactByteLimit
                    | BootstrapBundlePackageError::TotalByteLimit
                    | BootstrapBundlePackageError::ByteOverflow
                    | BootstrapBundlePackageError::ArtifactRange
                    | BootstrapBundlePackageError::SegmentLimit
                    | BootstrapBundlePackageError::SegmentLayout
                    | BootstrapBundlePackageError::UndeclaredSegment
                    | BootstrapBundlePackageError::ProfileMismatch
                    | BootstrapBundlePackageError::Manifest(_)
                    | BootstrapBundlePackageError::Continuation(_)
                    | BootstrapBundlePackageError::Segment(_)
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LocalMaskedPackageMode {
    binding: [u8; LOCAL_MASK_MODE_BINDING_BYTES],
}

struct LocalMaskKey([u8; 32]);

impl Drop for LocalMaskKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl LocalMaskKey {
    const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    fn mask(&self) -> LocalMask {
        LocalMask::new(self.0)
    }

    fn duplicate(&self) -> Self {
        Self(self.0)
    }
}

struct LocalStageMetadata {
    manifest: StateSnapshotManifest,
    manifest_bytes: Vec<u8>,
    continuation: BootstrapContinuation,
    continuation_bytes: crate::ContinuationBlob,
    mode: LocalMaskedPackageMode,
    admission: super::BootstrapMetadataReservation,
}

impl LocalStageMetadata {
    fn parse_offered(
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageError> {
        let PackageMetadata {
            manifest,
            manifest_bytes,
            continuation,
            continuation_bytes,
            admission,
        } = parse_metadata(genesis, rules, limits, metadata)?;
        let mode = LocalMaskedPackageMode::from_metadata(&manifest_bytes, &continuation_bytes)?;
        Ok(Self {
            manifest,
            manifest_bytes,
            continuation,
            continuation_bytes,
            mode,
            admission,
        })
    }

    fn read(
        root: &Path,
        key: &LocalMaskKey,
        mode: LocalMaskedPackageMode,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        budget: &mut PackageBudget,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageError> {
        let admission = super::metadata_admission::reserve_files(
            root,
            LOCAL_MASK_MANIFEST_FILE,
            LOCAL_MASK_CONTINUATION_FILE,
            limits.continuation().maximum_encoded_bytes(),
            LOCAL_MASK_FRAME_OVERHEAD as u64,
        )?;
        let manifest_bytes = read_masked_file(
            root,
            &root.join(LOCAL_MASK_MANIFEST_FILE),
            mode,
            ARTIFACT_MANIFEST,
            u64::try_from(tenrai_traidag::MAX_STATE_SNAPSHOT_MANIFEST_BYTES)
                .expect("manifest byte limit fits u64"),
            key,
            budget,
        )?;
        let continuation_bytes = crate::ContinuationBlob::open(
            root,
            &root.join(LOCAL_MASK_CONTINUATION_FILE),
            limits.continuation().maximum_encoded_bytes(),
            budget,
            Some(super::blob::Masking(
                key.mask(),
                mask_context(mode, ARTIFACT_CONTINUATION),
            )),
        )
        .map_err(|error| match error {
            BootstrapBundlePackageError::ArtifactChanged => {
                LocalMaskedBootstrapBundlePackageError::Authentication
            }
            e => e.into(),
        })?;
        let parsed = Self::parse_offered(
            genesis,
            rules,
            limits,
            BootstrapBundlePackageMetadata::admitted(manifest_bytes, continuation_bytes, admission)
                .map_err(BootstrapBundlePackageError::from)?,
        )?;
        if parsed.mode != mode {
            return Err(LocalMaskedBootstrapBundlePackageError::Mode);
        }
        Ok(parsed)
    }

    fn matches(&self, other: &Self) -> bool {
        self.manifest_bytes == other.manifest_bytes
            && self.continuation_bytes == other.continuation_bytes
    }
}

impl LocalMaskedPackageMode {
    fn from_metadata(
        manifest: &[u8],
        continuation: &crate::ContinuationBlob,
    ) -> Result<Self, BootstrapBundlePackageError> {
        let mut hasher = Hasher::new();
        hasher.update(LOCAL_MASK_BINDING_DOMAIN);
        hasher.update(&(manifest.len() as u64).to_be_bytes());
        hasher.update(manifest);
        hasher.update(&(continuation.len() as u64).to_be_bytes());
        let mut reader = std::io::BufReader::with_capacity(256 * 1024, continuation.reader());
        hasher.update_reader(&mut reader)?;
        Ok(Self {
            binding: *hasher.finalize().as_bytes(),
        })
    }

    fn encode(self) -> [u8; LOCAL_MASK_MODE_BYTES] {
        let mut bytes = [0_u8; LOCAL_MASK_MODE_BYTES];
        bytes[..LOCAL_MASK_MODE_MAGIC.len()].copy_from_slice(LOCAL_MASK_MODE_MAGIC);
        bytes[LOCAL_MASK_MODE_MAGIC.len()] = LOCAL_MASK_MODE_VERSION;
        bytes[LOCAL_MASK_MODE_MAGIC.len() + 1..].copy_from_slice(&self.binding);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, LocalMaskedBootstrapBundlePackageError> {
        if bytes.len() != LOCAL_MASK_MODE_BYTES || !bytes.starts_with(LOCAL_MASK_MODE_MAGIC) {
            return Err(LocalMaskedBootstrapBundlePackageError::Mode);
        }
        if bytes[LOCAL_MASK_MODE_MAGIC.len()] != LOCAL_MASK_MODE_VERSION {
            return Err(LocalMaskedBootstrapBundlePackageError::Mode);
        }
        let offset = LOCAL_MASK_MODE_MAGIC.len() + 1;
        let binding = bytes[offset..]
            .try_into()
            .map_err(|_| LocalMaskedBootstrapBundlePackageError::Mode)?;
        Ok(Self { binding })
    }
}
