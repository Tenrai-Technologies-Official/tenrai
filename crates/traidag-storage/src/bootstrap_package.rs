use crate::{
    BootstrapRecoveryError, BootstrapRecoveryStreamError, BootstrapRecoveryStreamVerifier,
    SnapshotAnchorNodes, SnapshotRestoreLimits, VerifiedBootstrapRecovery,
    VerifiedBootstrapRecoveryStream,
};
use std::{
    convert::Infallible,
    error::Error as StdError,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    ActiveCommittee, BootstrapContinuation, BootstrapContinuationError,
    BootstrapContinuationLimits, FinalizedHead, GenesisDescriptor,
    MAX_STATE_SNAPSHOT_MANIFEST_BYTES, RuleSchedule, SegmentDescriptor, SnapshotFrameError,
    SnapshotFrameVisitError, SnapshotNamespace, SnapshotSegment, SnapshotSegmentError,
    SnapshotSemanticLimits, SnapshotStateNodeSink, StateSnapshotManifest,
    StateSnapshotManifestError, TrustedFinalizedCheckpoint, visit_segment_frames,
};
use thiserror::Error;

mod blob;
#[path = "bootstrap_package/layout.rs"]
mod layout;
pub(crate) mod spool;
pub use blob::{ContinuationBlob, ContinuationDownload};
#[path = "bootstrap_package/local_masked.rs"]
mod local_masked;
#[path = "bootstrap_package/metadata_admission.rs"]
mod metadata_admission;
#[path = "bootstrap_package/metadata_cache.rs"]
mod metadata_cache;
#[cfg(test)]
pub(crate) use metadata_cache::test_after_first_buffer;
#[path = "bootstrap_package/staging.rs"]
mod staging;
pub use metadata_admission::{BootstrapMetadataAdmissionError, BootstrapMetadataReservation};

use layout::{
    PackageBudget, canonical_package_root, create_new_directory, read_file, read_file_range,
    require_root_layout, require_segment_layout, segment_path, segment_path_at, write_new_file,
    write_new_file_atomically,
};

pub use local_masked::{
    LocalMaskedBootstrapBundlePackage, LocalMaskedBootstrapBundlePackageError,
    LocalMaskedBootstrapBundlePackageSinkVerificationError,
    LocalMaskedBootstrapBundlePackageStaging, LocalMaskedBootstrapBundlePackageStagingError,
    LocalMaskedBootstrapBundlePackageStagingOpen,
};
pub use staging::{
    BootstrapBundlePackageMetadata, BootstrapBundlePackageStaging,
    BootstrapBundlePackageStagingError, BootstrapBundlePackageStagingOpen,
};

mod writer;
pub use writer::*;

pub const BOOTSTRAP_PACKAGE_MANIFEST_FILE: &str = "manifest.bin";
pub const BOOTSTRAP_PACKAGE_CONTINUATION_FILE: &str = "continuation.bin";
pub const BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY: &str = "segments";
pub const BOOTSTRAP_PACKAGE_FORMAT_FILE: &str = "format.bin";
pub const BOOTSTRAP_PACKAGE_FORMAT_VERSION: u16 = 7;
pub const BOOTSTRAP_PACKAGE_READY_FILE: &str = "ready.bin";
const BOOTSTRAP_PACKAGE_READY_BYTES: &[u8] = b"TRAI_BOOTSTRAP_PACKAGE_READY_V1";
/// Names the head this node found the package to be the state of, by writing it or checking it.
pub const BOOTSTRAP_PACKAGE_CHECKED_FILE: &str = "checked.bin";
const BOOTSTRAP_PACKAGE_CHECKED_DOMAIN: &[u8] = b"TRAI_BOOTSTRAP_PACKAGE_CHECKED_V1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootstrapBundlePackageLimits {
    snapshot: SnapshotRestoreLimits,
    continuation: BootstrapContinuationLimits,
    maximum_total_bytes: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BootstrapBundlePackageLimitsError {
    #[error("bootstrap package must allow at least one byte")]
    ZeroBytes,
}

#[derive(Clone, Copy)]
pub struct BootstrapBundlePackageArtifacts<'a> {
    pub manifest: &'a StateSnapshotManifest,
    pub continuation: &'a BootstrapContinuation,
    pub segments: &'a [SnapshotSegment],
}

/// A snapshot and its continuation. Nothing in it is trusted on its own: the head it is the
/// state of comes from a verified bridge, and every part is checked against that head.
#[derive(Clone, Debug)]
pub struct BootstrapBundlePackage {
    root: PathBuf,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    manifest: Arc<StateSnapshotManifest>,
    manifest_bytes: Arc<Vec<u8>>,
    continuation: Arc<BootstrapContinuation>,
    continuation_bytes: Arc<crate::ContinuationBlob>,
    total_bytes: u64,
    _metadata_reservation: Arc<BootstrapMetadataReservation>,
}

#[derive(Debug, Error)]
pub enum BootstrapBundlePackageError {
    #[error("bootstrap package format is unsupported")]
    Format,
    #[error("bootstrap package path already exists")]
    PackageExists,
    #[error("bootstrap package path is not a directory")]
    NotDirectory,
    #[error("bootstrap package layout contains an unexpected entry")]
    UnexpectedEntry,
    #[error("bootstrap package is missing a required artifact")]
    MissingArtifact,
    #[error("bootstrap package artifact is not a regular file")]
    NonRegularFile,
    #[error("bootstrap package path escapes its configured root")]
    PathEscape,
    #[error("bootstrap package artifact exceeds its permitted byte limit")]
    ArtifactByteLimit,
    #[error("bootstrap package exceeds its configured total byte limit")]
    TotalByteLimit,
    #[error("bootstrap package byte count overflowed")]
    ByteOverflow,
    #[error("bootstrap package artifact changed while it was read")]
    ArtifactChanged,
    #[error("bootstrap package artifact range is invalid")]
    ArtifactRange,
    #[error("bootstrap package manifest has too many segments for this node")]
    SegmentLimit,
    #[error("bootstrap package segment list does not match its manifest")]
    SegmentLayout,
    #[error("bootstrap package requested a segment not declared by its manifest")]
    UndeclaredSegment,
    #[error("bootstrap package profile does not match its genesis descriptor")]
    ProfileMismatch,
    #[error("bootstrap metadata admission: {0}")]
    MetadataAdmission(#[from] BootstrapMetadataAdmissionError),
    #[error(transparent)]
    Manifest(#[from] StateSnapshotManifestError),
    #[error(transparent)]
    Continuation(#[from] BootstrapContinuationError),
    #[error(transparent)]
    Segment(#[from] SnapshotSegmentError),
    #[error(transparent)]
    Frame(#[from] SnapshotFrameError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl BootstrapBundlePackageError {
    /// A read or memory failure of this machine, after which the package's files may well be
    /// whole. A file of the wrong length or content is the package's own fault.
    pub fn is_local_failure(&self) -> bool {
        match self {
            Self::Io(error) => !matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::InvalidData
            ),
            Self::MetadataAdmission(_) => true,
            _ => false,
        }
    }
}

/// Failure while binding a complete package to a pinned finalized checkpoint.
#[derive(Debug, Error)]
pub enum BootstrapBundlePackageVerificationError {
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
    #[error(transparent)]
    Recovery(#[from] BootstrapRecoveryError),
}

/// Failure while streaming package segments into a caller-owned verifier.
#[derive(Debug, Error)]
pub enum BootstrapBundlePackageSegmentVisitError<E>
where
    E: StdError + 'static,
{
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
    #[error("bootstrap package segment visitor rejected a verified segment")]
    Visitor(#[source] E),
}

/// Failure while binding a package to a checkpoint-backed state-node sink.
#[derive(Debug, Error)]
pub enum BootstrapBundlePackageSinkVerificationError<E>
where
    E: StdError + 'static,
{
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
    #[error(transparent)]
    Recovery(#[from] BootstrapRecoveryStreamError<E>),
}

/// Internal error shape shared by portable and locally masked package streams.
#[derive(Debug, Error)]
pub(super) enum BootstrapPackageSinkStreamError<P, E>
where
    P: StdError + 'static,
    E: StdError + 'static,
{
    #[error(transparent)]
    Package(P),
    #[error(transparent)]
    Recovery(BootstrapRecoveryStreamError<E>),
}

pub(super) struct PackageMetadata {
    pub(super) manifest: StateSnapshotManifest,
    pub(super) manifest_bytes: Vec<u8>,
    pub(super) continuation: BootstrapContinuation,
    pub(super) continuation_bytes: crate::ContinuationBlob,
    pub(super) admission: BootstrapMetadataReservation,
}

impl BootstrapBundlePackageLimits {
    pub fn new(
        snapshot: SnapshotRestoreLimits,
        continuation: BootstrapContinuationLimits,
        maximum_total_bytes: u64,
    ) -> Result<Self, BootstrapBundlePackageLimitsError> {
        if maximum_total_bytes == 0 {
            return Err(BootstrapBundlePackageLimitsError::ZeroBytes);
        }
        Ok(Self {
            snapshot,
            continuation,
            maximum_total_bytes,
        })
    }

    pub const fn snapshot(self) -> SnapshotRestoreLimits {
        self.snapshot
    }

    pub const fn continuation(self) -> BootstrapContinuationLimits {
        self.continuation
    }

    pub const fn maximum_total_bytes(self) -> u64 {
        self.maximum_total_bytes
    }

    /// Applies this node's package bounds to a decoded manifest.
    pub fn require_manifest(
        self,
        manifest: &StateSnapshotManifest,
    ) -> Result<(), BootstrapBundlePackageError> {
        require_manifest_limits(manifest, self.snapshot)
    }
}

impl BootstrapBundlePackage {
    /// Loads a complete static package without trusting or installing it.
    pub fn load(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
    ) -> Result<Self, BootstrapBundlePackageError> {
        require_profile(genesis, rules)?;
        let root = canonical_package_root(root.as_ref())?;
        require_root_layout(&root)?;

        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        let format = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
            2,
            &mut budget,
        )?;
        let expected_format = BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes();
        if format.as_slice() != expected_format.as_slice() {
            return Err(BootstrapBundlePackageError::Format);
        }
        let admission = metadata_admission::reserve_files(
            &root,
            BOOTSTRAP_PACKAGE_MANIFEST_FILE,
            BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
            limits.continuation().maximum_encoded_bytes(),
            0,
        )?;
        let manifest_bytes = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_MANIFEST_FILE),
            u64::try_from(MAX_STATE_SNAPSHOT_MANIFEST_BYTES).expect("manifest byte limit fits u64"),
            &mut budget,
        )?;
        let continuation_bytes = crate::ContinuationBlob::open(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_CONTINUATION_FILE),
            limits.continuation().maximum_encoded_bytes(),
            &mut budget,
            None,
        )?;
        let metadata = parse_metadata(
            genesis,
            rules,
            limits,
            BootstrapBundlePackageMetadata::admitted(
                manifest_bytes,
                continuation_bytes,
                admission,
            )?,
        )?;

        require_segment_layout(&root, &metadata.manifest)?;
        for descriptor in metadata.manifest.segments() {
            let bytes = read_file(
                &root,
                &segment_path(&root, *descriptor),
                u64::from(descriptor.encoded_bytes()),
                &mut budget,
            )?;
            let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)?;
            segment.require_descriptor(*descriptor)?;
        }
        let ready = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_READY_FILE),
            u64::try_from(BOOTSTRAP_PACKAGE_READY_BYTES.len())
                .expect("ready marker length fits u64"),
            &mut budget,
        )?;
        if ready.as_slice() != BOOTSTRAP_PACKAGE_READY_BYTES {
            return Err(BootstrapBundlePackageError::Format);
        }

        Ok(Self {
            root,
            genesis,
            rules,
            manifest: Arc::new(metadata.manifest),
            manifest_bytes: Arc::new(metadata.manifest_bytes),
            continuation: Arc::new(metadata.continuation),
            continuation_bytes: Arc::new(metadata.continuation_bytes),
            total_bytes: budget.total(),
            _metadata_reservation: Arc::new(metadata.admission),
        })
    }

    /// Opens a complete package from its metadata, the names and the lengths of its segments,
    /// without reading them. A reader of its segments checks each against the manifest.
    pub fn open(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
    ) -> Result<Self, BootstrapBundlePackageError> {
        require_profile(genesis, rules)?;
        let root = canonical_package_root(root.as_ref())?;
        require_root_layout(&root)?;

        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        let format = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
            2,
            &mut budget,
        )?;
        if format.as_slice() != BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().as_slice() {
            return Err(BootstrapBundlePackageError::Format);
        }
        if let Some(package) = metadata_cache::get(&root, genesis, rules, limits)? {
            return Ok(package);
        }
        let admission = metadata_admission::reserve_files(
            &root,
            BOOTSTRAP_PACKAGE_MANIFEST_FILE,
            BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
            limits.continuation().maximum_encoded_bytes(),
            0,
        )?;
        let manifest_bytes = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_MANIFEST_FILE),
            u64::try_from(MAX_STATE_SNAPSHOT_MANIFEST_BYTES).expect("manifest byte limit fits u64"),
            &mut budget,
        )?;
        let continuation_bytes = crate::ContinuationBlob::open(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_CONTINUATION_FILE),
            limits.continuation().maximum_encoded_bytes(),
            &mut budget,
            None,
        )?;
        let metadata = parse_metadata(
            genesis,
            rules,
            limits,
            BootstrapBundlePackageMetadata::admitted(
                manifest_bytes,
                continuation_bytes,
                admission,
            )?,
        )?;
        require_segment_layout(&root, &metadata.manifest)?;
        for descriptor in metadata.manifest.segments() {
            let path = segment_path(&root, *descriptor);
            let file = fs::symlink_metadata(&path)?;
            if !file.is_file() {
                return Err(BootstrapBundlePackageError::NonRegularFile);
            }
            if file.len() != u64::from(descriptor.encoded_bytes()) {
                return Err(BootstrapBundlePackageError::ArtifactChanged);
            }
            budget.include(file.len())?;
        }
        let ready = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_READY_FILE),
            u64::try_from(BOOTSTRAP_PACKAGE_READY_BYTES.len())
                .expect("ready marker length fits u64"),
            &mut budget,
        )?;
        if ready.as_slice() != BOOTSTRAP_PACKAGE_READY_BYTES {
            return Err(BootstrapBundlePackageError::Format);
        }

        let package = Self {
            root,
            genesis,
            rules,
            manifest: Arc::new(metadata.manifest),
            manifest_bytes: Arc::new(metadata.manifest_bytes),
            continuation: Arc::new(metadata.continuation),
            continuation_bytes: Arc::new(metadata.continuation_bytes),
            total_bytes: budget.total(),
            _metadata_reservation: Arc::new(metadata.admission),
        };
        metadata_cache::remember(&package, limits);
        Ok(package)
    }

    /// Whether this node found the package to be the state of `head`. Asks only its own record:
    /// a package from elsewhere has none until it has been checked here.
    pub fn is_checked_for(&self, head: FinalizedHead) -> bool {
        fs::read(self.root.join(BOOTSTRAP_PACKAGE_CHECKED_FILE)).is_ok_and(|record| {
            record.as_slice()
                == checked_record(
                    self.manifest.commitment(),
                    self.continuation.commitment(),
                    head,
                )
                .as_bytes()
                .as_slice()
        })
    }

    /// Records that this package was checked as the state of `head`.
    pub fn record_checked(&self, head: FinalizedHead) -> Result<(), BootstrapBundlePackageError> {
        write_checked_record(
            &self.root,
            checked_record(
                self.manifest.commitment(),
                self.continuation.commitment(),
                head,
            ),
        )
    }

    /// Writes prebuilt artifacts to a fresh package directory and reopens it strictly.
    pub fn write_new(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        artifacts: BootstrapBundlePackageArtifacts<'_>,
    ) -> Result<Self, BootstrapBundlePackageError> {
        require_profile(genesis, rules)?;
        let _encoding =
            metadata_admission::reserve_encoding(artifacts.manifest, artifacts.continuation)?;
        validate_artifacts(genesis, limits, artifacts)?;

        let root = create_package_root(root.as_ref())?;

        write_new_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
            &BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes(),
        )?;
        write_new_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_MANIFEST_FILE),
            &artifacts.manifest.encode(),
        )?;
        layout::write_continuation(&root, artifacts.continuation, None)?;
        for segment in artifacts.segments {
            let descriptor = artifacts
                .manifest
                .segments()
                .iter()
                .find(|descriptor| {
                    descriptor.namespace() == segment.namespace()
                        && descriptor.index() == segment.index()
                })
                .ok_or(BootstrapBundlePackageError::UndeclaredSegment)?;
            write_new_file(&root, &segment_path(&root, *descriptor), segment.bytes())?;
        }
        write_new_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_READY_FILE),
            BOOTSTRAP_PACKAGE_READY_BYTES,
        )?;

        Self::load(&root, genesis, rules, limits)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn manifest(&self) -> &StateSnapshotManifest {
        &self.manifest
    }

    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    pub fn continuation(&self) -> &BootstrapContinuation {
        &self.continuation
    }

    pub fn continuation_bytes(&self) -> &crate::ContinuationBlob {
        &self.continuation_bytes
    }

    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Removes this complete package when it is no longer needed.
    pub fn discard(self) -> Result<(), BootstrapBundlePackageError> {
        let root = canonical_package_root(&self.root)?;
        require_root_layout(&root)?;
        require_segment_layout(&root, &self.manifest)?;
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn shares_metadata_for_test(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self._metadata_reservation, &other._metadata_reservation)
            && Arc::ptr_eq(&self.continuation_bytes, &other.continuation_bytes)
    }

    pub fn manifest_commitment(&self) -> Hash384 {
        self.manifest.commitment()
    }

    /// Verifies the package as the state of a trusted head without touching local storage.
    pub fn verify(
        &self,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        limits: SnapshotSemanticLimits,
    ) -> Result<VerifiedBootstrapRecovery, BootstrapBundlePackageVerificationError> {
        let verifier = VerifiedBootstrapRecovery::begin(
            self.genesis,
            checkpoint,
            committees,
            self.rules,
            &self.manifest,
            &self.continuation,
            limits,
        )?;
        let verifier = self
            .fold_verified_segments(verifier, |verifier, segment| {
                verifier.accept_segment(segment)
            })
            .map_err(|error| match error {
                BootstrapBundlePackageSegmentVisitError::Package(error) => {
                    BootstrapBundlePackageVerificationError::Package(error)
                }
                BootstrapBundlePackageSegmentVisitError::Visitor(error) => {
                    BootstrapBundlePackageVerificationError::Recovery(error)
                }
            })?;
        Ok(verifier.finish()?)
    }

    /// Verifies a head-bound package into a caller-owned state-node sink.
    ///
    /// State nodes stay in `sink`; this method never builds an in-memory node pool.
    pub fn verify_into_sink<S>(
        &self,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        limits: SnapshotSemanticLimits,
        sink: S,
    ) -> Result<
        VerifiedBootstrapRecoveryStream<S>,
        BootstrapBundlePackageSinkVerificationError<S::Error>,
    >
    where
        S: SnapshotStateNodeSink + SnapshotAnchorNodes,
    {
        verify_into_sink_with_segments(
            self.genesis,
            checkpoint,
            committees,
            self.rules,
            &self.manifest,
            &self.continuation,
            limits,
            sink,
            |descriptor| self.load_manifest_segment(descriptor),
        )
        .map_err(|error| match error {
            BootstrapPackageSinkStreamError::Package(error) => {
                BootstrapBundlePackageSinkVerificationError::Package(error)
            }
            BootstrapPackageSinkStreamError::Recovery(error) => {
                BootstrapBundlePackageSinkVerificationError::Recovery(error)
            }
        })
    }

    /// Hands out the nodes of one namespace in the order they are stored, one segment in memory
    /// at a time. Where a segment cannot be read, fails its commitment or holds a frame that does
    /// not decode, they end and `failed` keeps why, so a damaged package is never taken for whole.
    pub fn namespace_nodes<'a>(
        &'a self,
        namespace: SnapshotNamespace,
        failed: &'a OnceLock<BootstrapBundlePackageError>,
    ) -> impl FnMut() -> Option<(Hash384, Vec<u8>)> + 'a {
        let mut descriptors = self
            .manifest
            .segments()
            .iter()
            .filter(move |descriptor| descriptor.namespace() == namespace)
            .copied();
        let mut nodes = Vec::new().into_iter();
        move || loop {
            if let Some(node) = nodes.next() {
                return Some(node);
            }
            if failed.get().is_some() {
                return None;
            }
            let read = self
                .load_manifest_segment(descriptors.next()?)
                .and_then(|segment| {
                    let mut read = Vec::new();
                    visit_segment_frames(namespace, segment.bytes(), |_, key, value| {
                        read.push((key, value.to_vec()));
                        Ok::<(), Infallible>(())
                    })
                    .map_err(frame_error)?;
                    Ok(read)
                });
            match read {
                Ok(read) => nodes = read.into_iter(),
                Err(error) => {
                    let _ = failed.set(error);
                    return None;
                }
            }
        }
    }

    /// The bytes of one namespace's segments as the manifest declares them.
    pub fn namespace_bytes(&self, namespace: SnapshotNamespace) -> u64 {
        self.manifest
            .segments()
            .iter()
            .filter(|descriptor| descriptor.namespace() == namespace)
            .map(|descriptor| u64::from(descriptor.encoded_bytes()))
            .sum()
    }

    /// Visits the keys of one namespace's frames in the order they are stored, as
    /// [`Self::namespace_nodes`] hands out their nodes. A segment that cannot be read, fails its
    /// commitment or holds a frame that does not decode ends the visit with that error; the keys
    /// of a segment are visited only once all of it is checked.
    pub fn visit_namespace_keys(
        &self,
        namespace: SnapshotNamespace,
        mut visit: impl FnMut(Hash384),
    ) -> Result<(), BootstrapBundlePackageError> {
        for descriptor in self
            .manifest
            .segments()
            .iter()
            .filter(|descriptor| descriptor.namespace() == namespace)
        {
            let segment = self.load_manifest_segment(*descriptor)?;
            let mut keys = Vec::new();
            visit_segment_frames(namespace, segment.bytes(), |_, key, _| {
                keys.push(key);
                Ok::<(), Infallible>(())
            })
            .map_err(frame_error)?;
            keys.into_iter().for_each(&mut visit);
        }
        Ok(())
    }

    /// Streams manifest segments through a caller-owned verifier.
    ///
    /// Each segment is read, descriptor-checked, and commitment-checked before
    /// it reaches `visitor`. The segment is dropped before the next one is read.
    /// Checkpoint and snapshot semantics remain the caller's responsibility.
    pub fn visit_verified_segments<E>(
        &self,
        mut visitor: impl FnMut(&SnapshotSegment) -> Result<(), E>,
    ) -> Result<(), BootstrapBundlePackageSegmentVisitError<E>>
    where
        E: StdError + 'static,
    {
        self.fold_verified_segments((), |(), segment| {
            visitor(segment)?;
            Ok(())
        })
    }

    fn fold_verified_segments<T, E>(
        &self,
        mut state: T,
        mut visitor: impl FnMut(T, &SnapshotSegment) -> Result<T, E>,
    ) -> Result<T, BootstrapBundlePackageSegmentVisitError<E>>
    where
        E: StdError + 'static,
    {
        for descriptor in self.manifest.segments() {
            let segment = self.load_manifest_segment(*descriptor)?;
            state = visitor(state, &segment)
                .map_err(BootstrapBundlePackageSegmentVisitError::Visitor)?;
        }
        Ok(state)
    }

    /// Reads one manifest-declared segment with its exact bound and commitment.
    pub fn load_segment(
        &self,
        descriptor: SegmentDescriptor,
    ) -> Result<SnapshotSegment, BootstrapBundlePackageError> {
        if !self.manifest.segments().contains(&descriptor) {
            return Err(BootstrapBundlePackageError::UndeclaredSegment);
        }
        self.load_manifest_segment(descriptor)
    }

    fn load_manifest_segment(
        &self,
        descriptor: SegmentDescriptor,
    ) -> Result<SnapshotSegment, BootstrapBundlePackageError> {
        let mut budget = PackageBudget::new(u64::from(descriptor.encoded_bytes()));
        let bytes = read_file(
            &self.root,
            &segment_path(&self.root, descriptor),
            u64::from(descriptor.encoded_bytes()),
            &mut budget,
        )?;
        let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)?;
        segment.require_descriptor(descriptor)?;
        Ok(segment)
    }

    /// Reads one bounded range from a manifest-declared segment.
    pub fn load_segment_range(
        &self,
        descriptor: SegmentDescriptor,
        offset: u64,
        encoded_bytes: u64,
    ) -> Result<Vec<u8>, BootstrapBundlePackageError> {
        if self
            .manifest
            .segment(descriptor.namespace(), descriptor.index())
            != Some(descriptor)
        {
            return Err(BootstrapBundlePackageError::UndeclaredSegment);
        }
        read_file_range(
            &self.root,
            &segment_path(&self.root, descriptor),
            u64::from(descriptor.encoded_bytes()),
            offset,
            encoded_bytes,
        )
    }

    pub fn load_segments(&self) -> Result<Vec<SnapshotSegment>, BootstrapBundlePackageError> {
        self.manifest
            .segments()
            .iter()
            .map(|descriptor| self.load_manifest_segment(*descriptor))
            .collect()
    }
}

/// A frame of a checked segment that does not decode, as the package's own error.
fn frame_error(error: SnapshotFrameVisitError<Infallible>) -> BootstrapBundlePackageError {
    match error {
        SnapshotFrameVisitError::Frame(error) => error.into(),
        SnapshotFrameVisitError::Visitor(never) => match never {},
    }
}
