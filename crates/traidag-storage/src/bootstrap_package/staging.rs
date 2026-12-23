use super::layout::{
    PackageBudget, canonical_package_root, read_file, require_staging_layout, segment_path,
    staged_segments, write_new_file, write_new_file_atomically,
};
use super::{
    BOOTSTRAP_PACKAGE_CONTINUATION_FILE, BOOTSTRAP_PACKAGE_FORMAT_FILE,
    BOOTSTRAP_PACKAGE_FORMAT_VERSION, BOOTSTRAP_PACKAGE_MANIFEST_FILE,
    BOOTSTRAP_PACKAGE_READY_BYTES, BOOTSTRAP_PACKAGE_READY_FILE, BootstrapBundlePackage,
    BootstrapBundlePackageError, BootstrapBundlePackageLimits, PackageMetadata,
    create_package_root, parse_metadata,
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use tenrai_traidag::{
    GenesisDescriptor, RuleSchedule, SegmentDescriptor, SnapshotNamespace, SnapshotSegment,
};
use thiserror::Error;

/// A fresh, incomplete package directory owned by one bootstrap download.
pub struct BootstrapBundlePackageStaging {
    root: PathBuf,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    limits: BootstrapBundlePackageLimits,
    manifest: tenrai_traidag::StateSnapshotManifest,
    remaining: BTreeMap<(SnapshotNamespace, u32), SegmentDescriptor>,
    budget: PackageBudget,
    finalized: bool,
    aborted: bool,
    _metadata_reservation: super::BootstrapMetadataReservation,
}

/// An existing package can either resume its verified segment set or be ready
/// for final verification after a restart.
#[expect(
    clippy::large_enum_variant,
    reason = "opened once for each package a node downloads"
)]
pub enum BootstrapBundlePackageStagingOpen {
    Incomplete(BootstrapBundlePackageStaging),
    Complete(BootstrapBundlePackage),
}

/// Manifest and continuation of an offered package, as downloaded.
#[derive(Debug)]
pub struct BootstrapBundlePackageMetadata {
    pub manifest: Vec<u8>,
    pub continuation: crate::ContinuationBlob,
    pub(super) admission: super::BootstrapMetadataReservation,
}

impl BootstrapBundlePackageMetadata {
    pub fn new(
        manifest: Vec<u8>,
        continuation: Vec<u8>,
    ) -> Result<Self, super::BootstrapMetadataAdmissionError> {
        let bytes = super::metadata_admission::raw_bytes(
            manifest.capacity() as u64,
            continuation.capacity() as u64,
        )?;
        Self::admitted(
            manifest,
            continuation,
            super::BootstrapMetadataReservation::try_reserve(bytes)?,
        )
    }

    /// The caller reserves before reading or downloading either owned buffer.
    pub fn admitted(
        manifest: Vec<u8>,
        continuation: impl Into<crate::ContinuationBlob>,
        admission: super::BootstrapMetadataReservation,
    ) -> Result<Self, super::BootstrapMetadataAdmissionError> {
        let continuation = continuation.into();
        let bytes = super::metadata_admission::raw_bytes(
            manifest.capacity() as u64,
            continuation.charge(),
        )?;
        let mut metadata = Self {
            manifest,
            continuation,
            admission,
        };
        metadata.admission.resize(bytes)?;
        Ok(metadata)
    }
}

#[derive(Debug, Error)]
pub enum BootstrapBundlePackageStagingError {
    #[error("bootstrap package staging is already finalized")]
    Finalized,
    #[error("bootstrap package staging cannot continue after a local write failure")]
    Aborted,
    #[error("bootstrap package staging is missing {remaining} segments")]
    Incomplete { remaining: usize },
    #[error("bootstrap package staging does not expect this segment")]
    UndeclaredSegment,
    #[error("bootstrap package staging segment does not match its manifest descriptor")]
    DescriptorMismatch,
    #[error("bootstrap package staging already contains this segment")]
    DuplicateSegment,
    #[error("bootstrap package staging metadata belongs to another offered package")]
    MetadataMismatch,
    #[error(
        "bootstrap package staging metadata write failed and the incomplete directory could not be removed: {write_error}; {cleanup_error}"
    )]
    MetadataCleanup {
        write_error: BootstrapBundlePackageError,
        cleanup_error: std::io::Error,
    },
    #[error(transparent)]
    Package(#[from] BootstrapBundlePackageError),
}

impl BootstrapBundlePackageStaging {
    /// Removes a caller-owned stale staging directory without following links.
    pub fn discard_stale(root: impl AsRef<Path>) -> Result<(), BootstrapBundlePackageStagingError> {
        remove_incomplete_root(root.as_ref()).map_err(BootstrapBundlePackageError::from)?;
        Ok(())
    }

    /// Creates a fresh package directory after checking its small metadata artifacts.
    pub fn begin(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
    ) -> Result<Self, BootstrapBundlePackageStagingError> {
        Self::begin_inner(root, genesis, rules, limits, metadata, write_metadata)
    }

    /// Resume a stage bound to the manifest after rechecking completed segments.
    /// Replace an invalid stage only when it can be removed without following links.
    pub fn resume_or_begin(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
    ) -> Result<BootstrapBundlePackageStagingOpen, BootstrapBundlePackageStagingError> {
        let root = root.as_ref();
        let expected = StageMetadata::parse(
            genesis,
            rules,
            limits,
            &metadata.manifest,
            &metadata.continuation,
        )?;

        match fs::symlink_metadata(root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Self::begin(root, genesis, rules, limits, metadata)
                    .map(BootstrapBundlePackageStagingOpen::Incomplete);
            }
            Err(error) => return Err(BootstrapBundlePackageError::Io(error).into()),
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(BootstrapBundlePackageError::PathEscape.into());
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(BootstrapBundlePackageError::NotDirectory.into());
            }
            Ok(_) => {}
        }

        match Self::resume_existing(root, genesis, rules, limits, &expected) {
            Ok(stage) => Ok(stage),
            Err(error) if error.replaces_stale_stage() => {
                remove_incomplete_root(root).map_err(BootstrapBundlePackageError::from)?;
                Self::begin(root, genesis, rules, limits, metadata)
                    .map(BootstrapBundlePackageStagingOpen::Incomplete)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    pub(crate) fn begin_with_metadata_writer_for_test(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
        metadata_writer: impl FnOnce(
            &Path,
            &[u8],
            &crate::ContinuationBlob,
        ) -> Result<(), BootstrapBundlePackageError>,
    ) -> Result<Self, BootstrapBundlePackageStagingError> {
        Self::begin_inner(root, genesis, rules, limits, metadata, metadata_writer)
    }

    fn begin_inner(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
        metadata_writer: impl FnOnce(
            &Path,
            &[u8],
            &crate::ContinuationBlob,
        ) -> Result<(), BootstrapBundlePackageError>,
    ) -> Result<Self, BootstrapBundlePackageStagingError> {
        let PackageMetadata {
            manifest,
            manifest_bytes,
            continuation_bytes,
            mut admission,
            ..
        } = parse_metadata(genesis, rules, limits, metadata)?;
        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
        budget.include_len(manifest_bytes.len())?;
        budget.include_len(continuation_bytes.len())?;
        budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
        let mut complete_budget = budget.clone();
        for descriptor in manifest.segments() {
            complete_budget.include(u64::from(descriptor.encoded_bytes()))?;
        }

        let root = create_package_root(root.as_ref())?;
        if let Err(write_error) = metadata_writer(&root, &manifest_bytes, &continuation_bytes) {
            return match remove_incomplete_root(&root) {
                Ok(()) => Err(write_error.into()),
                Err(cleanup_error) => Err(BootstrapBundlePackageStagingError::MetadataCleanup {
                    write_error,
                    cleanup_error,
                }),
            };
        }

        let remaining = manifest
            .segments()
            .iter()
            .copied()
            .map(|descriptor| ((descriptor.namespace(), descriptor.index()), descriptor))
            .collect();
        drop(manifest_bytes);
        drop(continuation_bytes);
        admission
            .resize(
                super::metadata_admission::manifest_bytes(manifest.segments().len())
                    .map_err(BootstrapBundlePackageError::from)?,
            )
            .map_err(BootstrapBundlePackageError::from)?;
        Ok(Self {
            root,
            genesis,
            rules,
            limits,
            manifest,
            remaining,
            budget,
            finalized: false,
            aborted: false,
            _metadata_reservation: admission,
        })
    }

    fn resume_existing(
        root: &Path,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        expected: &StageMetadata,
    ) -> Result<BootstrapBundlePackageStagingOpen, BootstrapBundlePackageStagingError> {
        let root = canonical_package_root(root)?;
        if root.join(BOOTSTRAP_PACKAGE_READY_FILE).exists() {
            let package = BootstrapBundlePackage::load(&root, genesis, rules, limits)?;
            if !expected.matches_package(&package) {
                return Err(BootstrapBundlePackageStagingError::MetadataMismatch);
            }
            return Ok(BootstrapBundlePackageStagingOpen::Complete(package));
        }

        require_staging_layout(&root)?;
        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        let format = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
            2,
            &mut budget,
        )?;
        if format.as_slice() != BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().as_slice() {
            return Err(BootstrapBundlePackageError::Format.into());
        }
        let _raw_admission = super::metadata_admission::reserve_files(
            &root,
            BOOTSTRAP_PACKAGE_MANIFEST_FILE,
            BOOTSTRAP_PACKAGE_CONTINUATION_FILE,
            limits.continuation().maximum_encoded_bytes(),
            0,
        )?;
        let manifest_bytes = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_MANIFEST_FILE),
            u64::try_from(tenrai_traidag::MAX_STATE_SNAPSHOT_MANIFEST_BYTES)
                .expect("manifest byte limit fits u64"),
            &mut budget,
        )?;
        let continuation_bytes = crate::ContinuationBlob::open(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_CONTINUATION_FILE),
            limits.continuation().maximum_encoded_bytes(),
            &mut budget,
            None,
        )?;
        let metadata =
            StageMetadata::parse(genesis, rules, limits, &manifest_bytes, &continuation_bytes)?;
        if &metadata != expected {
            return Err(BootstrapBundlePackageStagingError::MetadataMismatch);
        }

        budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
        let present = staged_segments(&root, &metadata.manifest, &mut budget)?;
        let mut remaining = metadata
            .manifest
            .segments()
            .iter()
            .copied()
            .map(|descriptor| ((descriptor.namespace(), descriptor.index()), descriptor))
            .collect::<BTreeMap<_, _>>();
        for key in present {
            remaining.remove(&key);
        }
        let mut complete_budget = budget.clone();
        for descriptor in remaining.values() {
            complete_budget.include(u64::from(descriptor.encoded_bytes()))?;
        }

        let mut admission = metadata.admission;
        drop(metadata.manifest_bytes);
        drop(metadata.continuation_bytes);
        admission
            .resize(
                super::metadata_admission::manifest_bytes(metadata.manifest.segments().len())
                    .map_err(BootstrapBundlePackageError::from)?,
            )
            .map_err(BootstrapBundlePackageError::from)?;
        Ok(BootstrapBundlePackageStagingOpen::Incomplete(Self {
            root,
            genesis,
            rules,
            limits,
            manifest: metadata.manifest,
            remaining,
            budget,
            finalized: false,
            aborted: false,
            _metadata_reservation: admission,
        }))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn manifest(&self) -> &tenrai_traidag::StateSnapshotManifest {
        &self.manifest
    }

    pub fn remaining_segments(&self) -> usize {
        self.remaining.len()
    }

    /// Returns whether this descriptor still needs a verified local file.
    pub fn expects_segment(&self, descriptor: SegmentDescriptor) -> bool {
        self.remaining
            .contains_key(&(descriptor.namespace(), descriptor.index()))
    }

    /// Removes an incomplete package that this staging handle created.
    pub fn abort(mut self) -> Result<(), BootstrapBundlePackageStagingError> {
        if self.finalized {
            return Err(BootstrapBundlePackageStagingError::Finalized);
        }
        self.aborted = true;
        match remove_incomplete_root(&self.root) {
            Ok(()) => Ok(()),
            Err(error) => Err(BootstrapBundlePackageError::Io(error).into()),
        }
    }

    /// Adds one complete, manifest-named segment. Network paths never enter this API.
    pub fn write_segment(
        &mut self,
        descriptor: SegmentDescriptor,
        bytes: Vec<u8>,
    ) -> Result<(), BootstrapBundlePackageStagingError> {
        if self.finalized {
            return Err(BootstrapBundlePackageStagingError::Finalized);
        }
        if self.aborted {
            return Err(BootstrapBundlePackageStagingError::Aborted);
        }
        let key = (descriptor.namespace(), descriptor.index());
        let expected = self
            .manifest
            .segments()
            .iter()
            .copied()
            .find(|candidate| (candidate.namespace(), candidate.index()) == key)
            .ok_or(BootstrapBundlePackageStagingError::UndeclaredSegment)?;
        if expected != descriptor {
            return Err(BootstrapBundlePackageStagingError::DescriptorMismatch);
        }
        if !self.remaining.contains_key(&key) {
            return Err(BootstrapBundlePackageStagingError::DuplicateSegment);
        }

        let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
            .map_err(BootstrapBundlePackageError::from)?;
        segment
            .require_descriptor(expected)
            .map_err(BootstrapBundlePackageError::from)?;
        let mut budget = self.budget.clone();
        budget.include_len(segment.bytes().len())?;
        if let Err(error) = write_new_file_atomically(
            &self.root,
            &segment_path(&self.root, expected),
            segment.bytes(),
        ) {
            self.aborted = true;
            return Err(error.into());
        }
        self.budget = budget;
        self.remaining.remove(&key);
        Ok(())
    }

    /// Seals the directory only after every manifest segment has been written.
    pub fn finish(&mut self) -> Result<BootstrapBundlePackage, BootstrapBundlePackageStagingError> {
        if self.finalized {
            return Err(BootstrapBundlePackageStagingError::Finalized);
        }
        if self.aborted {
            return Err(BootstrapBundlePackageStagingError::Aborted);
        }
        if !self.remaining.is_empty() {
            return Err(BootstrapBundlePackageStagingError::Incomplete {
                remaining: self.remaining.len(),
            });
        }
        if let Err(error) = write_new_file(
            &self.root,
            &self.root.join(BOOTSTRAP_PACKAGE_READY_FILE),
            BOOTSTRAP_PACKAGE_READY_BYTES,
        ) {
            self.aborted = true;
            return Err(error.into());
        }
        let package =
            match BootstrapBundlePackage::load(&self.root, self.genesis, self.rules, self.limits) {
                Ok(package) => package,
                Err(error) => {
                    self.aborted = true;
                    return Err(error.into());
                }
            };
        self.finalized = true;
        Ok(package)
    }
}

#[derive(Debug)]
struct StageMetadata {
    manifest: tenrai_traidag::StateSnapshotManifest,
    manifest_bytes: Vec<u8>,
    continuation_bytes: crate::ContinuationBlob,
    admission: super::BootstrapMetadataReservation,
}

impl PartialEq for StageMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.manifest_bytes == other.manifest_bytes
            && self.continuation_bytes == other.continuation_bytes
    }
}
impl Eq for StageMetadata {}

impl StageMetadata {
    fn parse(
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        manifest_bytes: &[u8],
        continuation_bytes: &crate::ContinuationBlob,
    ) -> Result<Self, BootstrapBundlePackageStagingError> {
        let bytes = super::metadata_admission::raw_bytes(
            manifest_bytes.len() as u64,
            continuation_bytes.charge(),
        )
        .map_err(BootstrapBundlePackageError::from)?;
        let admission = super::BootstrapMetadataReservation::try_reserve(bytes)
            .map_err(BootstrapBundlePackageError::from)?;
        let metadata = BootstrapBundlePackageMetadata::admitted(
            manifest_bytes.to_vec(),
            continuation_bytes.clone(),
            admission,
        )
        .map_err(BootstrapBundlePackageError::from)?;
        let PackageMetadata {
            manifest,
            manifest_bytes,
            continuation_bytes,
            admission,
            ..
        } = parse_metadata(genesis, rules, limits, metadata)?;
        Ok(Self {
            manifest,
            manifest_bytes,
            continuation_bytes,
            admission,
        })
    }

    fn matches_package(&self, package: &BootstrapBundlePackage) -> bool {
        self.manifest_bytes == package.manifest_bytes()
            && &self.continuation_bytes == package.continuation_bytes()
    }
}

impl BootstrapBundlePackageStagingError {
    fn replaces_stale_stage(&self) -> bool {
        match self {
            Self::MetadataMismatch => true,
            Self::Package(error) => matches!(
                error,
                BootstrapBundlePackageError::Format
                    | BootstrapBundlePackageError::UnexpectedEntry
                    | BootstrapBundlePackageError::MissingArtifact
                    | BootstrapBundlePackageError::NonRegularFile
                    | BootstrapBundlePackageError::ArtifactByteLimit
                    | BootstrapBundlePackageError::ArtifactChanged
                    | BootstrapBundlePackageError::ArtifactRange
                    | BootstrapBundlePackageError::SegmentLimit
                    | BootstrapBundlePackageError::SegmentLayout
                    | BootstrapBundlePackageError::UndeclaredSegment
                    | BootstrapBundlePackageError::Manifest(_)
                    | BootstrapBundlePackageError::Continuation(_)
                    | BootstrapBundlePackageError::Segment(_)
            ),
            _ => false,
        }
    }
}

fn write_metadata(
    root: &Path,
    manifest_bytes: &[u8],
    continuation_bytes: &crate::ContinuationBlob,
) -> Result<(), BootstrapBundlePackageError> {
    write_new_file(
        root,
        &root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
        &BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes(),
    )?;
    write_new_file(
        root,
        &root.join(BOOTSTRAP_PACKAGE_MANIFEST_FILE),
        manifest_bytes,
    )?;
    super::layout::write_stream(
        root,
        &root.join(BOOTSTRAP_PACKAGE_CONTINUATION_FILE),
        |out| continuation_bytes.write_to(out, None),
    )
}

pub(super) fn remove_incomplete_root(root: &Path) -> std::io::Result<()> {
    let metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bootstrap staging root is a symbolic link",
        ));
    }
    if !metadata.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bootstrap staging root is not a directory",
        ));
    }
    fs::remove_dir_all(root)
}
