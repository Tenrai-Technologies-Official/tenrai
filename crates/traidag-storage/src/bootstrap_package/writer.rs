use super::*;

mod reuse;

/// Writes a package segment by segment, as an export produces them; the manifest and what makes
/// the package complete follow last.
pub struct BootstrapBundlePackageWriter {
    pub(super) root: PathBuf,
    pub(super) genesis: GenesisDescriptor,
    pub(super) rules: RuleSchedule,
    pub(super) limits: BootstrapBundlePackageLimits,
    pub(super) budget: PackageBudget,
}

impl BootstrapBundlePackageWriter {
    pub fn begin(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
    ) -> Result<Self, BootstrapBundlePackageError> {
        require_profile(genesis, rules)?;
        let root = create_package_root(root.as_ref())?;
        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
        budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
        write_new_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
            &BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes(),
        )?;
        Ok(Self {
            root,
            genesis,
            rules,
            limits,
            budget,
        })
    }

    pub fn write_segment(
        &mut self,
        segment: &SnapshotSegment,
    ) -> Result<(), BootstrapBundlePackageError> {
        self.budget.include_len(segment.bytes().len())?;
        let path = segment_path_at(&self.root, segment.namespace(), segment.index());
        write_new_file(&self.root, &path, segment.bytes())
    }

    /// Completes the package as the state of `head` and opens it.
    pub fn finish(
        mut self,
        manifest: &StateSnapshotManifest,
        continuation: &BootstrapContinuation,
        head: FinalizedHead,
    ) -> Result<BootstrapBundlePackage, BootstrapBundlePackageError> {
        manifest.require_genesis(self.genesis)?;
        self.limits.require_manifest(manifest)?;
        let _encoding = metadata_admission::reserve_encoding(manifest, continuation)?;
        let manifest_bytes = manifest.encode();
        let continuation_bytes = continuation.encode();
        if u64::try_from(continuation_bytes.len())
            .map_err(|_| BootstrapBundlePackageError::ByteOverflow)?
            > self.limits.continuation().maximum_encoded_bytes()
        {
            return Err(BootstrapBundlePackageError::ArtifactByteLimit);
        }
        self.budget.include_len(manifest_bytes.len())?;
        self.budget.include_len(continuation_bytes.len())?;
        write_new_file(
            &self.root,
            &self.root.join(BOOTSTRAP_PACKAGE_MANIFEST_FILE),
            &manifest_bytes,
        )?;
        write_new_file(
            &self.root,
            &self.root.join(BOOTSTRAP_PACKAGE_CONTINUATION_FILE),
            &continuation_bytes,
        )?;
        write_checked_record(
            &self.root,
            checked_record(manifest.commitment(), continuation.commitment(), head),
        )?;
        write_new_file(
            &self.root,
            &self.root.join(BOOTSTRAP_PACKAGE_READY_FILE),
            BOOTSTRAP_PACKAGE_READY_BYTES,
        )?;
        BootstrapBundlePackage::open(&self.root, self.genesis, self.rules, self.limits)
    }
}

pub(super) fn checked_record(
    manifest: Hash384,
    continuation: Hash384,
    head: FinalizedHead,
) -> Hash384 {
    sha384_domain_hash(
        BOOTSTRAP_PACKAGE_CHECKED_DOMAIN,
        &[
            manifest.as_bytes(),
            continuation.as_bytes(),
            &head.height().to_be_bytes(),
            head.cut_id().as_bytes(),
            head.state_root().as_bytes(),
        ],
    )
}

pub(super) fn write_checked_record(
    root: &Path,
    record: Hash384,
) -> Result<(), BootstrapBundlePackageError> {
    let path = root.join(BOOTSTRAP_PACKAGE_CHECKED_FILE);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    write_new_file_atomically(root, &path, record.as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_into_sink_with_segments<S, P>(
    genesis: GenesisDescriptor,
    checkpoint: TrustedFinalizedCheckpoint,
    committees: &[ActiveCommittee],
    rules: RuleSchedule,
    manifest: &StateSnapshotManifest,
    continuation: &BootstrapContinuation,
    limits: SnapshotSemanticLimits,
    sink: S,
    mut load_segment: impl FnMut(SegmentDescriptor) -> Result<SnapshotSegment, P>,
) -> Result<VerifiedBootstrapRecoveryStream<S>, BootstrapPackageSinkStreamError<P, S::Error>>
where
    S: SnapshotStateNodeSink + SnapshotAnchorNodes,
    P: StdError + 'static,
{
    let mut verifier = BootstrapRecoveryStreamVerifier::new(
        genesis,
        checkpoint,
        committees,
        rules,
        manifest,
        continuation,
        limits,
        sink,
    )
    .map_err(BootstrapPackageSinkStreamError::Recovery)?;
    for descriptor in manifest.segments() {
        let segment =
            load_segment(*descriptor).map_err(BootstrapPackageSinkStreamError::Package)?;
        verifier = verifier
            .accept_segment(&segment)
            .map_err(BootstrapPackageSinkStreamError::Recovery)?;
    }
    verifier
        .finish()
        .map_err(BootstrapPackageSinkStreamError::Recovery)
}

pub(crate) fn create_package_root(root: &Path) -> Result<PathBuf, BootstrapBundlePackageError> {
    match fs::symlink_metadata(root) {
        Ok(_) => return Err(BootstrapBundlePackageError::PackageExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    fs::create_dir(root)?;
    let root = canonical_package_root(root)?;
    create_new_directory(&root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    Ok(root)
}

pub(crate) fn parse_metadata(
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    limits: BootstrapBundlePackageLimits,
    mut metadata: BootstrapBundlePackageMetadata,
) -> Result<PackageMetadata, BootstrapBundlePackageError> {
    require_profile(genesis, rules)?;
    if metadata.manifest.len() > MAX_STATE_SNAPSHOT_MANIFEST_BYTES
        || u64::try_from(metadata.continuation.len())
            .map_err(|_| BootstrapBundlePackageError::ArtifactByteLimit)?
            > limits.continuation().maximum_encoded_bytes()
    {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit);
    }

    let needed = metadata_admission::decoded_bytes(
        &metadata.manifest,
        &metadata.continuation,
        limits.continuation().maximum_records(),
    )?;
    let extra = (metadata.manifest.capacity() - metadata.manifest.len()) as u64
        + (metadata.continuation.capacity() - metadata.continuation.len()) as u64;
    metadata.admission.resize(
        needed
            .checked_add(extra)
            .ok_or(BootstrapMetadataAdmissionError::Overflow)?,
    )?;
    let manifest = StateSnapshotManifest::decode(&metadata.manifest, genesis)?;
    limits.require_manifest(&manifest)?;
    let continuation =
        BootstrapContinuation::decode(&metadata.continuation, limits.continuation())?;

    Ok(PackageMetadata {
        manifest,
        manifest_bytes: metadata.manifest,
        continuation,
        continuation_bytes: metadata.continuation,
        admission: metadata.admission,
    })
}

pub(super) fn require_profile(
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
) -> Result<(), BootstrapBundlePackageError> {
    if !rules.starts_from(genesis) {
        return Err(BootstrapBundlePackageError::ProfileMismatch);
    }
    Ok(())
}

pub(super) fn validate_artifacts(
    genesis: GenesisDescriptor,
    limits: BootstrapBundlePackageLimits,
    artifacts: BootstrapBundlePackageArtifacts<'_>,
) -> Result<(), BootstrapBundlePackageError> {
    artifacts.manifest.require_genesis(genesis)?;
    limits.require_manifest(artifacts.manifest)?;
    if artifacts.segments.len() != artifacts.manifest.segments().len() {
        return Err(BootstrapBundlePackageError::SegmentLayout);
    }
    for (descriptor, segment) in artifacts.manifest.segments().iter().zip(artifacts.segments) {
        segment.require_descriptor(*descriptor)?;
    }

    let manifest = artifacts.manifest.encode();
    let continuation = artifacts.continuation.encode();
    if u64::try_from(continuation.len()).map_err(|_| BootstrapBundlePackageError::ByteOverflow)?
        > limits.continuation().maximum_encoded_bytes()
    {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit);
    }
    let mut budget = PackageBudget::new(limits.maximum_total_bytes());
    budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
    budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
    budget.include_len(manifest.len())?;
    budget.include_len(continuation.len())?;
    for segment in artifacts.segments {
        budget.include_len(segment.bytes().len())?;
    }
    Ok(())
}

pub(super) fn require_manifest_limits(
    manifest: &StateSnapshotManifest,
    limits: SnapshotRestoreLimits,
) -> Result<(), BootstrapBundlePackageError> {
    if manifest.segments().len() > limits.maximum_segments() {
        return Err(BootstrapBundlePackageError::SegmentLimit);
    }
    let bytes = manifest
        .segments()
        .iter()
        .try_fold(0_u64, |total, descriptor| {
            total
                .checked_add(u64::from(descriptor.encoded_bytes()))
                .ok_or(BootstrapBundlePackageError::ByteOverflow)
        })?;
    if bytes > limits.maximum_encoded_bytes() {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit);
    }
    Ok(())
}
