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
    /// Resumed segments require full package validation before serving.
    pub(super) resumed: bool,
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
            resumed: false,
        })
    }

    /// Keep the longest valid segment prefix and return its length with the writer.
    /// Check for cancellation before each read. Validate the entire package before serving it.
    pub fn resume(
        root: impl AsRef<Path>,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        kept: &[SegmentDescriptor],
        between: &mut dyn FnMut() -> bool,
    ) -> Result<(Self, usize), BootstrapBundlePackageError> {
        require_profile(genesis, rules)?;
        let root = canonical_package_root(root.as_ref())?;
        let version = BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes();
        let format = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_FORMAT_FILE),
            version.len() as u64,
            &mut PackageBudget::new(version.len() as u64),
        )?;
        if format.as_slice() != version.as_slice() {
            return Err(BootstrapBundlePackageError::Format);
        }
        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        budget.include_len(version.len())?;
        budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
        let directory = super::layout::require_directory(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY),
        )?;
        let mut whole = 0;
        for descriptor in kept {
            if !between() {
                return Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into());
            }
            let name = super::layout::segment_file_name(*descriptor);
            if !segment_holds(&directory.join(name), *descriptor) {
                break;
            }
            budget.include(u64::from(descriptor.encoded_bytes()))?;
            whole += 1;
        }
        for name in super::layout::directory_entries(&root)? {
            if name != BOOTSTRAP_PACKAGE_FORMAT_FILE && name != BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY
            {
                super::layout::remove_temporary_segment(&root.join(name))?;
            }
        }
        let names: std::collections::BTreeSet<String> = kept[..whole]
            .iter()
            .map(|descriptor| super::layout::segment_file_name(*descriptor))
            .collect();
        for name in super::layout::directory_entries(&directory)? {
            if !names.contains(&name) {
                super::layout::remove_temporary_segment(&directory.join(name))?;
            }
        }
        super::layout::sync_directory(&directory)?;
        super::layout::sync_directory(&root)?;
        Ok((
            Self {
                root,
                genesis,
                rules,
                limits,
                budget,
                resumed: true,
            },
            whole,
        ))
    }

    /// Sync segment names before recording progress.
    pub fn sync_segment_names(&self) -> Result<(), BootstrapBundlePackageError> {
        super::layout::sync_directory(&self.root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))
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
        self,
        manifest: &StateSnapshotManifest,
        continuation: &BootstrapContinuation,
        head: FinalizedHead,
    ) -> Result<BootstrapBundlePackage, BootstrapBundlePackageError> {
        self.finish_with_stop(
            manifest,
            continuation,
            head,
            &std::sync::atomic::AtomicBool::new(false),
        )
    }
    pub(crate) fn finish_with_stop(
        mut self,
        manifest: &StateSnapshotManifest,
        continuation: &BootstrapContinuation,
        head: FinalizedHead,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<BootstrapBundlePackage, BootstrapBundlePackageError> {
        manifest.require_genesis(self.genesis)?;
        self.limits.require_manifest(manifest)?;
        let _encoding = metadata_admission::reserve_encoding(manifest, continuation)?;
        let manifest_bytes = manifest.encode();
        if continuation.encoded_bytes() > self.limits.continuation().maximum_encoded_bytes() {
            return Err(BootstrapBundlePackageError::ArtifactByteLimit);
        }
        self.budget.include_len(manifest_bytes.len())?;
        self.budget.include(continuation.encoded_bytes())?;
        write_new_file(
            &self.root,
            &self.root.join(BOOTSTRAP_PACKAGE_MANIFEST_FILE),
            &manifest_bytes,
        )?;
        layout::write_continuation(&self.root, continuation, Some(stop))?;
        // Revalidate the whole package when reusing segments.
        if !self.resumed {
            write_checked_record(
                &self.root,
                checked_record(manifest.commitment(), continuation.commitment(), head),
            )?;
        }
        write_new_file(
            &self.root,
            &self.root.join(BOOTSTRAP_PACKAGE_READY_FILE),
            BOOTSTRAP_PACKAGE_READY_BYTES,
        )?;
        BootstrapBundlePackage::open(&self.root, self.genesis, self.rules, self.limits)
    }
}

/// Check the segment file type, length and commitment.
fn segment_holds(path: &Path, descriptor: SegmentDescriptor) -> bool {
    let regular = fs::symlink_metadata(path)
        .is_ok_and(|file| file.is_file() && file.len() == u64::from(descriptor.encoded_bytes()));
    regular
        && fs::read(path).is_ok_and(|bytes| {
            SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
                .is_ok_and(|segment| segment.require_descriptor(descriptor).is_ok())
        })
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
    let total = manifest.segments().len();
    let mut progress = crate::JobProgress::new(
        manifest
            .segments()
            .iter()
            .map(|descriptor| u64::from(descriptor.encoded_bytes()))
            .sum(),
        0,
        crate::PROGRESS_EVERY,
    );
    tracing::info!(
        "checking the snapshot package: {total} segments, {}",
        progress.size()
    );
    for (done, descriptor) in manifest.segments().iter().enumerate() {
        let segment =
            load_segment(*descriptor).map_err(BootstrapPackageSinkStreamError::Package)?;
        verifier = verifier
            .accept_segment(&segment)
            .map_err(BootstrapPackageSinkStreamError::Recovery)?;
        progress.add(u64::from(descriptor.encoded_bytes()));
        tracing::debug!(
            namespace = ?descriptor.namespace(),
            index = descriptor.index(),
            bytes = descriptor.encoded_bytes(),
            "checked a snapshot package segment"
        );
        if progress.due() {
            tracing::info!(
                "checking the snapshot package: {} of {total} segments, {}",
                done + 1,
                progress.line()
            );
        }
    }
    tracing::info!(
        "checked the {total} segments of the snapshot package, {}; checking that its state is complete",
        progress.finished()
    );
    let verified = verifier
        .finish()
        .map_err(BootstrapPackageSinkStreamError::Recovery)?;
    tracing::info!("the snapshot package passed every check");
    Ok(verified)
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
        metadata.continuation.in_memory().unwrap_or_default(),
        limits.continuation().maximum_records(),
    )?;
    let extra = (metadata.manifest.capacity() - metadata.manifest.len()) as u64
        + metadata.continuation.charge().saturating_sub(
            metadata
                .continuation
                .in_memory()
                .map_or(0, |m| m.len() as u64),
        );
    metadata.admission.resize(
        needed
            .checked_add(extra)
            .ok_or(BootstrapMetadataAdmissionError::Overflow)?,
    )?;
    let manifest = StateSnapshotManifest::decode(&metadata.manifest, genesis)?;
    limits.require_manifest(&manifest)?;
    let continuation = metadata
        .continuation
        .decode(limits.continuation(), &mut metadata.admission)?;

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
    if artifacts.continuation.encoded_bytes() > limits.continuation().maximum_encoded_bytes() {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit);
    }
    let mut budget = PackageBudget::new(limits.maximum_total_bytes());
    budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
    budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
    budget.include_len(manifest.len())?;
    budget.include(artifacts.continuation.encoded_bytes())?;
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
