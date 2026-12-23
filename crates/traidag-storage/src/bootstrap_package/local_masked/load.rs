use super::*;

impl LocalMaskedBootstrapBundlePackageStaging {
    /// Discards a caller-owned local cache without accepting a plain package.
    pub fn discard_stale(
        root: impl AsRef<Path>,
        mask_key: [u8; 32],
    ) -> Result<(), LocalMaskedBootstrapBundlePackageStagingError> {
        discard_owned_local_root(root.as_ref(), &LocalMaskKey::new(mask_key))
    }

    /// Replaces a caller-owned local cache with a fresh masked stage.
    pub fn reset(
        root: impl AsRef<Path>,
        mask_key: [u8; 32],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageStagingError> {
        let metadata = LocalStageMetadata::parse_offered(genesis, rules, limits, metadata)?;
        Self::reset_parsed(
            root.as_ref(),
            LocalMaskKey::new(mask_key),
            genesis,
            rules,
            limits,
            metadata,
        )
    }

    /// Creates a fresh local cache with every peer-provided byte masked at rest.
    pub fn begin(
        root: impl AsRef<Path>,
        mask_key: [u8; 32],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageStagingError> {
        let expected = LocalStageMetadata::parse_offered(genesis, rules, limits, metadata)?;
        Self::begin_parsed(
            root,
            LocalMaskKey::new(mask_key),
            genesis,
            rules,
            limits,
            expected,
        )
    }

    /// Reopens a matching local cache or replaces a corrupt owned cache.
    ///
    /// Plain package directories, links, and I/O failures are never reset.
    pub fn resume_or_begin(
        root: impl AsRef<Path>,
        mask_key: [u8; 32],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: BootstrapBundlePackageMetadata,
    ) -> Result<
        LocalMaskedBootstrapBundlePackageStagingOpen,
        LocalMaskedBootstrapBundlePackageStagingError,
    > {
        let expected = LocalStageMetadata::parse_offered(genesis, rules, limits, metadata)?;
        let key = LocalMaskKey::new(mask_key);
        let root = root.as_ref();
        match fs::symlink_metadata(root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Self::begin_parsed(root, key, genesis, rules, limits, expected)
                    .map(LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete)
            }
            Err(error) => Err(BootstrapBundlePackageError::Io(error).into()),
            Ok(metadata) if metadata.file_type().is_symlink() => {
                Err(BootstrapBundlePackageError::PathEscape.into())
            }
            Ok(metadata) if !metadata.is_dir() => {
                Err(BootstrapBundlePackageError::NotDirectory.into())
            }
            Ok(_) => match Self::resume_existing(root, &key, genesis, rules, limits, &expected) {
                Ok(stage) => Ok(stage),
                Err(error) if error.replaces_owned_stale_cache() => {
                    Self::reset_parsed(root, key, genesis, rules, limits, expected)
                        .map(LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete)
                }
                Err(error) => Err(error),
            },
        }
    }

    fn reset_parsed(
        root: &Path,
        key: LocalMaskKey,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: LocalStageMetadata,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageStagingError> {
        discard_owned_local_root(root, &key)?;
        Self::begin_parsed(root, key, genesis, rules, limits, metadata)
    }

    pub(super) fn begin_parsed(
        root: impl AsRef<Path>,
        key: LocalMaskKey,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        metadata: LocalStageMetadata,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageStagingError> {
        require_complete_budget(
            initial_budget(limits, &metadata)?,
            metadata.manifest.segments().iter().copied(),
        )?;
        let physical_reservation_bytes = physical_staging_reservation_bytes(&metadata)?;

        let root = create_package_root(root.as_ref())?;
        if let Err(error) = write_stage_metadata(&root, &key, &metadata) {
            let _ = remove_incomplete_root(&root);
            return Err(error.into());
        }
        let remaining = metadata
            .manifest
            .segments()
            .iter()
            .copied()
            .map(|descriptor| ((descriptor.namespace(), descriptor.index()), descriptor))
            .collect();
        let budget = initial_budget(limits, &metadata)?;
        let mut admission = metadata.admission;
        drop(metadata.manifest_bytes);
        drop(metadata.continuation_bytes);
        drop(metadata.continuation);
        admission
            .resize(
                super::super::metadata_admission::manifest_bytes(
                    metadata.manifest.segments().len(),
                )
                .map_err(BootstrapBundlePackageError::from)?,
            )
            .map_err(BootstrapBundlePackageError::from)?;
        Ok(Self {
            root,
            genesis,
            rules,
            limits,
            manifest: metadata.manifest,
            remaining,
            written: BTreeSet::new(),
            budget,
            physical_reservation_bytes,
            mode: metadata.mode,
            key,
            finalized: false,
            aborted: false,
            _metadata_reservation: admission,
        })
    }

    pub(super) fn resume_existing(
        root: &Path,
        key: &LocalMaskKey,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        expected: &LocalStageMetadata,
    ) -> Result<
        LocalMaskedBootstrapBundlePackageStagingOpen,
        LocalMaskedBootstrapBundlePackageStagingError,
    > {
        let root = canonical_package_root(root)?;
        let mode = read_mode(&root)?;
        if root.join(BOOTSTRAP_PACKAGE_READY_FILE).exists() {
            let package = LocalMaskedBootstrapBundlePackage::load_with_key(
                &root,
                key.duplicate(),
                genesis,
                rules,
                limits,
            )?;
            if package.mode != expected.mode
                || package.manifest_bytes != expected.manifest_bytes
                || package.continuation_bytes != expected.continuation_bytes
            {
                return Err(LocalMaskedBootstrapBundlePackageStagingError::MetadataMismatch);
            }
            return Ok(LocalMaskedBootstrapBundlePackageStagingOpen::Complete(
                package,
            ));
        }

        require_local_staging_layout(&root)?;
        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        let metadata =
            LocalStageMetadata::read(&root, key, mode, genesis, rules, limits, &mut budget)?;
        if !metadata.matches(expected) {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::MetadataMismatch);
        }
        budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
        budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
        let present = staged_masked_segments(&root, key, mode, &metadata.manifest, &mut budget)?;
        let mut remaining = metadata
            .manifest
            .segments()
            .iter()
            .copied()
            .map(|descriptor| ((descriptor.namespace(), descriptor.index()), descriptor))
            .collect::<BTreeMap<_, _>>();
        for key in &present {
            remaining.remove(key);
        }
        require_complete_budget(budget.clone(), remaining.values().copied())?;
        let physical_reservation_bytes = physical_staging_reservation_bytes(&metadata)?;
        let mut admission = metadata.admission;
        drop(metadata.manifest_bytes);
        drop(metadata.continuation_bytes);
        drop(metadata.continuation);
        admission
            .resize(
                super::super::metadata_admission::manifest_bytes(
                    metadata.manifest.segments().len(),
                )
                .map_err(BootstrapBundlePackageError::from)?,
            )
            .map_err(BootstrapBundlePackageError::from)?;

        Ok(LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(
            Self {
                root,
                genesis,
                rules,
                limits,
                manifest: metadata.manifest,
                remaining,
                written: present,
                budget,
                physical_reservation_bytes,
                mode,
                key: key.duplicate(),
                finalized: false,
                aborted: false,
                _metadata_reservation: admission,
            },
        ))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn manifest(&self) -> &StateSnapshotManifest {
        &self.manifest
    }

    pub fn remaining_segments(&self) -> usize {
        self.remaining.len()
    }

    /// Peak bytes required while one masked segment is being published.
    pub const fn physical_reservation_bytes(&self) -> u64 {
        self.physical_reservation_bytes
    }

    pub fn expects_segment(&self, descriptor: SegmentDescriptor) -> bool {
        self.remaining
            .contains_key(&(descriptor.namespace(), descriptor.index()))
    }

    /// Removes the incomplete cache without following links.
    pub fn abort(mut self) -> Result<(), LocalMaskedBootstrapBundlePackageStagingError> {
        if self.finalized {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::Finalized);
        }
        self.aborted = true;
        discard_owned_local_root(&self.root, &self.key)?;
        Ok(())
    }

    /// Adds one verified, manifest-named segment to the local cache.
    pub fn write_segment(
        &mut self,
        descriptor: SegmentDescriptor,
        bytes: Vec<u8>,
    ) -> Result<(), LocalMaskedBootstrapBundlePackageStagingError> {
        if self.finalized {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::Finalized);
        }
        if self.aborted {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::Aborted);
        }
        let entry = (descriptor.namespace(), descriptor.index());
        let Some(expected) = self.remaining.get(&entry).copied() else {
            return if self.written.contains(&entry) {
                Err(LocalMaskedBootstrapBundlePackageStagingError::DuplicateSegment)
            } else {
                Err(LocalMaskedBootstrapBundlePackageStagingError::UndeclaredSegment)
            };
        };
        if expected != descriptor {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::DescriptorMismatch);
        }
        let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
            .map_err(BootstrapBundlePackageError::from)?;
        segment
            .require_descriptor(expected)
            .map_err(BootstrapBundlePackageError::from)?;
        let mut budget = self.budget.clone();
        budget.include_len(segment.bytes().len())?;
        if let Err(error) = write_masked_file_atomically(
            &self.root,
            &local_segment_path(&self.root, expected),
            self.mode,
            &segment_context(expected),
            segment.bytes(),
            &self.key,
        ) {
            self.aborted = true;
            return Err(error.into());
        }
        self.budget = budget;
        self.remaining.remove(&entry);
        self.written.insert(entry);
        Ok(())
    }

    /// Seals a complete masked cache and reopens it through the same local mode.
    pub fn finish(
        &mut self,
    ) -> Result<LocalMaskedBootstrapBundlePackage, LocalMaskedBootstrapBundlePackageStagingError>
    {
        if self.finalized {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::Finalized);
        }
        if self.aborted {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::Aborted);
        }
        if !self.remaining.is_empty() {
            return Err(LocalMaskedBootstrapBundlePackageStagingError::Incomplete {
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
        let package = match LocalMaskedBootstrapBundlePackage::load_with_key(
            &self.root,
            self.key.duplicate(),
            self.genesis,
            self.rules,
            self.limits,
        ) {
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

pub(super) fn discard_owned_local_root(
    root: &Path,
    key: &LocalMaskKey,
) -> Result<(), LocalMaskedBootstrapBundlePackageStagingError> {
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(BootstrapBundlePackageError::Io(error).into()),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(BootstrapBundlePackageError::PathEscape.into());
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(BootstrapBundlePackageError::NotDirectory.into());
        }
        Ok(_) => {}
    }
    let root = canonical_package_root(root)?;
    if super::reuse_gc::resume_cleanup(&root, key)? {
        return Ok(());
    }
    if !is_resettable_local_root(&root, key)? {
        return Err(LocalMaskedBootstrapBundlePackageError::Mode.into());
    }
    remove_incomplete_root(&root).map_err(BootstrapBundlePackageError::from)?;
    Ok(())
}

impl LocalMaskedBootstrapBundlePackage {
    /// Opens a local cache; missing or plain layouts are rejected.
    pub fn load(
        root: impl AsRef<Path>,
        mask_key: [u8; 32],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageError> {
        Self::load_with_key(
            root.as_ref(),
            LocalMaskKey::new(mask_key),
            genesis,
            rules,
            limits,
        )
    }

    pub(super) fn load_with_key(
        root: &Path,
        key: LocalMaskKey,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
    ) -> Result<Self, LocalMaskedBootstrapBundlePackageError> {
        let root = canonical_package_root(root)?;
        let mode = read_mode(&root)?;
        require_local_root_layout(&root)?;
        let mut budget = PackageBudget::new(limits.maximum_total_bytes());
        let metadata =
            LocalStageMetadata::read(&root, &key, mode, genesis, rules, limits, &mut budget)?;
        let physical_bytes = physical_package_bytes(&metadata)?;
        budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
        require_masked_segment_layout(&root, &metadata.manifest)?;
        for descriptor in metadata.manifest.segments() {
            budget.include(u64::from(descriptor.encoded_bytes()))?;
        }
        let ready = read_file(
            &root,
            &root.join(BOOTSTRAP_PACKAGE_READY_FILE),
            u64::try_from(BOOTSTRAP_PACKAGE_READY_BYTES.len())
                .expect("ready marker length fits u64"),
            &mut budget,
        )?;
        if ready.as_slice() != BOOTSTRAP_PACKAGE_READY_BYTES {
            return Err(LocalMaskedBootstrapBundlePackageError::Package(
                BootstrapBundlePackageError::Format,
            ));
        }
        Ok(Self {
            root,
            genesis,
            rules,
            manifest: metadata.manifest,
            manifest_bytes: metadata.manifest_bytes,
            continuation: metadata.continuation,
            continuation_bytes: metadata.continuation_bytes,
            total_bytes: budget.total(),
            physical_bytes,
            _metadata_reservation: metadata.admission,
            mode,
            key,
        })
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

    /// Exact bytes occupied by the completed local cache files.
    pub const fn physical_bytes(&self) -> u64 {
        self.physical_bytes
    }

    /// Verifies the masked cache into a caller-owned state-node sink.
    ///
    /// Segments are authenticated and decoded one at a time; no raw package is created.
    pub fn verify_into_sink<S>(
        &self,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        limits: SnapshotSemanticLimits,
        sink: S,
    ) -> Result<
        VerifiedBootstrapRecoveryStream<S>,
        LocalMaskedBootstrapBundlePackageSinkVerificationError<S::Error>,
    >
    where
        S: SnapshotStateNodeSink + crate::SnapshotAnchorNodes,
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
                LocalMaskedBootstrapBundlePackageSinkVerificationError::Package(error)
            }
            BootstrapPackageSinkStreamError::Recovery(error) => {
                LocalMaskedBootstrapBundlePackageSinkVerificationError::Recovery(error)
            }
        })
    }

    /// Reads one declared segment and verifies its commitment before returning the bytes.
    pub fn load_segment(
        &self,
        descriptor: SegmentDescriptor,
    ) -> Result<SnapshotSegment, LocalMaskedBootstrapBundlePackageError> {
        if self
            .manifest
            .segment(descriptor.namespace(), descriptor.index())
            != Some(descriptor)
        {
            return Err(BootstrapBundlePackageError::UndeclaredSegment.into());
        }
        self.load_manifest_segment(descriptor)
    }

    /// Reads a bounded logical range. The local cache authenticates the full
    /// segment before exposing any range from it.
    #[cfg(test)]
    pub(crate) fn load_segment_range(
        &self,
        descriptor: SegmentDescriptor,
        offset: u64,
        encoded_bytes: u64,
    ) -> Result<Vec<u8>, LocalMaskedBootstrapBundlePackageError> {
        if !self.manifest.segments().contains(&descriptor) {
            return Err(LocalMaskedBootstrapBundlePackageError::Package(
                BootstrapBundlePackageError::UndeclaredSegment,
            ));
        }
        if encoded_bytes == 0
            || offset
                .checked_add(encoded_bytes)
                .is_none_or(|end| end > u64::from(descriptor.encoded_bytes()))
        {
            return Err(LocalMaskedBootstrapBundlePackageError::Package(
                BootstrapBundlePackageError::ArtifactRange,
            ));
        }
        let segment = self.load_manifest_segment(descriptor)?;
        let start = usize::try_from(offset).map_err(|_| {
            LocalMaskedBootstrapBundlePackageError::Package(
                BootstrapBundlePackageError::ArtifactRange,
            )
        })?;
        let end_offset = offset.checked_add(encoded_bytes).ok_or(
            LocalMaskedBootstrapBundlePackageError::Package(
                BootstrapBundlePackageError::ArtifactRange,
            ),
        )?;
        let end = usize::try_from(end_offset).map_err(|_| {
            LocalMaskedBootstrapBundlePackageError::Package(
                BootstrapBundlePackageError::ArtifactRange,
            )
        })?;
        Ok(segment.bytes()[start..end].to_vec())
    }

    #[cfg(test)]
    pub(crate) fn load_segments(
        &self,
    ) -> Result<Vec<SnapshotSegment>, LocalMaskedBootstrapBundlePackageError> {
        self.manifest
            .segments()
            .iter()
            .map(|descriptor| self.load_manifest_segment(*descriptor))
            .collect()
    }

    /// Removes this local cache. Portable package roots are never accepted here.
    pub fn discard(self) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
        let root = canonical_package_root(&self.root)?;
        let mode = read_mode(&root)?;
        if mode != self.mode {
            return Err(LocalMaskedBootstrapBundlePackageError::Mode);
        }
        require_local_root_layout(&root)?;
        require_masked_segment_layout(&root, &self.manifest)?;
        if !is_resettable_local_root(&root, &self.key)? {
            return Err(LocalMaskedBootstrapBundlePackageError::Mode);
        }
        drop(self);
        fs::remove_dir_all(root).map_err(BootstrapBundlePackageError::from)?;
        Ok(())
    }

    pub(super) fn load_manifest_segment(
        &self,
        descriptor: SegmentDescriptor,
    ) -> Result<SnapshotSegment, LocalMaskedBootstrapBundlePackageError> {
        let mut budget = PackageBudget::new(u64::from(descriptor.encoded_bytes()));
        let bytes = read_masked_file(
            &self.root,
            &local_segment_path(&self.root, descriptor),
            self.mode,
            &segment_context(descriptor),
            u64::from(descriptor.encoded_bytes()),
            &self.key,
            &mut budget,
        )?;
        let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
            .map_err(BootstrapBundlePackageError::from)?;
        segment
            .require_descriptor(descriptor)
            .map_err(BootstrapBundlePackageError::from)?;
        Ok(segment)
    }
}
