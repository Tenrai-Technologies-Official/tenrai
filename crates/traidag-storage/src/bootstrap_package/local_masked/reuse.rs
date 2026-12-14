use super::*;

impl LocalMaskedBootstrapBundlePackageStaging {
    /// Reuses only bytes independently committed by the newly authenticated target.
    /// The source is removed one segment after its replacement has been durably written.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_or_begin_verified(
        root: impl AsRef<Path>,
        mask_key: [u8; 32],
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        limits: BootstrapBundlePackageLimits,
        checkpoint: TrustedFinalizedCheckpoint,
        metadata: BootstrapBundlePackageMetadata,
        admit: &mut impl FnMut(SegmentDescriptor) -> std::io::Result<()>,
    ) -> Result<
        LocalMaskedBootstrapBundlePackageStagingOpen,
        LocalMaskedBootstrapBundlePackageStagingError,
    > {
        let expected = LocalStageMetadata::parse_offered(genesis, rules, limits, metadata)?;
        tenrai_traidag::require_snapshot_target(checkpoint, &expected.manifest)
            .map_err(|_| LocalMaskedBootstrapBundlePackageStagingError::MetadataMismatch)?;
        require_complete_budget(
            initial_budget(limits, &expected)?,
            expected.manifest.segments().iter().copied(),
        )?;
        let root = root.as_ref();
        let previous = previous_root(root)?;
        let key = LocalMaskKey::new(mask_key);
        if exists(&previous)? {
            super::reuse_gc::resume_cleanup(&previous, &key)?;
        }

        if exists(&previous)? && exists(root)? {
            // Finish publishing the previous package before starting another.
            // At most two package trees can survive a crash.
            let current = owned_metadata(root, &key, genesis, limits)?;
            let opened = owned_stage(root, &key, genesis, rules, limits, current)?;
            let _ = migrate_opened(opened, &previous, &key, genesis, rules, limits, admit)?;
        }

        if !exists(root)? {
            let staging =
                Self::begin_parsed(root, key.duplicate(), genesis, rules, limits, expected)?;
            return migrate_opened(
                LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(staging),
                &previous,
                &key,
                genesis,
                rules,
                limits,
                admit,
            );
        }
        match owned_metadata(root, &key, genesis, limits) {
            Ok(current)
                if current.mode == expected.mode
                    && current.manifest.commitment() == expected.manifest.commitment() =>
            {
                // Authenticate and parse the complete new continuation before installing it.
                drop(expected);
                if root.join(BOOTSTRAP_PACKAGE_READY_FILE).exists() {
                    tracing::info!(
                        "checking the snapshot package an earlier run downloaded before using it"
                    );
                    let package = LocalMaskedBootstrapBundlePackage::load_with_key(
                        root,
                        key.duplicate(),
                        genesis,
                        rules,
                        limits,
                    )?;
                    return migrate_opened(
                        LocalMaskedBootstrapBundlePackageStagingOpen::Complete(package),
                        &previous,
                        &key,
                        genesis,
                        rules,
                        limits,
                        admit,
                    );
                }
                tracing::info!(
                    "checking the parts of the snapshot package an earlier run downloaded before the download goes on"
                );
                let opened = owned_stage(root, &key, genesis, rules, limits, current)?;
                migrate_opened(opened, &previous, &key, genesis, rules, limits, admit)
            }
            Ok(_) => {
                tenrai_platform::install_directory_durably(root, &previous)
                    .map_err(BootstrapBundlePackageError::from)?;
                let staging =
                    Self::begin_parsed(root, key.duplicate(), genesis, rules, limits, expected)?;
                migrate_opened(
                    LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(staging),
                    &previous,
                    &key,
                    genesis,
                    rules,
                    limits,
                    admit,
                )
            }
            Err(error) if error.replaces_owned_stale_cache() => {
                let LocalStageMetadata {
                    manifest_bytes,
                    continuation_bytes,
                    admission,
                    ..
                } = expected;
                let metadata = BootstrapBundlePackageMetadata::admitted(
                    manifest_bytes,
                    continuation_bytes,
                    admission,
                )
                .map_err(BootstrapBundlePackageError::from)?;
                Self::reset(root, mask_key, genesis, rules, limits, metadata)
                    .map(LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete)
            }
            Err(error) => Err(error),
        }
    }
}

fn previous_root(root: &Path) -> Result<PathBuf, BootstrapBundlePackageError> {
    let mut name = root
        .file_name()
        .ok_or(BootstrapBundlePackageError::PathEscape)?
        .to_owned();
    name.push(".previous");
    Ok(root.with_file_name(name))
}

fn exists(path: &Path) -> Result<bool, BootstrapBundlePackageError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(BootstrapBundlePackageError::PathEscape)
        }
        Ok(metadata) if !metadata.is_dir() => Err(BootstrapBundlePackageError::NotDirectory),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

struct OwnedMetadata {
    manifest: StateSnapshotManifest,
    mode: LocalMaskedPackageMode,
    initial_budget: PackageBudget,
    physical_reservation_bytes: u64,
    admission: super::super::BootstrapMetadataReservation,
}

// Use the old authenticated metadata only to locate candidate bytes.
// Parse the continuation from the new package.
fn owned_metadata(
    root: &Path,
    key: &LocalMaskKey,
    genesis: GenesisDescriptor,
    limits: BootstrapBundlePackageLimits,
) -> Result<OwnedMetadata, LocalMaskedBootstrapBundlePackageStagingError> {
    let root = canonical_package_root(root)?;
    if !is_resettable_local_root(&root, key)? {
        return Err(LocalMaskedBootstrapBundlePackageError::Mode.into());
    }
    if root.join(BOOTSTRAP_PACKAGE_READY_FILE).exists() {
        require_local_root_layout(&root)?;
    } else {
        require_local_staging_layout(&root)?;
    }
    let mode = read_mode(&root)?;
    let mut budget = PackageBudget::new(limits.maximum_total_bytes());
    let admission = super::super::metadata_admission::reserve_manifest_file(
        &root,
        LOCAL_MASK_MANIFEST_FILE,
        LOCAL_MASK_FRAME_OVERHEAD as u64,
    )?;
    let manifest = read_masked_file(
        &root,
        &root.join(LOCAL_MASK_MANIFEST_FILE),
        mode,
        ARTIFACT_MANIFEST,
        tenrai_traidag::MAX_STATE_SNAPSHOT_MANIFEST_BYTES as u64,
        key,
        &mut budget,
    )?;
    let manifest = StateSnapshotManifest::decode(&manifest, genesis)
        .map_err(BootstrapBundlePackageError::from)?;
    limits.require_manifest(&manifest)?;
    let continuation = fs::symlink_metadata(root.join(LOCAL_MASK_CONTINUATION_FILE))
        .map_err(BootstrapBundlePackageError::from)?;
    if continuation.file_type().is_symlink() || !continuation.is_file() {
        return Err(BootstrapBundlePackageError::PathEscape.into());
    }
    let continuation_bytes = continuation
        .len()
        .checked_sub(LOCAL_MASK_FRAME_OVERHEAD as u64)
        .ok_or(LocalMaskedBootstrapBundlePackageError::Frame)?;
    if continuation_bytes > limits.continuation().maximum_encoded_bytes() {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit.into());
    }
    budget.include(continuation_bytes)?;
    budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
    budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
    let mut complete = budget.clone();
    for descriptor in manifest.segments() {
        complete.include(u64::from(descriptor.encoded_bytes()))?;
    }
    let physical_reservation_bytes = complete
        .total()
        .checked_add((manifest.segments().len() as u64 + 4) * LOCAL_MASK_FRAME_OVERHEAD as u64)
        .and_then(|bytes| {
            bytes.checked_add(LOCAL_MASK_MODE_BYTES as u64 + LOCAL_MASK_OWNER_BYTES as u64)
        })
        .and_then(|bytes| bytes.checked_add(u64::from(tenrai_traidag::MAX_SNAPSHOT_SEGMENT_BYTES)))
        .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
    Ok(OwnedMetadata {
        manifest,
        mode,
        initial_budget: budget,
        physical_reservation_bytes,
        admission,
    })
}

fn owned_stage(
    root: &Path,
    key: &LocalMaskKey,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    limits: BootstrapBundlePackageLimits,
    metadata: OwnedMetadata,
) -> Result<
    LocalMaskedBootstrapBundlePackageStagingOpen,
    LocalMaskedBootstrapBundlePackageStagingError,
> {
    let root = canonical_package_root(root)?;
    let mut budget = metadata.initial_budget;
    let present =
        staged_masked_segments(&root, key, metadata.mode, &metadata.manifest, &mut budget)?;
    let mut remaining = metadata
        .manifest
        .segments()
        .iter()
        .copied()
        .map(|descriptor| ((descriptor.namespace(), descriptor.index()), descriptor))
        .collect::<BTreeMap<_, _>>();
    for point in &present {
        remaining.remove(point);
    }
    require_complete_budget(budget.clone(), remaining.values().copied())?;
    Ok(LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(
        LocalMaskedBootstrapBundlePackageStaging {
            root,
            genesis,
            rules,
            limits,
            manifest: metadata.manifest,
            remaining,
            written: present,
            budget,
            physical_reservation_bytes: metadata.physical_reservation_bytes,
            mode: metadata.mode,
            key: key.duplicate(),
            finalized: false,
            aborted: false,
            _metadata_reservation: metadata.admission,
        },
    ))
}
#[allow(clippy::too_many_arguments)]
fn migrate_opened(
    mut opened: LocalMaskedBootstrapBundlePackageStagingOpen,
    previous: &Path,
    key: &LocalMaskKey,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    limits: BootstrapBundlePackageLimits,
    admit: &mut impl FnMut(SegmentDescriptor) -> std::io::Result<()>,
) -> Result<
    LocalMaskedBootstrapBundlePackageStagingOpen,
    LocalMaskedBootstrapBundlePackageStagingError,
> {
    super::super::writer::require_profile(genesis, rules)?;
    if !exists(previous)? {
        return Ok(opened);
    }
    let metadata = owned_metadata(previous, key, genesis, limits)?;
    let previous = canonical_package_root(previous)?;
    if let LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(staging) = &mut opened {
        for old in metadata.manifest.segments() {
            let path = local_segment_path(&previous, *old);
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(BootstrapBundlePackageError::Io(error).into()),
                Ok(found) if found.file_type().is_symlink() || !found.is_file() => {
                    return Err(BootstrapBundlePackageError::PathEscape.into());
                }
                Ok(_) => {}
            }
            if let Some(next) = staging
                .remaining
                .get(&(old.namespace(), old.index()))
                .copied()
                && next.segment_root() == old.segment_root()
                && next.encoded_bytes() == old.encoded_bytes()
            {
                admit(next).map_err(BootstrapBundlePackageError::from)?;
                if let Some(bytes) = reusable_bytes(&previous, &path, metadata.mode, *old, key)? {
                    staging.write_segment(next, bytes)?;
                }
            }
            // Reuse old payloads only for identical descriptors.
            // `resume_existing` authenticated any destination file before source deletion.
            fs::remove_file(&path).map_err(BootstrapBundlePackageError::from)?;
            super::super::layout::sync_directory(
                path.parent()
                    .ok_or(BootstrapBundlePackageError::PathEscape)?,
            )?;
        }
    }
    super::reuse_gc::complete_cleanup(&previous, key)?;
    Ok(opened)
}

fn reusable_bytes(
    root: &Path,
    path: &Path,
    mode: LocalMaskedPackageMode,
    descriptor: SegmentDescriptor,
    key: &LocalMaskKey,
) -> Result<Option<Vec<u8>>, LocalMaskedBootstrapBundlePackageStagingError> {
    let mut budget = PackageBudget::new(u64::from(descriptor.encoded_bytes()));
    let bytes = match read_masked_file(
        root,
        path,
        mode,
        &segment_context(descriptor),
        u64::from(descriptor.encoded_bytes()),
        key,
        &mut budget,
    ) {
        Ok(bytes) => bytes,
        Err(error) if error.replaces_owned_stale_cache() => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
        .map_err(BootstrapBundlePackageError::from)?;
    if segment.require_descriptor(descriptor).is_err() {
        return Ok(None);
    }
    Ok(Some(segment.into_bytes()))
}
