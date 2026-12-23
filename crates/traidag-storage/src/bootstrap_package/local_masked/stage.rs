use super::*;

pub(super) fn initial_budget(
    limits: BootstrapBundlePackageLimits,
    metadata: &LocalStageMetadata,
) -> Result<PackageBudget, LocalMaskedBootstrapBundlePackageError> {
    let mut budget = PackageBudget::new(limits.maximum_total_bytes());
    budget.include_len(BOOTSTRAP_PACKAGE_FORMAT_VERSION.to_be_bytes().len())?;
    budget.include_len(metadata.manifest_bytes.len())?;
    budget.include_len(metadata.continuation_bytes.len())?;
    budget.include_len(BOOTSTRAP_PACKAGE_READY_BYTES.len())?;
    Ok(budget)
}

pub(super) fn require_complete_budget(
    mut budget: PackageBudget,
    descriptors: impl IntoIterator<Item = SegmentDescriptor>,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    for descriptor in descriptors {
        budget.include(u64::from(descriptor.encoded_bytes()))?;
    }
    Ok(())
}

pub(super) fn physical_staging_reservation_bytes(
    metadata: &LocalStageMetadata,
) -> Result<u64, LocalMaskedBootstrapBundlePackageError> {
    let complete = physical_package_bytes(metadata)?;
    let temporary = metadata
        .manifest
        .segments()
        .iter()
        .map(|descriptor| masked_file_bytes(u64::from(descriptor.encoded_bytes())))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .max()
        .unwrap_or(0);
    complete
        .checked_add(temporary)
        .ok_or(BootstrapBundlePackageError::ByteOverflow.into())
}

pub(super) fn physical_package_bytes(
    metadata: &LocalStageMetadata,
) -> Result<u64, LocalMaskedBootstrapBundlePackageError> {
    let mut total = u64::try_from(LOCAL_MASK_MODE_BYTES)
        .expect("local mode record length fits u64")
        .checked_add(masked_file_bytes(
            u64::try_from(LOCAL_MASK_OWNER_BYTES).expect("local owner record length fits u64"),
        )?)
        .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
    let continuation = super::super::blob::masked_size(metadata.continuation_bytes.len() as u64)?;
    total = total
        .checked_add(masked_file_bytes(metadata.manifest_bytes.len() as u64)?)
        .and_then(|n| n.checked_add(continuation))
        .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
    for descriptor in metadata.manifest.segments() {
        total = total
            .checked_add(masked_file_bytes(u64::from(descriptor.encoded_bytes()))?)
            .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
    }
    total
        .checked_add(
            u64::try_from(BOOTSTRAP_PACKAGE_READY_BYTES.len())
                .expect("ready marker length fits u64"),
        )
        .ok_or(BootstrapBundlePackageError::ByteOverflow.into())
}

fn masked_file_bytes(plaintext_bytes: u64) -> Result<u64, LocalMaskedBootstrapBundlePackageError> {
    if plaintext_bytes > u64::from(u32::MAX) {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit.into());
    }
    plaintext_bytes
        .checked_add(u64::try_from(LOCAL_MASK_FRAME_OVERHEAD).expect("frame overhead fits u64"))
        .ok_or(BootstrapBundlePackageError::ByteOverflow.into())
}

pub(super) fn write_stage_metadata(
    root: &Path,
    key: &LocalMaskKey,
    metadata: &LocalStageMetadata,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    write_local_owner_file(root, key)?;
    write_new_file(
        root,
        &root.join(LOCAL_MASK_MODE_FILE),
        &metadata.mode.encode(),
    )?;
    write_masked_file(
        root,
        &root.join(LOCAL_MASK_MANIFEST_FILE),
        metadata.mode,
        ARTIFACT_MANIFEST,
        &metadata.manifest_bytes,
        key,
    )?;
    let mask = super::super::blob::Masking(
        key.mask(),
        mask_context(metadata.mode, ARTIFACT_CONTINUATION),
    );
    super::super::layout::write_stream(root, &root.join(LOCAL_MASK_CONTINUATION_FILE), |file| {
        metadata.continuation_bytes.write_to(file, Some(mask))
    })?;
    Ok(())
}

fn local_owner_record() -> [u8; LOCAL_MASK_OWNER_BYTES] {
    let mut record = [0_u8; LOCAL_MASK_OWNER_BYTES];
    record[..LOCAL_MASK_OWNER_MAGIC.len()].copy_from_slice(LOCAL_MASK_OWNER_MAGIC);
    record[LOCAL_MASK_OWNER_MAGIC.len()] = LOCAL_MASK_OWNER_VERSION;
    record
}

fn write_local_owner_file(
    root: &Path,
    key: &LocalMaskKey,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    let frame = key
        .mask()
        .frame(LOCAL_MASK_OWNER_CONTEXT, &local_owner_record())
        .map_err(map_mask_error)?;
    write_new_file(root, &root.join(LOCAL_MASK_OWNER_FILE), &frame)?;
    Ok(())
}

pub(super) fn local_owner_matches(
    root: &Path,
    key: &LocalMaskKey,
) -> Result<bool, LocalMaskedBootstrapBundlePackageError> {
    let maximum = u64::try_from(LOCAL_MASK_OWNER_BYTES + LOCAL_MASK_FRAME_OVERHEAD)
        .expect("local owner frame length fits u64");
    let mut budget = PackageBudget::new(maximum);
    let frame = match read_file(
        root,
        &root.join(LOCAL_MASK_OWNER_FILE),
        maximum,
        &mut budget,
    ) {
        Ok(frame) => frame,
        Err(
            BootstrapBundlePackageError::MissingArtifact
            | BootstrapBundlePackageError::ArtifactByteLimit
            | BootstrapBundlePackageError::ArtifactChanged,
        ) => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let record = match key.mask().unframe(LOCAL_MASK_OWNER_CONTEXT, &frame) {
        Ok(record) => record,
        Err(LocalMaskError::Authentication | LocalMaskError::Format | LocalMaskError::Length) => {
            return Ok(false);
        }
    };
    let expected = local_owner_record();
    Ok(record.as_slice() == expected.as_slice())
}

pub(super) fn read_mode(
    root: &Path,
) -> Result<LocalMaskedPackageMode, LocalMaskedBootstrapBundlePackageError> {
    let mut budget = PackageBudget::new(
        u64::try_from(LOCAL_MASK_MODE_BYTES).expect("mode record length fits u64"),
    );
    let bytes = read_file(
        root,
        &root.join(LOCAL_MASK_MODE_FILE),
        u64::try_from(LOCAL_MASK_MODE_BYTES).expect("mode record length fits u64"),
        &mut budget,
    )
    .map_err(|error| match error {
        BootstrapBundlePackageError::MissingArtifact
        | BootstrapBundlePackageError::ArtifactByteLimit
        | BootstrapBundlePackageError::ArtifactChanged => {
            LocalMaskedBootstrapBundlePackageError::Mode
        }
        error => error.into(),
    })?;
    LocalMaskedPackageMode::decode(&bytes)
}

pub(super) fn read_masked_file(
    root: &Path,
    path: &Path,
    mode: LocalMaskedPackageMode,
    artifact: &[u8],
    maximum_plaintext: u64,
    key: &LocalMaskKey,
    budget: &mut PackageBudget,
) -> Result<Vec<u8>, LocalMaskedBootstrapBundlePackageError> {
    let maximum_frame = maximum_plaintext
        .checked_add(u64::try_from(LOCAL_MASK_FRAME_OVERHEAD).expect("frame overhead fits u64"))
        .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
    let mut physical = PackageBudget::new(maximum_frame);
    let frame = read_file(root, path, maximum_frame, &mut physical)?;
    let mask = key.mask();
    let plaintext = mask
        .unframe(&mask_context(mode, artifact), &frame)
        .map_err(map_mask_error)?;
    if u64::try_from(plaintext.len()).map_err(|_| BootstrapBundlePackageError::ByteOverflow)?
        > maximum_plaintext
    {
        return Err(BootstrapBundlePackageError::ArtifactByteLimit.into());
    }
    budget.include_len(plaintext.len())?;
    Ok(plaintext)
}

fn write_masked_file(
    root: &Path,
    path: &Path,
    mode: LocalMaskedPackageMode,
    artifact: &[u8],
    plaintext: &[u8],
    key: &LocalMaskKey,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    let mask = key.mask();
    let frame = mask
        .frame(&mask_context(mode, artifact), plaintext)
        .map_err(map_mask_error)?;
    write_new_file(root, path, &frame)?;
    Ok(())
}

pub(super) fn write_masked_file_atomically(
    root: &Path,
    path: &Path,
    mode: LocalMaskedPackageMode,
    artifact: &[u8],
    plaintext: &[u8],
    key: &LocalMaskKey,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    let mask = key.mask();
    let frame = mask
        .frame(&mask_context(mode, artifact), plaintext)
        .map_err(map_mask_error)?;
    write_new_file_atomically(root, path, &frame)?;
    Ok(())
}

fn map_mask_error(error: LocalMaskError) -> LocalMaskedBootstrapBundlePackageError {
    match error {
        LocalMaskError::Authentication => LocalMaskedBootstrapBundlePackageError::Authentication,
        LocalMaskError::Length | LocalMaskError::Format => {
            LocalMaskedBootstrapBundlePackageError::Frame
        }
    }
}

pub(super) fn mask_context(mode: LocalMaskedPackageMode, artifact: &[u8]) -> Vec<u8> {
    let mut context = Vec::with_capacity(
        LOCAL_MASK_CONTEXT_DOMAIN
            .len()
            .checked_add(mode.binding.len())
            .and_then(|length| length.checked_add(artifact.len()))
            .expect("local mask context size fits usize"),
    );
    context.extend_from_slice(LOCAL_MASK_CONTEXT_DOMAIN);
    context.extend_from_slice(&mode.binding);
    context.extend_from_slice(artifact);
    context
}

pub(super) fn segment_context(descriptor: SegmentDescriptor) -> [u8; 5] {
    let mut context = [0_u8; 5];
    context[0] = descriptor.namespace().as_byte();
    context[1..].copy_from_slice(&descriptor.index().to_be_bytes());
    context
}

pub(super) fn local_segment_path(root: &Path, descriptor: SegmentDescriptor) -> PathBuf {
    root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY)
        .join(format!(
            "{:02x}-{:08x}.bin{LOCAL_MASK_SEGMENT_SUFFIX}",
            descriptor.namespace().as_byte(),
            descriptor.index()
        ))
}

pub(super) fn require_local_root_layout(
    root: &Path,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    require_local_layout(root, true)
}

pub(super) fn require_local_staging_layout(
    root: &Path,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    require_local_layout(root, false)
}

fn require_local_layout(
    root: &Path,
    ready: bool,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    let mut expected = BTreeSet::from([
        LOCAL_MASK_OWNER_FILE.to_owned(),
        LOCAL_MASK_MODE_FILE.to_owned(),
        LOCAL_MASK_MANIFEST_FILE.to_owned(),
        LOCAL_MASK_CONTINUATION_FILE.to_owned(),
        BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY.to_owned(),
    ]);
    if ready {
        expected.insert(BOOTSTRAP_PACKAGE_READY_FILE.to_owned());
    }
    let names = directory_entries(root)?;
    if !expected.is_subset(&names) {
        return Err(BootstrapBundlePackageError::MissingArtifact.into());
    }
    if names != expected {
        return Err(BootstrapBundlePackageError::UnexpectedEntry.into());
    }
    require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    Ok(())
}

pub(super) fn is_resettable_local_root(
    root: &Path,
    key: &LocalMaskKey,
) -> Result<bool, LocalMaskedBootstrapBundlePackageError> {
    if !local_owner_matches(root, key)? {
        return Ok(false);
    }
    let names = directory_entries(root)?;
    let allowed = BTreeSet::from([
        LOCAL_MASK_OWNER_FILE.to_owned(),
        LOCAL_MASK_MODE_FILE.to_owned(),
        LOCAL_MASK_MANIFEST_FILE.to_owned(),
        LOCAL_MASK_CONTINUATION_FILE.to_owned(),
        BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY.to_owned(),
        BOOTSTRAP_PACKAGE_READY_FILE.to_owned(),
    ]);
    if !names.is_subset(&allowed) {
        return Ok(false);
    }
    for name in &names {
        let is_segments = name == BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY;
        let path = root.join(name);
        let metadata = fs::symlink_metadata(&path).map_err(BootstrapBundlePackageError::from)?;
        if metadata.file_type().is_symlink() {
            return Err(BootstrapBundlePackageError::PathEscape.into());
        }
        if is_segments {
            if !metadata.is_dir() {
                return Err(BootstrapBundlePackageError::NotDirectory.into());
            }
        } else if !metadata.is_file() {
            return Err(BootstrapBundlePackageError::NonRegularFile.into());
        }
    }
    if names.contains(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY) {
        let directory = require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
        for name in directory_entries(&directory)? {
            let path = directory.join(name);
            let metadata =
                fs::symlink_metadata(&path).map_err(BootstrapBundlePackageError::from)?;
            if metadata.file_type().is_symlink() {
                return Err(BootstrapBundlePackageError::PathEscape.into());
            }
            if !metadata.is_file() {
                return Err(BootstrapBundlePackageError::NonRegularFile.into());
            }
        }
    }
    Ok(true)
}

pub(super) fn require_masked_segment_layout(
    root: &Path,
    manifest: &StateSnapshotManifest,
) -> Result<(), LocalMaskedBootstrapBundlePackageError> {
    let directory = require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    let expected = manifest
        .segments()
        .iter()
        .map(|descriptor| {
            local_segment_path(root, *descriptor)
                .file_name()
                .expect("local segment path has a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect::<BTreeSet<_>>();
    let names = directory_entries(&directory)?;
    if !expected.is_subset(&names) {
        return Err(BootstrapBundlePackageError::MissingArtifact.into());
    }
    if names != expected {
        return Err(BootstrapBundlePackageError::SegmentLayout.into());
    }
    Ok(())
}

pub(super) fn staged_masked_segments(
    root: &Path,
    key: &LocalMaskKey,
    mode: LocalMaskedPackageMode,
    manifest: &StateSnapshotManifest,
    budget: &mut PackageBudget,
) -> Result<BTreeSet<(SnapshotNamespace, u32)>, LocalMaskedBootstrapBundlePackageError> {
    let directory = require_directory(root, &root.join(BOOTSTRAP_PACKAGE_SEGMENTS_DIRECTORY))?;
    let expected = manifest
        .segments()
        .iter()
        .copied()
        .map(|descriptor| {
            (
                local_segment_path(root, descriptor)
                    .file_name()
                    .expect("local segment path has a file name")
                    .to_string_lossy()
                    .into_owned(),
                descriptor,
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut present = BTreeSet::new();
    for name in directory_entries(&directory)? {
        let path = directory.join(&name);
        if let Some(descriptor) = expected.get(&name).copied() {
            let bytes = read_masked_file(
                root,
                &path,
                mode,
                &segment_context(descriptor),
                u64::from(descriptor.encoded_bytes()),
                key,
                budget,
            )?;
            let segment = SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
                .map_err(BootstrapBundlePackageError::from)?;
            segment
                .require_descriptor(descriptor)
                .map_err(BootstrapBundlePackageError::from)?;
            present.insert((descriptor.namespace(), descriptor.index()));
            continue;
        }
        let Some(name) = name.strip_prefix('.') else {
            return Err(BootstrapBundlePackageError::SegmentLayout.into());
        };
        let Some(name) = name.strip_suffix(".part") else {
            return Err(BootstrapBundlePackageError::SegmentLayout.into());
        };
        if !expected.contains_key(name) {
            return Err(BootstrapBundlePackageError::SegmentLayout.into());
        }
        remove_temporary_segment(&path)?;
    }
    Ok(present)
}
