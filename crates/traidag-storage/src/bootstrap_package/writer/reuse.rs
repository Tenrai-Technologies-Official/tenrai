use super::*;

/// Only append-only recovery data can share immutable package files.
fn reusable(namespace: SnapshotNamespace) -> bool {
    matches!(
        namespace,
        SnapshotNamespace::PrivateRecordLog
            | SnapshotNamespace::PrivateNoteLog
            | SnapshotNamespace::PrivateSpendLog
    )
}

impl BootstrapBundlePackageWriter {
    /// Shares unchanged recovery segments with an earlier served package when the filesystem
    /// supports hard links. Unlinking either package leaves the other package intact.
    pub fn write_segment_beside(
        &mut self,
        segment: &SnapshotSegment,
        earlier: Option<&BootstrapBundlePackage>,
    ) -> Result<(), BootstrapBundlePackageError> {
        self.write_segment_beside_using(segment, earlier, |source, target| {
            fs::hard_link(source, target)
        })
    }

    pub(crate) fn write_segment_beside_using(
        &mut self,
        segment: &SnapshotSegment,
        earlier: Option<&BootstrapBundlePackage>,
        link: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
    ) -> Result<(), BootstrapBundlePackageError> {
        self.budget.include_len(segment.bytes().len())?;
        let target = segment_path_at(&self.root, segment.namespace(), segment.index());
        if let Some(earlier) = earlier
            .filter(|earlier| earlier.genesis == self.genesis && reusable(segment.namespace()))
        {
            let held = earlier.manifest.segments().iter().copied().find(|held| {
                held.namespace() == segment.namespace()
                    && held.index() == segment.index()
                    && held.encoded_bytes() as usize == segment.bytes().len()
                    && held.segment_root() == segment.commitment()
            });
            if let Some(held) = held {
                // Recheck the old file against its segment commitment, length and position.
                // An earlier cut may have a different namespace root.
                if let Ok(previous) = earlier.load_segment(held)
                    && previous.bytes() == segment.bytes()
                {
                    let source = segment_path(&earlier.root, held);
                    let source = source.canonicalize()?;
                    if !source.starts_with(&earlier.root) {
                        return Err(BootstrapBundlePackageError::PathEscape);
                    }
                    let metadata = fs::symlink_metadata(&source)?;
                    if !metadata.is_file() || metadata.file_type().is_symlink() {
                        return Err(BootstrapBundlePackageError::NonRegularFile);
                    }
                    match link(&source, &target) {
                        Ok(()) => {
                            let metadata = fs::symlink_metadata(&target)?;
                            if !metadata.is_file() || metadata.file_type().is_symlink() {
                                return Err(BootstrapBundlePackageError::NonRegularFile);
                            }
                            let mut budget = PackageBudget::new(
                                u64::try_from(segment.bytes().len())
                                    .map_err(|_| BootstrapBundlePackageError::ByteOverflow)?,
                            );
                            let linked = read_file(
                                &self.root,
                                &target,
                                segment.bytes().len() as u64,
                                &mut budget,
                            )?;
                            if linked != segment.bytes() {
                                return Err(BootstrapBundlePackageError::ArtifactChanged);
                            }
                            // The source was synced before it became eligible for reuse.
                            // Publish the new manifest and ready marker last.
                            super::super::layout::sync_directory(
                                target
                                    .parent()
                                    .ok_or(BootstrapBundlePackageError::PathEscape)?,
                            )?;
                            return Ok(());
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            return Err(BootstrapBundlePackageError::PackageExists);
                        }
                        // Cross-device, unsupported and access-limited filesystems retain a
                        // complete independent copy through the usual durable write path.
                        Err(_) => {}
                    }
                }
            }
        }
        write_new_file(&self.root, &target, segment.bytes())
    }
}
