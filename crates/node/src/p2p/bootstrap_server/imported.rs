use super::*;
use tenrai_traidag::{SegmentDescriptor, SnapshotSegment, StateSnapshotManifest};
use tenrai_traidag_storage::LocalMaskedBootstrapBundlePackage;

pub(super) enum PackageSource {
    Export(Box<BootstrapBundlePackage>),
    Import(
        Box<LocalMaskedBootstrapBundlePackage>,
        Mutex<Option<(SegmentDescriptor, SnapshotSegment, Instant)>>,
    ),
}

impl PackageSource {
    pub(super) fn manifest(&self) -> &StateSnapshotManifest {
        match self {
            Self::Export(p) => p.manifest(),
            Self::Import(p, _) => p.manifest(),
        }
    }

    pub(super) fn manifest_commitment(&self) -> tenrai_primitives::Hash384 {
        self.manifest().commitment()
    }

    pub(super) fn manifest_bytes(&self) -> &[u8] {
        match self {
            Self::Export(p) => p.manifest_bytes(),
            Self::Import(p, _) => p.manifest_bytes(),
        }
    }

    pub(super) fn continuation_bytes(&self) -> &tenrai_traidag_storage::ContinuationBlob {
        match self {
            Self::Export(p) => p.continuation_bytes(),
            Self::Import(p, _) => p.continuation_bytes(),
        }
    }

    pub(super) fn total_bytes(&self) -> u64 {
        match self {
            Self::Export(p) => p.total_bytes(),
            Self::Import(p, _) => p.total_bytes(),
        }
    }

    // Only the checked plaintext of one segment can be cached. Local mask frames stay on disk.
    pub(super) fn imported_chunk(
        &self,
        request: BootstrapArtifactRequest,
        descriptor: SegmentDescriptor,
        offset: usize,
        length: usize,
    ) -> Result<BootstrapArtifactChunk, bool> {
        let Self::Import(package, cache) = self else {
            return Err(true);
        };
        let mut held = cache.lock().map_err(|_| true)?;
        if !held.as_ref().is_some_and(|(known, _, at)| {
            *known == descriptor && at.elapsed() < Duration::from_secs(60)
        }) {
            *held = None;
            let segment = package.load_segment(descriptor).map_err(|_| true)?;
            *held = Some((descriptor, segment, Instant::now()));
        }
        let (_, segment, _) = held.as_ref().ok_or(true)?;
        let chunk =
            BootstrapPackageResponder::range(segment.bytes(), offset, length).map_err(|_| false)?;
        BootstrapArtifactChunk::new(request, chunk).map_err(|_| false)
    }
}

impl BootstrapPackageResponder {
    pub(crate) fn refresh_after_publish(&self) -> bool {
        self.refresh_after_publish
    }

    pub(crate) fn include_import(
        &mut self,
        chain: &ChainStore,
        trusted: &[TrustedFinalizedCheckpoint],
        limits: BootstrapBundlePackageLimits,
    ) -> std::io::Result<()> {
        use std::io::Error;
        let Some(head) = chain.recovery_snapshot_anchor() else {
            return Ok(());
        };
        let store = chain.store();
        let Some(continuation) = store.imported_continuation().map_err(Error::other)? else {
            return chain.clean_retired_import();
        };
        let Some(marker) = store.recovered_snapshot_marker().map_err(Error::other)? else {
            return Ok(());
        };
        let manifest = marker.manifest_commitment();
        if !store
            .retention_package_installed(head.height(), manifest)
            .map_err(Error::other)?
        {
            return Ok(());
        }
        if let Some(newer) = self.packages.iter().max_by_key(|p| p.target.height())
            && newer.target.height() > head.height()
            && let PackageSource::Export(export) = &newer.package
        {
            let replacement = (
                newer.target.height(),
                export.manifest_commitment(),
                export.continuation().commitment(),
            );
            if store
                .retire_imported_package(replacement)
                .map_err(Error::other)?
            {
                return chain.clean_retired_import();
            }
            self.refresh_after_publish = !store
                .retained_transfer_packages()
                .map_err(Error::other)?
                .contains(&head.height());
        }
        let Some(checkpoint) = trusted.iter().copied().find(|c| c.head() == head) else {
            return Ok(());
        };
        if self.targets().any(|t| t == head)
            || self.packages.len() >= MAX_BOOTSTRAP_PACKAGES
            || store
                .retention_provider_rejected(head.height(), manifest)
                .map_err(Error::other)?
        {
            return Ok(());
        }
        if head.height() < chain.sync_history_anchor_floor().map_err(Error::other)? {
            return Ok(());
        }
        store
            .finalized_state_at(
                chain.genesis(),
                chain.rules(),
                tenrai_traidag_storage::FinalizedStateLocator::new(
                    head.height(),
                    head.cut_id(),
                    head.state_root(),
                ),
            )
            .map_err(Error::other)?;
        let package = chain.open_imported_package(limits).map_err(Error::other)?;
        if package.manifest().commitment() != manifest
            || package.continuation().commitment() != continuation
        {
            return Err(Error::other(
                "imported package does not match the verified snapshot",
            ));
        }
        tenrai_traidag::require_snapshot_target(checkpoint, package.manifest())
            .map_err(Error::other)?;
        self.insert_verified_package_parts(
            PackageSource::Import(Box::new(package), Mutex::default()),
            chain.genesis(),
            checkpoint,
            head,
        )
        .map_err(Error::other)
    }
}
