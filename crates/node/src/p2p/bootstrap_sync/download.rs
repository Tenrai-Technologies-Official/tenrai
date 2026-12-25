use super::super::bootstrap_wire::continuation_hash;
use super::*;
use sha2::Digest;
use tenrai_traidag_storage::{ContinuationBlob, ContinuationDownload};

struct ContinuationSink {
    data: ContinuationDownload,
    hash: sha2::Sha384,
}
impl std::io::Write for ContinuationSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.data.append(bytes)?;
        self.hash.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

use std::time::Instant;
use tenrai_traidag_storage::{JobProgress, PROGRESS_EVERY};

impl PeerBootstrapController {
    pub(crate) fn new(target: PeerBootstrapTarget) -> Self {
        Self { target }
    }

    /// Availability selects fallback candidates only; it grants no snapshot trust. A bridge walk
    /// asks this at every epoch end, most of which nobody holds a package for any more. Each peer
    /// is therefore asked once; the download asks busy and unreachable peers again.
    pub(crate) async fn offering_peers<T: BootstrapTransport>(
        &self,
        transport: &T,
        peers: &[PeerId],
    ) -> Result<Vec<PeerId>, PeerBootstrapError> {
        let request = self.offer_request()?;
        let mut replies = normalized_peers(peers)?
            .into_iter()
            .map(|peer| async move {
                let response = transport
                    .request(peer, BootstrapRequest::Offer(request))
                    .await;
                (peer, response)
            })
            .collect::<FuturesUnordered<_>>();
        let mut offered = Vec::new();
        let mut grace_end = None;
        loop {
            let reply = match grace_end {
                Some(end) => match tokio::time::timeout_at(end, replies.next()).await {
                    Ok(reply) => reply,
                    Err(_) => break,
                },
                None => replies.next().await,
            };
            let Some((peer, response)) = reply else {
                break;
            };
            if !matches!(response, Err(BootstrapTransportError::Unavailable)) {
                grace_end.get_or_insert_with(|| tokio::time::Instant::now() + OFFER_PROBE_GRACE);
            }
            if let Ok(BootstrapResponse::Offer(offer)) = response
                && self.accepts_offer(&offer, request)
            {
                offered.push(peer);
            }
        }
        Ok(offered)
    }

    fn accepts_offer(&self, offer: &BootstrapOffer, request: BootstrapOfferRequest) -> bool {
        offer.require_request(request).is_ok()
            && offer.total_bytes() <= self.target.package_limits.maximum_total_bytes()
    }

    /// Resumes one manifest-bound package in a single local staging slot.
    #[cfg(test)]
    pub(crate) async fn download_resumable<T: BootstrapTransport>(
        &self,
        transport: &T,
        peers: &[PeerId],
        data_dir: impl AsRef<Path>,
    ) -> Result<PeerBootstrapRecovery, PeerBootstrapError> {
        let mut admission = AllowBootstrapSegmentWrites;
        self.download_resumable_with_segment_admission(transport, peers, data_dir, &mut admission)
            .await
    }

    /// Resumes one manifest-bound package with a durable-write admission gate.
    pub(crate) async fn download_resumable_with_segment_admission<T, A>(
        &self,
        transport: &T,
        peers: &[PeerId],
        data_dir: impl AsRef<Path>,
        admission: &mut A,
    ) -> Result<PeerBootstrapRecovery, PeerBootstrapError>
    where
        T: BootstrapTransport,
        A: BootstrapSegmentAdmission,
    {
        let peers = normalized_peers(peers)?;
        let request = self.offer_request()?;
        let candidates = self.collect_offers(transport, &peers, request).await;
        if candidates.is_empty() {
            return Err(PeerBootstrapError::NoOffer);
        }

        let data_dir = data_dir.as_ref();
        let mask_key = load_or_create_persistence_mask_key(data_dir)
            .map_err(|source| PeerBootstrapError::PersistenceMask { source })?
            .copy_bytes();
        let checkpoint_id = bootstrap_checkpoint_id(self.target.checkpoint);
        let mut last_error = None;
        for candidate in candidates {
            let binding = BootstrapResumeBinding::new(checkpoint_id, candidate.offer.package_id())?;
            let stage = BootstrapResumeStage::prepare(data_dir, binding)?;
            match self
                .download_local_masked_candidate(
                    transport,
                    &candidate,
                    stage.root(),
                    mask_key,
                    admission,
                )
                .await
            {
                Ok(recovery) => return Ok(recovery),
                Err(error @ (PeerBootstrapError::Admission(_) | PeerBootstrapError::Room(_))) => {
                    return Err(error);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(PeerBootstrapError::NoOffer))
    }

    pub(super) fn offer_request(&self) -> Result<BootstrapOfferRequest, PeerBootstrapError> {
        let descriptor = self.target.genesis.descriptor();
        Ok(BootstrapOfferRequest::new(
            descriptor.chain_id(),
            descriptor.genesis_id(),
            bootstrap_checkpoint_id(self.target.checkpoint),
        )?)
    }

    async fn collect_offers<T: BootstrapTransport>(
        &self,
        transport: &T,
        peers: &[PeerId],
        request: BootstrapOfferRequest,
    ) -> Vec<OfferedPackage> {
        let mut candidates = Vec::<OfferedPackage>::new();
        let mut pending = peers.to_vec();
        let mut deferred_busy = Vec::new();
        let mut delays = BUSY_RETRY_DELAYS.into_iter();
        loop {
            let (mut busy, mut unreached) = (Vec::new(), Vec::new());
            for (peer, response) in request_offers(transport, &pending, request).await {
                match response {
                    Ok(BootstrapResponse::Offer(offer)) if self.accepts_offer(&offer, request) => {
                        if let Some(existing) = candidates
                            .iter_mut()
                            .find(|candidate| candidate.offer.package_id() == offer.package_id())
                        {
                            existing.peers.push(peer);
                        } else {
                            candidates.push(OfferedPackage {
                                offer,
                                peers: vec![peer],
                                busy_peers: Vec::new(),
                            });
                        }
                    }
                    Err(BootstrapTransportError::Busy) => busy.push(peer),
                    Err(BootstrapTransportError::Unavailable) => unreached.push(peer),
                    Ok(_) | Err(_) => {}
                }
            }
            if !candidates.is_empty() {
                deferred_busy = busy;
                break;
            }
            // When no source is available, retry peers that may be restarting.
            if busy.is_empty() && unreached.is_empty() {
                break;
            }
            let Some(delay) = delays.next() else {
                break;
            };
            busy.extend(unreached);
            tokio::time::sleep(delay.max(transport.ready_in(&busy))).await;
            pending = busy;
        }
        for candidate in &mut candidates {
            candidate.busy_peers = deferred_busy.clone();
        }
        candidates
    }

    /// The resumable peer path retains only masked local cache files.
    async fn download_local_masked_candidate<T, A>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        staging_root: &Path,
        mask_key: [u8; 32],
        admission: &mut A,
    ) -> Result<PeerBootstrapRecovery, PeerBootstrapError>
    where
        T: BootstrapTransport,
        A: BootstrapSegmentAdmission,
    {
        let mut providers = ArtifactProviders::from_offer(candidate);
        self.probe_busy_providers(transport, candidate, &mut providers)
            .await?;
        let length = candidate.offer.continuation().encoded_bytes();
        if length > self.core_limit(BootstrapArtifact::Continuation)? {
            return Err(PeerBootstrapError::ArtifactLimit {
                artifact: BootstrapArtifact::Continuation,
            });
        }
        if length > ContinuationBlob::MEMORY_LIMIT {
            admission.admit_continuation(ContinuationDownload::staging_bytes(length)?)?;
        }
        let metadata = self
            .download_metadata(
                transport,
                candidate,
                &mut providers,
                staging_root
                    .parent()
                    .ok_or(BootstrapBundlePackageError::PathEscape)?,
            )
            .await?;
        if length > ContinuationBlob::MEMORY_LIMIT {
            admission.admit_continuation(ContinuationDownload::staged_bytes(length)?)?;
        }
        let stage = LocalMaskedBootstrapBundlePackageStaging::resume_or_begin_verified(
            staging_root,
            mask_key,
            self.target.genesis.descriptor(),
            self.target.rules,
            self.target.package_limits,
            self.target.checkpoint,
            metadata,
            &mut |descriptor| {
                admission
                    .admit_segment(descriptor)
                    .map_err(std::io::Error::other)
            },
        )?;
        let mut staging = match stage {
            LocalMaskedBootstrapBundlePackageStagingOpen::Incomplete(staging) => staging,
            LocalMaskedBootstrapBundlePackageStagingOpen::Complete(package) => {
                for descriptor in package.manifest().segments() {
                    admission.verified_segment(*descriptor);
                }
                return self.complete_candidate(candidate, package);
            }
        };
        let mut descriptors = staging.manifest().segments().to_vec();
        // Stable recovery prefixes survive a target refresh; mutable state is fetched last.
        descriptors.sort_by_key(|descriptor| {
            let stable = matches!(
                descriptor.namespace(),
                tenrai_traidag::SnapshotNamespace::PrivateRecordLog
                    | tenrai_traidag::SnapshotNamespace::PrivateNoteLog
                    | tenrai_traidag::SnapshotNamespace::PrivateSpendLog
            );
            (
                !stable,
                descriptor.namespace().as_byte(),
                descriptor.index(),
            )
        });
        let height = staging.manifest().anchor_height();
        let bytes_of = |descriptor: &SegmentDescriptor| u64::from(descriptor.encoded_bytes());
        let left = descriptors
            .iter()
            .filter(|descriptor| staging.expects_segment(**descriptor))
            .count();
        let total: u64 = descriptors.iter().map(bytes_of).sum();
        let present: u64 = descriptors
            .iter()
            .filter(|descriptor| !staging.expects_segment(**descriptor))
            .map(bytes_of)
            .sum();
        admission.admit_package(total, present)?;
        let mut progress = JobProgress::new(total, present, PROGRESS_EVERY);
        let peers = match candidate.peers.len() {
            1 => "1 peer".to_owned(),
            peers => format!("{peers} peers"),
        };
        if left == descriptors.len() {
            tracing::info!(
                "downloading the snapshot package of cut {height}: {} in {left} segments from {peers}",
                progress.size()
            );
        } else {
            tracing::info!(
                "downloading the snapshot package of cut {height}: {} already here, {left} segments to go from {peers}",
                progress.there_before()
            );
        }
        let mut progress_bytes = 0_u64;
        for descriptor in descriptors {
            if !staging.expects_segment(descriptor) {
                admission.verified_segment(descriptor);
                continue;
            }
            let started = Instant::now();
            // An error keeps the authenticated incomplete cache for a later retry.
            self.stage_segment(
                transport,
                candidate,
                &mut providers,
                &mut staging,
                descriptor,
                admission,
            )
            .await?;
            progress.add(bytes_of(&descriptor));
            tracing::debug!(
                namespace = ?descriptor.namespace(),
                index = descriptor.index(),
                bytes = descriptor.encoded_bytes(),
                millis = started.elapsed().as_millis(),
                "fetched a snapshot package segment"
            );
            if progress.due() {
                tracing::info!(
                    "downloading the snapshot package of cut {height}: {}",
                    progress.line()
                );
            }
            progress_bytes = progress_bytes.saturating_add(u64::from(descriptor.encoded_bytes()));
            if progress_bytes >= 16 * 1024 * 1024 {
                BootstrapResumeStage::refresh_progress_binding(
                    staging_root
                        .parent()
                        .ok_or(BootstrapResumeError::Malformed)?,
                    BootstrapResumeBinding::new(
                        bootstrap_checkpoint_id(self.target.checkpoint),
                        candidate.offer.package_id(),
                    )?,
                )?;
                progress_bytes = 0;
            }
        }
        let package = staging.finish()?;
        tracing::info!(
            "downloaded the snapshot package of cut {height}: {}",
            progress.finished()
        );
        self.complete_candidate(candidate, package)
    }

    fn complete_candidate(
        &self,
        candidate: &OfferedPackage,
        package: LocalMaskedBootstrapBundlePackage,
    ) -> Result<PeerBootstrapRecovery, PeerBootstrapError> {
        if package.total_bytes() != candidate.offer.total_bytes() {
            package
                .discard()
                .map_err(PeerBootstrapError::LocalPackage)?;
            return Err(PeerBootstrapError::PackageTotal);
        }
        Ok(PeerBootstrapRecovery {
            package,
            rules: self.target.rules,
            genesis: self.target.genesis.clone(),
            checkpoint: self.target.checkpoint,
            verified_anchor: self.target.verified_anchor,
            committees: self.target.committees.clone(),
            semantic_limits: self.target.semantic_limits,
            walked: None,
            source_peers: candidate.peers.clone(),
        })
    }

    async fn download_metadata<T: BootstrapTransport>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        providers: &mut ArtifactProviders,
        scratch: &Path,
    ) -> Result<BootstrapBundlePackageMetadata, PeerBootstrapError> {
        let total = candidate
            .offer
            .manifest()
            .encoded_bytes()
            .checked_add(ContinuationBlob::memory_budget(
                candidate.offer.continuation().encoded_bytes(),
            ))
            .ok_or(BootstrapBundlePackageError::ByteOverflow)?;
        let admission = tenrai_traidag_storage::BootstrapMetadataReservation::try_reserve(total)
            .map_err(BootstrapBundlePackageError::from)?;
        let manifest = self
            .download_core(
                transport,
                candidate,
                providers,
                BootstrapArtifact::Manifest,
                candidate.offer.manifest(),
            )
            .await?;
        self.require_advertised_manifest(&manifest)?;
        let descriptor = candidate.offer.continuation();
        let artifact = BootstrapArtifact::Continuation;
        let continuation = self
            .download_verified_artifact(
                transport,
                candidate,
                providers,
                WantedArtifact {
                    artifact,
                    descriptor,
                    local_limit: self.core_limit(artifact)?,
                },
                |expected| {
                    Ok(ContinuationSink {
                        data: ContinuationDownload::new(scratch, expected)?,
                        hash: continuation_hash(expected as u64),
                    })
                },
                |sink| {
                    if tenrai_primitives::Hash384(sink.hash.finalize().into())
                        != descriptor.commitment()
                    {
                        return Ok(None);
                    }
                    Ok(Some(
                        sink.data
                            .finish()
                            .map_err(BootstrapBundlePackageError::Io)?,
                    ))
                },
            )
            .await?;
        BootstrapBundlePackageMetadata::admitted(manifest, continuation, admission)
            .map_err(BootstrapBundlePackageError::from)
            .map_err(PeerBootstrapError::from)
    }

    /// A manifest for any state but the trusted head's is refused before a segment is fetched.
    fn require_advertised_manifest(&self, manifest_bytes: &[u8]) -> Result<(), PeerBootstrapError> {
        let manifest =
            StateSnapshotManifest::decode(manifest_bytes, self.target.genesis.descriptor())
                .map_err(BootstrapBundlePackageError::from)?;
        self.target.package_limits.require_manifest(&manifest)?;
        require_snapshot_target(self.target.checkpoint, &manifest)?;
        Ok(())
    }

    async fn download_core<T: BootstrapTransport>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        providers: &mut ArtifactProviders,
        artifact: BootstrapArtifact,
        descriptor: BootstrapArtifactDescriptor,
    ) -> Result<Vec<u8>, PeerBootstrapError> {
        self.download_verified_artifact(
            transport,
            candidate,
            providers,
            WantedArtifact {
                artifact,
                descriptor,
                local_limit: self.core_limit(artifact)?,
            },
            |n| Ok(Vec::with_capacity(n)),
            |bytes| {
                if bootstrap_artifact_commitment(artifact, &bytes)? == descriptor.commitment() {
                    Ok(Some(bytes))
                } else {
                    Ok(None)
                }
            },
        )
        .await
    }

    async fn stage_segment<T, A>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        providers: &mut ArtifactProviders,
        staging: &mut LocalMaskedBootstrapBundlePackageStaging,
        descriptor: SegmentDescriptor,
        admission: &mut A,
    ) -> Result<(), PeerBootstrapError>
    where
        T: BootstrapTransport,
        A: BootstrapSegmentAdmission,
    {
        if descriptor.encoded_bytes() == 0 {
            admission.admit_segment(descriptor)?;
            staging
                .write_segment(descriptor, Vec::new())
                .map_err(PeerBootstrapError::LocalStaging)?;
            admission.verified_segment(descriptor);
            return Ok(());
        }
        let artifact = BootstrapArtifact::Segment {
            namespace: descriptor.namespace(),
            index: descriptor.index(),
        };
        let wire_descriptor = BootstrapArtifactDescriptor::for_segment(descriptor)?;
        BootstrapArtifactRequest::new(candidate.offer.package_id(), artifact, wire_descriptor, 0)?
            .require_segment(descriptor)?;
        let bytes = self
            .download_verified_artifact(
                transport,
                candidate,
                providers,
                WantedArtifact {
                    artifact,
                    descriptor: wire_descriptor,
                    local_limit: self.segment_limit(),
                },
                |n| Ok(Vec::with_capacity(n)),
                |bytes| {
                    let Ok(segment) =
                        SnapshotSegment::new(descriptor.namespace(), descriptor.index(), bytes)
                    else {
                        return Ok(None);
                    };
                    if segment.require_descriptor(descriptor).is_err() {
                        return Ok(None);
                    }
                    Ok(Some(segment.into_bytes()))
                },
            )
            .await?;
        admission.admit_segment(descriptor)?;
        staging
            .write_segment(descriptor, bytes)
            .map_err(PeerBootstrapError::LocalStaging)?;
        admission.verified_segment(descriptor);
        Ok(())
    }

    async fn download_verified_artifact<T, F, B: std::io::Write, R>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        providers: &mut ArtifactProviders,
        wanted: WantedArtifact,
        start: impl Fn(usize) -> std::io::Result<B>,
        mut verify: F,
    ) -> Result<R, PeerBootstrapError>
    where
        T: BootstrapTransport,
        F: FnMut(B) -> Result<Option<R>, PeerBootstrapError>,
    {
        let WantedArtifact {
            artifact,
            descriptor,
            local_limit,
        } = wanted;
        if descriptor.encoded_bytes() > local_limit {
            return Err(PeerBootstrapError::ArtifactLimit { artifact });
        }
        let expected = usize::try_from(descriptor.encoded_bytes())
            .map_err(|_| PeerBootstrapError::ArtifactLimit { artifact })?;
        let mut attempts = 0;
        loop {
            while attempts < MAX_ARTIFACT_PROVIDER_ATTEMPTS {
                let mut bytes = start(expected).map_err(BootstrapBundlePackageError::Io)?;
                match self
                    .download_artifact_from_provider(
                        transport, candidate, providers, artifact, descriptor, &mut bytes,
                    )
                    .await
                {
                    Ok(()) => (),
                    Err(error @ PeerBootstrapError::ArtifactUnavailable { .. }) => {
                        if self
                            .retry_busy_providers(transport, candidate, providers)
                            .await?
                        {
                            attempts = 0;
                            continue;
                        }
                        return Err(error);
                    }
                    Err(error) => return Err(error),
                };
                if let Some(bytes) = verify(bytes)? {
                    return Ok(bytes);
                }
                if providers.parallel {
                    providers.parallel = false;
                    continue;
                }
                providers.ready.rotate_left(1);
                attempts += 1;
            }
            if self
                .retry_busy_providers(transport, candidate, providers)
                .await?
            {
                attempts = 0;
                continue;
            }
            return Err(PeerBootstrapError::ArtifactCommitment { artifact });
        }
    }

    /// A provider serves one request of a peer at a time, so in parallel the chunks go out to all
    /// ready providers at once, each chunk starting with its own provider and falling back to the
    /// others; one at a time every chunk starts with the first. The wire fixes each chunk's length
    /// by its offset, and the chunks join in offset order.
    async fn download_artifact_from_provider<T: BootstrapTransport>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        providers: &ArtifactProviders,
        artifact: BootstrapArtifact,
        descriptor: BootstrapArtifactDescriptor,
        sink: &mut impl std::io::Write,
    ) -> Result<(), PeerBootstrapError> {
        let lanes = if providers.parallel {
            providers.ready.len().max(1)
        } else {
            1
        };
        // Keep round-robin chunk assignment continuous across segment boundaries.
        let first = match artifact {
            BootstrapArtifact::Segment { index, .. } => index as usize * SEGMENT_CHUNKS,
            BootstrapArtifact::Manifest | BootstrapArtifact::Continuation => 0,
        };
        let mut chunks = stream::iter(
            (0..descriptor.encoded_bytes())
                .step_by(MAX_BOOTSTRAP_CHUNK_BYTES)
                .enumerate(),
        )
        .map(|(index, offset)| {
            let mut order = providers.ready.clone();
            order.rotate_left((first + index) % lanes);
            async move {
                let request = BootstrapArtifactRequest::new(
                    candidate.offer.package_id(),
                    artifact,
                    descriptor,
                    offset,
                )?;
                self.download_chunk(transport, &order, request).await
            }
        })
        .buffered(lanes);
        let mut left = descriptor.encoded_bytes();
        while let Some(chunk) = chunks.next().await {
            let bytes = chunk?;
            left = left
                .checked_sub(bytes.len() as u64)
                .ok_or(PeerBootstrapError::ArtifactCommitment { artifact })?;
            sink.write_all(&bytes)
                .map_err(BootstrapBundlePackageError::Io)?;
        }
        if left != 0 {
            return Err(PeerBootstrapError::ArtifactCommitment { artifact });
        }
        Ok(())
    }

    async fn probe_busy_providers<T: BootstrapTransport>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        providers: &mut ArtifactProviders,
    ) -> Result<bool, PeerBootstrapError> {
        let request = self.offer_request()?;
        let pending = std::mem::take(&mut providers.deferred_busy);
        let mut still_busy = Vec::new();
        let mut added = false;
        for peer in pending {
            match transport
                .request(peer, BootstrapRequest::Offer(request))
                .await
            {
                Ok(BootstrapResponse::Offer(offer))
                    if offer.require_request(request).is_ok() && offer == candidate.offer =>
                {
                    added |= providers.add_ready(peer);
                }
                Err(BootstrapTransportError::Busy) => still_busy.push(peer),
                Ok(_) | Err(_) => {}
            }
        }
        providers.deferred_busy = still_busy;
        Ok(added)
    }

    async fn retry_busy_providers<T: BootstrapTransport>(
        &self,
        transport: &T,
        candidate: &OfferedPackage,
        providers: &mut ArtifactProviders,
    ) -> Result<bool, PeerBootstrapError> {
        for delay in BUSY_RETRY_DELAYS {
            if providers.deferred_busy.is_empty() {
                return Ok(false);
            }
            tokio::time::sleep(delay).await;
            if self
                .probe_busy_providers(transport, candidate, providers)
                .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn download_chunk<T: BootstrapTransport>(
        &self,
        transport: &T,
        peers: &[PeerId],
        request: BootstrapArtifactRequest,
    ) -> Result<Vec<u8>, PeerBootstrapError> {
        let mut pending = peers.to_vec();
        let mut delays = CHUNK_BUSY_RETRY_DELAYS.into_iter();
        loop {
            let mut again = Vec::new();
            for peer in pending {
                match transport
                    .request(peer, BootstrapRequest::Artifact(request))
                    .await
                {
                    Ok(BootstrapResponse::Artifact(chunk))
                        if chunk.require_request(request).is_ok() =>
                    {
                        return Ok(chunk.bytes().to_vec());
                    }
                    Err(
                        BootstrapTransportError::Busy
                        | BootstrapTransportError::Unavailable
                        | BootstrapTransportError::NotHeld,
                    ) => {
                        again.push(peer);
                    }
                    Ok(_) | Err(BootstrapTransportError::Rejected) => {}
                }
            }
            if again.is_empty() {
                break;
            }
            let Some(delay) = delays.next() else {
                break;
            };
            tokio::time::sleep(delay).await;
            pending = again;
        }
        Err(PeerBootstrapError::ArtifactUnavailable {
            artifact: request.artifact(),
        })
    }

    fn core_limit(&self, artifact: BootstrapArtifact) -> Result<u64, PeerBootstrapError> {
        Ok(match artifact {
            BootstrapArtifact::Manifest => self
                .target
                .package_limits
                .maximum_total_bytes()
                .min(tenrai_traidag::MAX_STATE_SNAPSHOT_MANIFEST_BYTES as u64),
            BootstrapArtifact::Continuation => {
                self.target.package_limits.maximum_total_bytes().min(
                    self.target
                        .package_limits
                        .continuation()
                        .maximum_encoded_bytes(),
                )
            }
            BootstrapArtifact::Segment { .. } => self.segment_limit(),
        })
    }

    fn segment_limit(&self) -> u64 {
        self.target
            .package_limits
            .maximum_total_bytes()
            .min(
                self.target
                    .package_limits
                    .snapshot()
                    .maximum_encoded_bytes(),
            )
            .min(u64::from(tenrai_traidag::MAX_SNAPSHOT_SEGMENT_BYTES))
    }
}

/// Queries a bounded peer set concurrently, then restores configured peer order.
async fn request_offers<T: BootstrapTransport>(
    transport: &T,
    peers: &[PeerId],
    request: BootstrapOfferRequest,
) -> Vec<(PeerId, Result<BootstrapResponse, BootstrapTransportError>)> {
    let mut replies = stream::iter(peers.iter().copied().enumerate())
        .map(|(position, peer)| async move {
            let response = transport
                .request(peer, BootstrapRequest::Offer(request))
                .await;
            (position, peer, response)
        })
        .buffer_unordered(MAX_CONCURRENT_OFFER_REQUESTS)
        .collect::<Vec<_>>()
        .await;
    replies.sort_unstable_by_key(|(position, _, _)| *position);
    replies
        .into_iter()
        .map(|(_, peer, response)| (peer, response))
        .collect()
}

pub(super) fn normalized_peers(peers: &[PeerId]) -> Result<Vec<PeerId>, PeerBootstrapError> {
    let mut normalized = Vec::with_capacity(peers.len());
    for peer in peers {
        if !normalized.contains(peer) {
            normalized.push(*peer);
        }
    }
    if normalized.is_empty() {
        return Err(PeerBootstrapError::NoPeers);
    }
    if normalized.len() > MAX_BOOTSTRAP_PEERS {
        return Err(PeerBootstrapError::PeerLimit);
    }
    Ok(normalized)
}
