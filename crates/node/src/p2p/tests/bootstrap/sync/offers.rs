use super::*;

#[tokio::test]
async fn availability_probes_keep_only_peers_offering_this_verified_target() {
    let fixture = fixture("offered-target-probe");
    let peers = ordered_peers();
    let missing = PeerId::random();
    let transport = MockTransport {
        peers: BTreeMap::from([
            (peers[0], serving(&fixture.served, false)),
            (peers[1], serving(&fixture.served, false)),
        ]),
    };
    let offered = controller(&fixture)
        .offering_peers(&transport, &[peers[0], missing, peers[1]])
        .await
        .unwrap();
    assert_eq!(offered.len(), 2);
    assert!(offered.contains(&peers[0]));
    assert!(offered.contains(&peers[1]));
    assert!(!offered.contains(&missing));
}

/// At an old epoch end one peer holds no package any more, one is out of reach and one never
/// answers. The bridge walk asks at every such end and goes on.
struct NoOfferTransport {
    holds_none: PeerId,
    silent: PeerId,
    asked: Mutex<Vec<PeerId>>,
}

impl BootstrapTransport for NoOfferTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        _: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        self.asked.lock().unwrap().push(peer);
        Box::pin(async move {
            if peer == self.silent {
                return std::future::pending().await;
            }
            Err(if peer == self.holds_none {
                BootstrapTransportError::NotHeld
            } else {
                BootstrapTransportError::Unavailable
            })
        })
    }
}

#[tokio::test(start_paused = true)]
async fn availability_probes_ask_each_peer_once_and_wait_for_no_silent_one() {
    let fixture = fixture("offered-target-probe-once");
    let [holds_none, silent] = ordered_peers();
    let peers = [holds_none, PeerId::random(), silent];
    let transport = NoOfferTransport {
        holds_none,
        silent,
        asked: Mutex::default(),
    };
    let started = tokio::time::Instant::now();
    let offered = controller(&fixture)
        .offering_peers(&transport, &peers)
        .await
        .unwrap();
    assert!(offered.is_empty());
    assert_eq!(*transport.asked.lock().unwrap(), peers);
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// The development genesis with as many outputs as a genesis may hold.
fn crowded_manifest() -> GenesisManifest {
    let mut document: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../../../../config/development.traidag.json"
    ))
    .unwrap();
    let allocations = document["allocations"].as_array_mut().unwrap();
    let added = MAX_GENESIS_ALLOCATIONS - allocations.len();
    let treasury = allocations
        .iter()
        .enumerate()
        .max_by_key(|(_, entry)| entry["amount"].as_u64())
        .map(|(index, _)| index)
        .unwrap();
    let amount = allocations[treasury]["amount"].as_u64().unwrap();
    allocations[treasury]["amount"] = (amount - added as u64 * 1_000).into();
    for index in 0..added {
        let mut commitment = [0x5a_u8; 40];
        commitment[..8].copy_from_slice(&(index as u64).to_be_bytes());
        let address = Address::new(SpendLock::key_mldsa65(commitment).unwrap())
            .to_text(AddressNetwork::Development);
        allocations.push(serde_json::json!({ "address": address, "amount": 1_000 }));
    }
    GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap()
}

fn offer_for_artifacts(
    fixture: &Fixture,
    artifacts: &BTreeMap<ArtifactKey, Vec<u8>>,
) -> BootstrapOffer {
    let request = BootstrapOfferRequest::new(
        fixture.genesis.descriptor().chain_id(),
        fixture.genesis.descriptor().genesis_id(),
        bootstrap_checkpoint_id(fixture.checkpoint),
    )
    .unwrap();
    BootstrapOffer::new(
        request,
        fixture.served.offer.total_bytes(),
        artifact_descriptor_for_bytes(
            BootstrapArtifact::Manifest,
            artifacts.get(&ArtifactKey::Manifest).unwrap(),
        )
        .unwrap(),
        artifact_descriptor_for_bytes(
            BootstrapArtifact::Continuation,
            artifacts.get(&ArtifactKey::Continuation).unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
}

/// The fixture's package with a state-node segment of several chunks behind the others. Its frames
/// hold no real nodes: it downloads, but never checks.
fn package_of_several_chunks(fixture: &Fixture) -> ServedPackage {
    let descriptor = fixture.genesis.descriptor();
    let manifest = StateSnapshotManifest::decode(
        fixture
            .served
            .artifacts
            .get(&ArtifactKey::Manifest)
            .unwrap(),
        descriptor,
    )
    .unwrap();
    let frames = (1..=6_u8)
        .map(|marker| {
            SnapshotFrame::new(
                SnapshotFrameKind::StateNode,
                Hash384([marker; 48]),
                vec![marker; MAX_SNAPSHOT_FRAME_VALUE_BYTES],
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let bytes = encode_snapshot_frames(&frames).unwrap();
    assert!(bytes.len() > MAX_BOOTSTRAP_CHUNK_BYTES);
    let namespace = SnapshotNamespace::StateNodes;
    let index = manifest
        .segments()
        .iter()
        .filter(|segment| segment.namespace() == namespace)
        .count() as u32;
    let segment = SnapshotSegment::new(namespace, index, bytes.clone()).unwrap();
    let added = SegmentDescriptor::new(
        namespace,
        index,
        namespace.state_root(manifest.state()),
        segment.commitment(),
        u32::try_from(bytes.len()).unwrap(),
    )
    .unwrap();
    let mut segments = manifest.segments().to_vec();
    let place = segments
        .iter()
        .position(|segment| segment.namespace() > namespace)
        .unwrap_or(segments.len());
    segments.insert(place, added);
    let longer = StateSnapshotManifest::new(
        descriptor,
        manifest.anchor_cut_id(),
        manifest.state(),
        segments,
    )
    .unwrap();
    let mut package = package_with_manifest(fixture, longer);
    package.artifacts.insert(
        ArtifactKey::Segment(namespace.as_byte(), index),
        bytes.clone(),
    );
    let request = BootstrapOfferRequest::new(
        descriptor.chain_id(),
        descriptor.genesis_id(),
        bootstrap_checkpoint_id(fixture.checkpoint),
    )
    .unwrap();
    package.offer = BootstrapOffer::new(
        request,
        package.offer.total_bytes() + u64::try_from(bytes.len()).unwrap(),
        package.offer.manifest(),
        package.offer.continuation(),
    )
    .unwrap();
    package
}

/// A package whose continuation was changed after the fact: it downloads, but never checks.
pub(super) fn invalid_continuation_package(fixture: &Fixture, marker: u8) -> ServedPackage {
    let mut package = fixture.served.clone();
    let byte = package
        .artifacts
        .get_mut(&ArtifactKey::Continuation)
        .unwrap()
        .last_mut()
        .unwrap();
    *byte ^= marker;
    package.offer = offer_for_artifacts(fixture, &package.artifacts);
    package
}

fn package_with_manifest(fixture: &Fixture, manifest: StateSnapshotManifest) -> ServedPackage {
    let mut package = fixture.served.clone();
    let previous = package
        .artifacts
        .insert(ArtifactKey::Manifest, manifest.encode())
        .unwrap();
    let request = BootstrapOfferRequest::new(
        fixture.genesis.descriptor().chain_id(),
        fixture.genesis.descriptor().genesis_id(),
        bootstrap_checkpoint_id(fixture.checkpoint),
    )
    .unwrap();
    let total = fixture
        .served
        .offer
        .total_bytes()
        .checked_sub(u64::try_from(previous.len()).unwrap())
        .unwrap()
        .checked_add(
            u64::try_from(package.artifacts.get(&ArtifactKey::Manifest).unwrap().len()).unwrap(),
        )
        .unwrap();
    package.offer = BootstrapOffer::new(
        request,
        total,
        artifact_descriptor_for_bytes(
            BootstrapArtifact::Manifest,
            package.artifacts.get(&ArtifactKey::Manifest).unwrap(),
        )
        .unwrap(),
        fixture.served.offer.continuation(),
    )
    .unwrap();
    package
}

fn manifest_with_segment_count(
    fixture: &Fixture,
    count: usize,
    encoded_bytes: u32,
) -> StateSnapshotManifest {
    let existing = StateSnapshotManifest::decode(
        fixture
            .served
            .artifacts
            .get(&ArtifactKey::Manifest)
            .unwrap(),
        fixture.genesis.descriptor(),
    )
    .unwrap();
    let fixed_namespaces = SnapshotNamespace::ALL.len() - 1;
    assert!(count > fixed_namespaces);
    let utxo_segments = count - fixed_namespaces;
    let state = existing.state();
    let descriptors = SnapshotNamespace::ALL
        .into_iter()
        .flat_map(|namespace| {
            let count = if namespace == SnapshotNamespace::Utxo {
                utxo_segments
            } else {
                1
            };
            (0..u32::try_from(count).unwrap()).map(move |index| {
                SegmentDescriptor::new(
                    namespace,
                    index,
                    namespace.state_root(state),
                    Hash384([0xA5; 48]),
                    encoded_bytes,
                )
                .unwrap()
            })
        })
        .collect();
    StateSnapshotManifest::new(
        fixture.genesis.descriptor(),
        existing.anchor_cut_id(),
        existing.state(),
        descriptors,
    )
    .unwrap()
}

pub(super) fn serving(package: &ServedPackage, corrupt_segments: bool) -> ServedPeer {
    ServedPeer {
        package: package.clone(),
        unavailable_artifacts: false,
        corrupt_segments,
        poison_finish_root: None,
    }
}

#[tokio::test]
async fn the_chunks_of_an_artifact_come_from_every_provider_at_once() {
    let fixture = fixture_from("parallel-chunks", crowded_manifest());
    let package = package_of_several_chunks(&fixture);
    let peers = ordered_peers();
    let transport = ArtifactOrderTransport {
        inner: MockTransport {
            peers: BTreeMap::from([
                (peers[0], serving(&package, false)),
                (peers[1], serving(&package, false)),
            ]),
        },
        artifact_requests: Mutex::new(Vec::new()),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-parallel-chunks-data");
    let stage = bootstrap_stage(&data_dir);

    let recovery = controller(&fixture)
        .download_resumable(&transport, &peers, &data_dir)
        .await
        .unwrap();
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    let requests = transport.artifact_requests.lock().unwrap().clone();
    assert!(
        peers.iter().all(|peer| requests.contains(peer)),
        "both providers sent chunks although the first never failed"
    );
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn a_provider_that_corrupts_its_chunks_leaves_each_artifact_to_one_provider() {
    let fixture = fixture_from("parallel-corrupt", crowded_manifest());
    let package = package_of_several_chunks(&fixture);
    let peers = ordered_peers();
    let transport = MockTransport {
        peers: BTreeMap::from([
            (peers[0], serving(&package, true)),
            (peers[1], serving(&package, false)),
        ]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-parallel-corrupt-data");
    let stage = bootstrap_stage(&data_dir);

    let recovery = controller(&fixture)
        .download_resumable(&transport, &peers, &data_dir)
        .await
        .unwrap();
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn a_semantically_invalid_package_leaves_no_recovery_slot() {
    let fixture = fixture("staged-rejection");
    let peer = PeerId::random();
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: invalid_continuation_package(&fixture, 0x03),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-staged-rejection-data");
    let stage = bootstrap_stage(&data_dir);
    let target = directory("bootstrap-sync-staged-rejection-target");
    let session =
        TraiDagChainStore::begin_session(&target, fixture.rules, fixture.genesis.clone()).unwrap();
    let recovery = controller(&fixture)
        .download_resumable(&transport, &[peer], &data_dir)
        .await
        .unwrap();

    assert!(
        recovery
            .stage_into_session(session, StorageConfig::pruned(3).unwrap())
            .is_err()
    );
    assert!(!stage.exists());

    let slots = target.join("traidag.slots");
    if slots.exists() {
        assert!(std::fs::read_dir(&slots).unwrap().next().is_none());
    }
    let chain = TraiDagChainStore::open_from_genesis(
        &target,
        fixture.rules,
        fixture.genesis.clone(),
        StorageConfig::default(),
    )
    .unwrap();
    drop(chain);
    let _ = std::fs::remove_dir_all(data_dir);
    let _ = std::fs::remove_dir_all(target);
}

#[tokio::test]
async fn a_completed_resumable_package_is_retained_for_staged_validation() {
    let fixture = fixture("resumable-deferral");
    let peer = PeerId::random();
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: invalid_continuation_package(&fixture, 0x02),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = directory("bootstrap-sync-resumable-deferral-data");
    std::fs::create_dir(&data_dir).unwrap();
    let stage = data_dir.join(".traidag-bootstrap-resume");

    let recovery = controller(&fixture)
        .download_resumable(&transport, &[peer], &data_dir)
        .await
        .unwrap();
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    assert!(stage.join(BOOTSTRAP_PACKAGE_READY_FILE).is_file());
    drop(recovery);

    let resumed = controller(&fixture)
        .download_resumable(&transport, &[peer], &data_dir)
        .await
        .unwrap();
    assert_eq!(resumed.package_root(), canonical_path(&stage));
    assert!(stage.join(BOOTSTRAP_PACKAGE_READY_FILE).is_file());
    drop(resumed);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn a_failed_local_finish_never_deletes_the_owned_cache() {
    let fixture = fixture("finish-fallback");
    let peer = PeerId::random();
    let data_dir = bootstrap_data_dir("bootstrap-sync-finish-fallback-data");
    let stage = bootstrap_stage(&data_dir);
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: fixture.served.clone(),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: Some(stage.clone()),
            },
        )]),
    };

    assert!(matches!(
        controller(&fixture)
            .download_resumable(&transport, &[peer], &data_dir)
            .await,
        Err(PeerBootstrapError::LocalStaging(_))
    ));
    assert!(stage.is_dir());
    assert!(stage.join(BOOTSTRAP_PACKAGE_READY_FILE).is_dir());
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn an_oversized_manifest_is_rejected_before_staging_or_segment_requests() {
    let fixture = fixture("manifest-segment-limit");
    let existing = StateSnapshotManifest::decode(
        fixture
            .served
            .artifacts
            .get(&ArtifactKey::Manifest)
            .unwrap(),
        fixture.genesis.descriptor(),
    )
    .unwrap();
    let package_limits = BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(
            existing.segments().len(),
            fixture.package_limits.snapshot().maximum_encoded_bytes(),
        )
        .unwrap(),
        fixture.package_limits.continuation(),
        fixture.package_limits.maximum_total_bytes(),
    )
    .unwrap();
    let peer = PeerId::random();
    let package = package_with_manifest(
        &fixture,
        manifest_with_segment_count(&fixture, existing.segments().len() + 1, 1),
    );
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package,
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-manifest-segment-limit-data");
    let stage = bootstrap_stage(&data_dir);

    assert!(matches!(
        controller_with_limits(&fixture, package_limits)
            .download_resumable(&transport, &[peer], &data_dir)
            .await,
        Err(PeerBootstrapError::Package(
            BootstrapBundlePackageError::SegmentLimit
        ))
    ));
    assert!(!stage.exists());
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn an_oversized_zero_byte_manifest_is_rejected_before_staging() {
    let fixture = fixture("manifest-zero-segment");
    let existing = StateSnapshotManifest::decode(
        fixture
            .served
            .artifacts
            .get(&ArtifactKey::Manifest)
            .unwrap(),
        fixture.genesis.descriptor(),
    )
    .unwrap();
    let package_limits = BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(
            existing.segments().len(),
            fixture.package_limits.snapshot().maximum_encoded_bytes(),
        )
        .unwrap(),
        fixture.package_limits.continuation(),
        fixture.package_limits.maximum_total_bytes(),
    )
    .unwrap();
    let peer = PeerId::random();
    let package = package_with_manifest(
        &fixture,
        manifest_with_segment_count(&fixture, existing.segments().len() + 1, 0),
    );
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package,
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-manifest-zero-segment-data");
    let stage = bootstrap_stage(&data_dir);

    assert!(matches!(
        controller_with_limits(&fixture, package_limits)
            .download_resumable(&transport, &[peer], &data_dir)
            .await,
        Err(PeerBootstrapError::Package(
            BootstrapBundlePackageError::SegmentLimit
        ))
    ));
    assert!(!stage.exists());
    let _ = std::fs::remove_dir_all(data_dir);
}

/// Without a package certificate the head comes from the bridge alone, so a manifest of any
/// other state is refused before a single segment is fetched.
#[tokio::test]
async fn a_manifest_for_another_head_is_refused_before_any_segment() {
    let fixture = fixture("manifest-other-head");
    let existing = StateSnapshotManifest::decode(
        fixture
            .served
            .artifacts
            .get(&ArtifactKey::Manifest)
            .unwrap(),
        fixture.genesis.descriptor(),
    )
    .unwrap();
    let other = StateSnapshotManifest::new(
        fixture.genesis.descriptor(),
        Hash384([0x5c; 48]),
        existing.state(),
        existing.segments().to_vec(),
    )
    .unwrap();
    let peer = PeerId::random();
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: package_with_manifest(&fixture, other),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-manifest-other-head-data");
    let stage = bootstrap_stage(&data_dir);

    assert!(matches!(
        controller(&fixture)
            .download_resumable(&transport, &[peer], &data_dir)
            .await,
        Err(PeerBootstrapError::Target(
            tenrai_traidag::SnapshotTargetError::Anchor(
                tenrai_traidag::SnapshotAnchorHeaderError::CutId
            )
        ))
    ));
    assert!(!stage.exists());
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn an_offer_for_another_chain_is_not_a_bootstrap_source() {
    let fixture = fixture("identity");
    let peer = PeerId::random();
    let mut wrong = fixture.served.clone();
    wrong.offer = BootstrapOffer::new(
        BootstrapOfferRequest::new(
            Hash384([0xA1; 48]),
            fixture.genesis.descriptor().genesis_id(),
            bootstrap_checkpoint_id(fixture.checkpoint),
        )
        .unwrap(),
        fixture.served.offer.total_bytes(),
        fixture.served.offer.manifest(),
        fixture.served.offer.continuation(),
    )
    .unwrap();
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: wrong,
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-identity-data");
    let stage = bootstrap_stage(&data_dir);

    assert!(matches!(
        controller(&fixture)
            .download_resumable(&transport, &[peer], &data_dir)
            .await,
        Err(PeerBootstrapError::NoOffer)
    ));
    assert!(!stage.exists());
    let _ = std::fs::remove_dir_all(data_dir);
}
