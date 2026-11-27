use super::*;

#[tokio::test]
async fn a_verified_peer_package_activates_only_through_a_fresh_slot() {
    let fixture = fixture("install");
    let peers = ordered_peers();
    let transport = MockTransport {
        peers: BTreeMap::from([
            (
                peers[0],
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: true,
                    corrupt_segments: false,
                    poison_finish_root: None,
                },
            ),
            (
                peers[1],
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: false,
                    corrupt_segments: false,
                    poison_finish_root: None,
                },
            ),
        ]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-install-data");
    let stage = bootstrap_stage(&data_dir);
    let target = directory("bootstrap-sync-install-target");
    let session =
        TraiDagChainStore::begin_session(&target, fixture.rules, fixture.genesis.clone()).unwrap();
    assert!(matches!(
        TraiDagChainStore::open_from_genesis(
            &target,
            fixture.rules,
            fixture.genesis.clone(),
            StorageConfig::default(),
        ),
        Err(ChainStoreError::SnapshotSlot(
            SnapshotSlotError::DataDirectoryBusy
        ))
    ));

    let recovery = controller(&fixture)
        .download_resumable(&transport, &peers, &data_dir)
        .await
        .unwrap();
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    let restored = recovery
        .stage_into_session(session, StorageConfig::pruned(3).unwrap())
        .unwrap();
    let restored = restored.activate_at_snapshot().unwrap();
    assert!(!stage.exists());
    assert_eq!(
        restored.finalized_head().unwrap(),
        fixture.checkpoint.head()
    );
    assert!(
        canonical_path(restored.database_path())
            .starts_with(canonical_path(&target).join("traidag.slots"))
    );
    drop(restored);
    let reopened = TraiDagChainStore::open_from_genesis(
        &target,
        fixture.rules,
        fixture.genesis.clone(),
        StorageConfig::pruned(3).unwrap(),
    )
    .unwrap();
    assert_eq!(
        reopened.finalized_head().unwrap(),
        fixture.checkpoint.head()
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(data_dir);
    let _ = std::fs::remove_dir_all(target);
}

#[tokio::test]
async fn a_busy_provider_yields_to_an_alternate_snapshot_source() {
    let fixture = fixture("busy-provider-fallback");
    let peers = ordered_peers();
    let transport = BusyArtifactTransport {
        inner: MockTransport {
            peers: BTreeMap::from([
                (
                    peers[0],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: false,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
                (
                    peers[1],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: false,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
            ]),
        },
        busy_peer: peers[0],
        busy_requests: Cell::new(0),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-busy-provider-fallback-data");
    let stage = bootstrap_stage(&data_dir);

    let recovery = controller(&fixture)
        .download_resumable(&transport, &peers, &data_dir)
        .await
        .unwrap();
    assert!(transport.busy_requests.get() > 0);
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn a_chunk_is_asked_again_when_the_only_provider_lost_its_connection() {
    let fixture = fixture("broken-link");
    let peers = ordered_peers();
    let transport = BrokenLinkTransport {
        inner: MockTransport {
            peers: BTreeMap::from([(
                peers[0],
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: false,
                    corrupt_segments: false,
                    poison_finish_root: None,
                },
            )]),
        },
        artifact_requests: Cell::new(0),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-broken-link-data");
    let stage = bootstrap_stage(&data_dir);

    let recovery = controller(&fixture)
        .download_resumable(&transport, &peers[..1], &data_dir)
        .await
        .unwrap();
    assert!(transport.artifact_requests.get() > 2);
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn configured_peer_order_controls_artifact_fallback() {
    let fixture = fixture("configured-artifact-order");
    let mut peers = ordered_peers();
    peers.reverse();
    let transport = ArtifactOrderTransport {
        inner: MockTransport {
            peers: BTreeMap::from([
                (
                    peers[0],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: true,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
                (
                    peers[1],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: false,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
            ]),
        },
        artifact_requests: Mutex::new(Vec::new()),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-configured-artifact-order-data");

    let recovery = controller(&fixture)
        .download_resumable(&transport, &[peers[0], peers[1], peers[0]], &data_dir)
        .await
        .unwrap();

    let requests = transport.artifact_requests.lock().unwrap();
    assert_eq!(&requests[..2], peers.as_slice());
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn a_busy_offer_remains_available_for_artifact_fallback() {
    let fixture = fixture("busy-offer-fallback");
    let peers = ordered_peers();
    let transport = BusyOfferFallbackTransport {
        inner: MockTransport {
            peers: BTreeMap::from([
                (
                    peers[0],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: true,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
                (
                    peers[1],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: false,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
            ]),
        },
        busy_peer: peers[1],
        busy_offers: Cell::new(0),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-busy-offer-fallback-data");
    let stage = bootstrap_stage(&data_dir);

    let recovery = controller(&fixture)
        .download_resumable(&transport, &peers, &data_dir)
        .await
        .unwrap();
    assert_eq!(transport.busy_offers.get(), 1);
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}

/// A provider that restarts is out of reach for a moment. With nothing else on offer its offer is
/// asked for again, and the package it then serves is checked as any other.
#[tokio::test]
async fn the_offer_of_a_provider_that_restarts_is_asked_for_again() {
    let fixture = fixture("restarting-offer");
    let peer = PeerId::random();
    let transport = RestartingOfferTransport {
        inner: MockTransport {
            peers: BTreeMap::from([(
                peer,
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: false,
                    corrupt_segments: false,
                    poison_finish_root: None,
                },
            )]),
        },
        gone: Cell::new(2),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-restarting-offer-data");
    let stage = bootstrap_stage(&data_dir);

    let recovery = controller(&fixture)
        .download_resumable(&transport, &[peer], &data_dir)
        .await
        .unwrap();
    assert_eq!(transport.gone.get(), 0);
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn offer_requests_do_not_wait_for_a_slow_peer() {
    let fixture = fixture("parallel-offers");
    let peers = ordered_peers();
    let mut request_order = peers;
    request_order.sort_unstable();
    let transport = DelayedOfferTransport {
        inner: MockTransport {
            peers: BTreeMap::from([
                (
                    peers[0],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: false,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
                (
                    peers[1],
                    ServedPeer {
                        package: fixture.served.clone(),
                        unavailable_artifacts: false,
                        corrupt_segments: false,
                        poison_finish_root: None,
                    },
                ),
            ]),
        },
        slow_peer: request_order[0],
        slow_offer_started: Notify::new(),
        fast_offer_started: Notify::new(),
        release_slow_offer: Notify::new(),
    };
    let slow_started = transport.slow_offer_started.notified();
    let fast_started = transport.fast_offer_started.notified();
    tokio::pin!(slow_started);
    tokio::pin!(fast_started);
    let data_dir = bootstrap_data_dir("bootstrap-sync-parallel-offers-data");
    let stage = bootstrap_stage(&data_dir);
    let controller = controller(&fixture);
    {
        let download = controller.download_resumable(&transport, &peers, &data_dir);
        tokio::pin!(download);

        tokio::select! {
            _ = &mut slow_started => {}
            _ = download.as_mut() => {
                panic!("bootstrap recovery finished before the delayed offer");
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                panic!("slow bootstrap offer was not requested");
            }
        }
        tokio::select! {
            _ = &mut fast_started => {}
            _ = download.as_mut() => {
                panic!("bootstrap recovery finished before the second offer");
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                panic!("fast bootstrap offer waited behind the slow peer");
            }
        }

        transport.release_slow_offer.notify_one();
        let recovery = download.as_mut().await.unwrap();
        assert_eq!(recovery.package_root(), canonical_path(&stage));
    }
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn a_checkpoint_bound_stage_survives_a_resumable_restart() {
    let fixture = fixture("resume");
    let peer = PeerId::random();
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: fixture.served.clone(),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = directory("bootstrap-sync-resume-data");
    std::fs::create_dir(&data_dir).unwrap();
    let stage = data_dir.join(".traidag-bootstrap-resume");

    let first = controller(&fixture)
        .download_resumable(&transport, &[peer], &data_dir)
        .await
        .unwrap();
    assert_eq!(first.package_root(), canonical_path(&stage));
    drop(first);

    let resumed = controller(&fixture)
        .download_resumable(&transport, &[peer], &data_dir)
        .await
        .unwrap();
    assert_eq!(resumed.package_root(), canonical_path(&stage));
    drop(resumed);
    let _ = std::fs::remove_dir_all(data_dir);
}

#[tokio::test]
async fn a_resumable_download_stops_before_a_disallowed_segment_write() {
    let fixture = fixture("segment-admission");
    let peer = PeerId::random();
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: fixture.served.clone(),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let data_dir = directory("bootstrap-sync-segment-admission-data");
    std::fs::create_dir(&data_dir).unwrap();
    let stage = data_dir.join(".traidag-bootstrap-resume");
    let writes = Cell::new(0_u32);
    let mut admission = |_: SegmentDescriptor| {
        let previous = writes.get();
        writes.set(previous + 1);
        if previous == 0 {
            Ok(())
        } else {
            Err(BootstrapSegmentAdmissionError)
        }
    };

    assert!(matches!(
        controller(&fixture)
            .download_resumable_with_segment_admission(
                &transport,
                &[peer],
                &data_dir,
                &mut admission,
            )
            .await,
        Err(PeerBootstrapError::Admission(
            BootstrapSegmentAdmissionError
        ))
    ));
    assert_eq!(writes.get(), 2);
    assert!(stage.is_dir());
    assert!(!stage.join(BOOTSTRAP_PACKAGE_READY_FILE).exists());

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
async fn a_corrupt_segment_never_creates_an_active_snapshot_slot() {
    let fixture = fixture("corrupt");
    let peers = ordered_peers();
    let transport = MockTransport {
        peers: BTreeMap::from([
            (
                peers[0],
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: false,
                    corrupt_segments: true,
                    poison_finish_root: None,
                },
            ),
            (
                peers[1],
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: false,
                    corrupt_segments: true,
                    poison_finish_root: None,
                },
            ),
        ]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-corrupt-data");
    let stage = bootstrap_stage(&data_dir);
    let target = directory("bootstrap-sync-corrupt-target");

    assert!(matches!(
        controller(&fixture)
            .download_resumable(&transport, &peers, &data_dir)
            .await,
        Err(PeerBootstrapError::ArtifactCommitment {
            artifact: BootstrapArtifact::Segment { .. }
        })
    ));
    assert!(stage.is_dir());
    assert!(!stage.join(BOOTSTRAP_PACKAGE_READY_FILE).exists());
    let opened = TraiDagChainStore::open_from_genesis(
        &target,
        fixture.rules,
        fixture.genesis.clone(),
        StorageConfig::default(),
    )
    .unwrap();
    assert_eq!(opened.finalized_head().unwrap().height(), 0);
    drop(opened);
    assert!(!target.join("traidag.active").exists());
    let _ = std::fs::remove_dir_all(data_dir);
    let _ = std::fs::remove_dir_all(target);
}

#[tokio::test]
async fn a_corrupt_provider_does_not_abandon_a_shared_verified_offer() {
    let fixture = fixture("shared-offer-provider-retry");
    let peers = ordered_peers();
    let transport = MockTransport {
        peers: BTreeMap::from([
            (
                peers[0],
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: false,
                    corrupt_segments: true,
                    poison_finish_root: None,
                },
            ),
            (
                peers[1],
                ServedPeer {
                    package: fixture.served.clone(),
                    unavailable_artifacts: false,
                    corrupt_segments: false,
                    poison_finish_root: None,
                },
            ),
        ]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-sync-shared-offer-provider-retry-data");
    let stage = bootstrap_stage(&data_dir);

    let recovery = controller(&fixture)
        .download_resumable(&transport, &peers, &data_dir)
        .await
        .unwrap();
    assert_eq!(recovery.package_root(), canonical_path(&stage));
    drop(recovery);
    let _ = std::fs::remove_dir_all(data_dir);
}
