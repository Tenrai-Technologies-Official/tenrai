use super::*;

struct RestoredTransport(std::sync::Arc<crate::p2p::bootstrap_server::BootstrapPackageResponder>);

impl BootstrapTransport for RestoredTransport {
    fn request<'a>(
        &'a self,
        _: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        Box::pin(async move {
            let identity = crate::p2p::node_auth::NodeIdentityId::from_bytes([4; 32]);
            Ok(self.0.respond_authenticated(request, identity, true))
        })
    }
}

#[tokio::test]
async fn a_restored_source_serves_its_verified_import_before_another_epoch() {
    use crate::p2p::bootstrap_server::BootstrapPackageResponder;
    let f = fixture("served-import");
    let peer = PeerId::random();
    let transport = MockTransport {
        peers: BTreeMap::from([(
            peer,
            ServedPeer {
                package: f.served.clone(),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let modes = [
        StorageConfig::pruned(1).unwrap(),
        StorageConfig::default(),
        StorageConfig {
            mode: crate::StorageMode::Archive,
            ..StorageConfig::default()
        },
    ];
    for from in modes {
        let path = bootstrap_data_dir("source-after-restore");
        let session = TraiDagChainStore::begin_session(&path, f.rules, f.genesis.clone()).unwrap();
        let recovered = controller(&f)
            .download_resumable(&transport, &[peer], &path)
            .await
            .unwrap();
        let store = recovered
            .stage_into_session(session, from)
            .unwrap()
            .activate_at_snapshot()
            .unwrap();
        assert!(!bootstrap_stage(&path).exists());
        assert!(store.imported_package_path().is_dir());
        let anchor = store.finalized_head().unwrap();
        assert_eq!(anchor, f.checkpoint.head());
        drop(store);
        let source =
            TraiDagChainStore::open_from_genesis(&path, f.rules, f.genesis.clone(), from).unwrap();
        let mut responder = BootstrapPackageResponder::without_packages();
        responder
            .include_import(&source, &[], f.package_limits)
            .unwrap();
        assert!(responder.retention_package().is_none());
        responder
            .include_import(&source, &[f.checkpoint], f.package_limits)
            .unwrap();
        let (target, manifest) = responder.retention_package().unwrap();
        assert_eq!(target, anchor);
        source
            .store()
            .publish_retention_provider(source.genesis(), f.rules, anchor, manifest)
            .unwrap();
        let policy = tenrai_traidag_storage::PruningPolicy::new(2, 2500).unwrap();
        source
            .store()
            .configure_retention_transfer_policy(source.genesis(), f.rules, policy, policy)
            .unwrap();
        let relay = RestoredTransport(std::sync::Arc::new(
            responder.with_stored_bridges(source.clone()),
        ));
        for to in modes {
            let client = bootstrap_data_dir("import-only-peer");
            let session =
                TraiDagChainStore::begin_session(&client, f.rules, f.genesis.clone()).unwrap();
            let received = controller(&f)
                .download_resumable(&relay, &[peer], &client)
                .await
                .unwrap();
            let copy = received
                .stage_into_session(session, to)
                .unwrap()
                .activate_at_snapshot()
                .unwrap();
            assert_eq!(copy.finalized_head().unwrap(), anchor);
            assert!(copy.imported_package_path().is_dir());
            drop(copy);
            std::fs::remove_dir_all(client).unwrap();
        }
        drop(relay);
        if from.mode != crate::StorageMode::Archive {
            drop(source);
            let source =
                TraiDagChainStore::open_from_genesis(&path, f.rules, f.genesis.clone(), from)
                    .unwrap();
            source
                .store()
                .configure_retention_transfer_policy(source.genesis(), f.rules, policy, policy)
                .unwrap();
            check_import_replacement(&source, &path, &f, manifest);
            drop(source);
            let reopened =
                TraiDagChainStore::open_from_genesis(&path, f.rules, f.genesis.clone(), from)
                    .unwrap();
            let mut responder = BootstrapPackageResponder::without_packages();
            responder
                .include_import(&reopened, &[f.checkpoint], f.package_limits)
                .unwrap();
            assert!(responder.retention_package().is_none());
            assert!(!reopened.imported_package_path().exists());
            assert!(reopened.store().import_retired().unwrap());
            drop(reopened);
            std::fs::remove_dir_all(path).unwrap();
            continue;
        }
        source
            .store()
            .reject_retention_provider(anchor.height(), manifest)
            .unwrap();
        let mut rejected = BootstrapPackageResponder::without_packages();
        rejected
            .include_import(&source, &[f.checkpoint], f.package_limits)
            .unwrap();
        assert!(rejected.retention_package().is_none());
        drop(source);
        std::fs::remove_dir_all(path).unwrap();
    }
}

fn check_import_replacement(
    source: &TraiDagChainStore,
    path: &Path,
    f: &Fixture,
    original: Hash384,
) {
    use crate::chain::snapshot_limits::{bootstrap_package_limits, snapshot_semantic_limits};
    use crate::chain::snapshot_packages::export_snapshot_package;
    use crate::p2p::bootstrap_server::BootstrapPackageResponder;
    let root = path.join("packages");
    let store = source.store();
    let genesis = source.genesis();
    let anchor = f.checkpoint.head();
    let kept = source.imported_package_path();
    assert!(
        export_snapshot_package(source, anchor, &root, &|| false)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.retained_transfer_packages().unwrap(),
        vec![anchor.height()]
    );
    assert!(
        !store
            .begin_retention_transfer(genesis, [5; 32], anchor.height(), Hash384([0; 48]), true)
            .unwrap()
    );
    let mut engine = CutEngine::new(source.clone(), seats()).unwrap();
    let head = engine.advance().unwrap();
    let next = TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head);
    let written = export_snapshot_package(source, head, &root, &|| false)
        .unwrap()
        .unwrap();
    let refresh = || {
        let mut responder = BootstrapPackageResponder::without_packages();
        responder
            .insert_verified_package(
                &written,
                f.rules,
                genesis,
                next,
                bootstrap_package_limits().unwrap(),
                snapshot_semantic_limits().unwrap(),
            )
            .unwrap();
        let mut responder = responder.require_installations(store).unwrap();
        responder
            .include_import(source, &[f.checkpoint, next], f.package_limits)
            .unwrap();
        responder
    };
    assert!(
        store
            .publish_retention_provider(genesis, f.rules, head, original)
            .is_err()
    );
    let pending = refresh();
    assert_eq!(pending.retention_package(), Some((anchor, original)));
    assert_eq!(pending.waiting_packages(), &[canonical_path(&written)]);
    drop(pending);
    use crate::p2p::bootstrap_server::{
        CheckLimits, PackageCheck, PackageTrust, check_waiting_package,
    };
    let checked = check_waiting_package(
        &root,
        &written,
        f.rules,
        genesis,
        PackageTrust {
            heads: &[next],
            committees: &[],
        },
        CheckLimits {
            package: bootstrap_package_limits().unwrap(),
            semantic: snapshot_semantic_limits().unwrap(),
        },
        &std::sync::Arc::default(),
    )
    .unwrap();
    let PackageCheck::Checked {
        height,
        manifest,
        continuation,
    } = checked
    else {
        panic!("replacement was not verified: {checked:?}");
    };
    store
        .note_checked_replacement(height, manifest, continuation)
        .unwrap();
    let (target, id) = refresh().retention_package().unwrap();
    assert_eq!(target, head);
    assert!(kept.is_dir());
    let interrupted = source.storage_config().mode == crate::StorageMode::Pruned;
    let acknowledge = || {
        store
            .acknowledge_retention_transfer(genesis, [4; 32], head.height(), head.cut_id())
            .unwrap()
    };
    if !interrupted {
        acknowledge();
        assert!(refresh().refresh_after_publish());
        assert!(kept.is_dir());
    }
    store
        .publish_retention_provider(genesis, f.rules, head, id)
        .unwrap();
    if interrupted {
        assert_eq!(refresh().retention_package(), Some((head, id)));
        assert!(kept.is_dir());
        acknowledge();
        // Simulate exit between withdrawing the binding and removing its directory.
        assert!(
            store
                .retire_imported_package((head.height(), id, continuation))
                .unwrap()
        );
        assert!(kept.is_dir());
    } else {
        assert_eq!(refresh().retention_package(), Some((head, id)));
        assert!(!kept.exists());
    }
    assert!(
        !store
            .retention_package_installed(anchor.height(), original)
            .unwrap()
    );
    assert!(
        store
            .retention_package_installed(head.height(), id)
            .unwrap()
    );
    assert!(written.is_dir());
}

#[tokio::test]
#[ignore = "builds a certified epoch and installs its package twice"]
async fn restored_peers_relay_the_genesis_bridge_and_package_without_an_export() {
    use crate::chain::engine::EngineLock;
    use crate::chain::snapshot_bridge_tests::{grow, short_day_manifest, store_bridge};
    use crate::chain::snapshot_limits::{bootstrap_package_limits, snapshot_semantic_limits};
    use crate::chain::snapshot_packages::export_snapshot_package;
    use crate::p2p::bootstrap_client::{
        SnapshotBridgeSource, WalkedBridges, WalkedBridgesError, test_roots,
    };
    use crate::p2p::host::NodeHost;
    use crate::p2p::swarm::{load_bootstrap_responder, publish_bootstrap_retention_provider};
    use tenrai_traidag::{
        CertifiedSnapshotBridge, CertifiedSnapshotBridgeLimits, next_snapshot_bridge_anchor_height,
    };

    let root = directory("import-genesis-bridge");
    let manifest = short_day_manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let descriptor = genesis.descriptor();
    test_roots::trust(descriptor.genesis_id());
    let start = SnapshotBridgeSource::compiled_genesis(rules, &genesis).unwrap();
    let limits = CertifiedSnapshotBridgeLimits::standard();
    let storage = StorageConfig::pruned(1).unwrap();
    let mut path = root.join("original");
    let chain = TraiDagChainStore::open_with_storage_mode(&path, &manifest, storage).unwrap();
    let mut engine = CutEngine::new(chain, seats()).unwrap();
    let end = next_snapshot_bridge_anchor_height(rules, 0).unwrap();
    grow(&mut engine, end);
    let head = engine.chain().finalized_head().unwrap();
    store_bridge(engine.chain(), end);
    export_snapshot_package(engine.chain(), head, &path.join("packages"), &|| false)
        .unwrap()
        .unwrap();
    drop(engine);
    for hop in 1..=2 {
        let chain =
            TraiDagChainStore::open_from_genesis(&path, rules, genesis.clone(), storage).unwrap();
        let host = NodeHost::new(std::sync::Arc::new(EngineLock::new(
            CutEngine::new(chain.clone(), Vec::new()).unwrap(),
        )));
        let packages = path.join("packages");
        std::fs::create_dir_all(&packages).unwrap();
        let responder = load_bootstrap_responder(&host, &packages).unwrap();
        assert_eq!(responder.retention_package().unwrap().0, head);
        publish_bootstrap_retention_provider(&host, &responder).unwrap();
        let relay = RestoredTransport(responder);
        let (_, encoded) = chain
            .store()
            .certified_snapshot_bridge_bytes_after(start.head())
            .unwrap()
            .unwrap();
        let bridge = CertifiedSnapshotBridge::decode(rules, &encoded, limits).unwrap();
        let (anchor, committees) = start.verify(rules, descriptor, &bridge, limits).unwrap();
        let target = PeerBootstrapTarget::from_verified_snapshot_anchor(
            rules,
            genesis.clone(),
            anchor,
            committees,
            bootstrap_package_limits().unwrap(),
            snapshot_semantic_limits().unwrap(),
        );
        path = root.join(format!("restored-{hop}"));
        let session = TraiDagChainStore::begin_session(&path, rules, genesis.clone()).unwrap();
        let mut walked = WalkedBridges::open::<WalkedBridgesError>(
            &path,
            rules,
            descriptor,
            start,
            limits,
            |_| Ok(()),
        )
        .unwrap();
        walked.push(&encoded, anchor).unwrap();
        let recovered = PeerBootstrapController::new(target)
            .download_resumable(&relay, &[PeerId::random()], &path)
            .await
            .unwrap();
        let restored = recovered
            .with_walked_bridges(walked)
            .stage_into_session(session, storage)
            .unwrap()
            .activate_at_snapshot()
            .unwrap();
        assert_eq!(restored.finalized_head().unwrap(), head);
        assert!(restored.imported_package_path().is_dir());
        assert!(!path.join("packages").exists());
    }
    std::fs::remove_dir_all(root).unwrap();
}
