use super::*;
use crate::StorageMode;
use crate::chain::private_tests::{balanced, start_private_with, statement_notes};
use crate::chain::snapshot_bridge_tests::genesis_anchor;
use crate::chain::snapshot_limits::retention_limits;
use crate::chain::snapshot_limits::{bootstrap_package_limits, snapshot_semantic_limits};
use crate::p2p::bootstrap_provider::load_served_snapshot_bridges;
use crate::p2p::swarm::{load_bootstrap_responder, publish_bootstrap_retention_provider};
use crate::p2p::swarm_socket_tests::exclusive;
use std::path::Path;
use tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS;
use tenrai_traidag_storage::{
    BootstrapBundlePackage, PruningPolicy, RetentionLimits, Tsp2NoteRowRecord, Tsp2RecordRowRecord,
};

type PrivateRows = (
    Vec<Tsp2RecordRowRecord>,
    Vec<Tsp2NoteRowRecord>,
    Vec<(u64, tenrai_traidag::tsp2::Tsp2NoteNullifier)>,
);

fn rows(node: &CutEngine) -> PrivateRows {
    (
        node.private_records_from(0, 512).unwrap(),
        node.private_notes_from(0, 512).unwrap(),
        node.private_nullifiers_from(0, 512)
            .unwrap()
            .into_iter()
            .map(|row| (row.height, row.nullifier))
            .collect(),
    )
}

fn source_statement_items(chain: &ChainStore) -> Vec<Tsp2ItemId> {
    chain
        .store()
        .tsp2_cut_items_before(HEIGHT, 64)
        .unwrap()
        .into_iter()
        .flat_map(|(_, items)| items.statements().to_vec())
        .map(Tsp2ItemId::Statement)
        .collect()
}

/// Uses the actual provider loader/publication before destructive retention, as startup does.
fn prune_source(node: &NodeHost, packages: &Path) -> u64 {
    let chain = node.chain_store().unwrap();
    assert_eq!(chain.storage_config().mode, StorageMode::Pruned);
    chain.store().require_retention_provider().unwrap();
    let responder = load_bootstrap_responder(node, packages).unwrap();
    publish_bootstrap_retention_provider(node, &responder).unwrap();
    let (usable, _) = chain.store().retained_provider_package().unwrap().unwrap();
    assert_eq!(usable, epoch_ends(&chain, HEIGHT)[1]);
    let policy = PruningPolicy::new(1, u32::try_from(86_400_000 / DAY_CUTS).unwrap()).unwrap();
    let limits = RetentionLimits {
        keep_private_rows: true,
        // Match the accelerated raw policy, rather than one real-time day at 2.5 s/cut.
        compact_history_days: None,
        ..retention_limits().unwrap()
    };
    for _ in 0..2_048 {
        let outcome = chain
            .store()
            .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
            .unwrap();
        assert!(
            !outcome.deferred(),
            "verified provider must admit its bounded raw tail"
        );
        if !outcome.pruning_pending() {
            let floor = chain.storage_status().unwrap().body_history_floor;
            assert!(floor > DAY_CUTS && floor <= usable + 1);
            return floor;
        }
    }
    panic!("bounded retention did not finish on the fixed fixture head");
}

fn assert_same(first: &CutEngine, second: &CutEngine) {
    assert_eq!(
        first.chain().finalized_head().unwrap(),
        second.chain().finalized_head().unwrap()
    );
    assert_eq!(
        first.private_state().unwrap(),
        second.private_state().unwrap()
    );
    assert_eq!(rows(first), rows(second));
    assert_eq!(
        balanced(first),
        balanced(second),
        "both finalized value-domain equations balance"
    );
}

/// A separate local component restore from the already QC-verified chain. Historical continuation
/// cuts are checked with the actual genesis-rooted bridge committees, including earlier epochs.
fn restore_with_known_committees(
    chain: &ChainStore,
    manifest: &GenesisManifest,
    storage: StorageConfig,
    packages: &Path,
    restored: &Path,
) -> ChainStore {
    let head = chain.finalized_head().unwrap();
    let written = export_snapshot_package(chain, head, packages, &|| false)
        .unwrap()
        .unwrap();
    let package = BootstrapBundlePackage::open(
        &written,
        chain.genesis(),
        chain.rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let served = load_served_snapshot_bridges(chain, genesis_anchor(chain)).unwrap();
    let checkpoint =
        tenrai_traidag::TrustedFinalizedCheckpoint::for_test(chain.genesis().genesis_id(), head);
    let recovery = package
        .verify(
            checkpoint,
            served.committees(),
            snapshot_semantic_limits().unwrap(),
        )
        .unwrap();
    let (rules, genesis) = manifest.build().unwrap();
    ChainStore::restore_from_verified_snapshot(restored, rules, genesis, storage, recovery).unwrap()
}

#[test]
#[ignore = "acceptance: production prover, physically pruned provider, TCP snapshot bootstrap and cold restart"]
fn a_pruned_provider_bootstraps_a_full_node_with_old_private_coins_and_rejects_replays_after_restart()
 {
    let _exclusive = exclusive();
    trace();
    let run = || {
        let mut manifest = manifest();
        start_private_with(&mut manifest, true);
        let (_, genesis) = manifest.build().unwrap();
        test_roots::trust(genesis.descriptor().genesis_id());
        let provider = provider(&manifest, ExitRuns::Live);
        let client = directory("pruned-private-full-client");
        let cold = directory("pruned-private-cold-restore");
        let cold_packages = directory("pruned-private-cold-packages");
        runtime().block_on(run_pruned(
            &manifest,
            &provider,
            &client,
            &cold,
            &cold_packages,
        ));
        for path in [client, cold, cold_packages, provider] {
            std::fs::remove_dir_all(path).unwrap();
        }
    };
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

async fn run_pruned(
    manifest: &GenesisManifest,
    provider: &Path,
    client: &Path,
    cold: &Path,
    cold_packages: &Path,
) {
    let source = Arc::new(EngineLock::new(
        CutEngine::new(
            ChainStore::open_with_storage_mode(
                provider,
                manifest,
                StorageConfig::pruned(1).unwrap(),
            )
            .unwrap(),
            seats(),
        )
        .unwrap(),
    ));
    let host = NodeHost::new(source.clone());
    let (before, items, original_anchor) = {
        let source = source.read().unwrap();
        assert_eq!(statement_notes(&source), (1, 1));
        let chain = source.chain();
        let original_anchor = chain
            .store()
            .finalized_locator_at(chain.genesis(), chain.rules(), ACTIVATION + 3)
            .unwrap()
            .expect("the private execution cut was actually finalized");
        let items = source_statement_items(chain);
        for item in &items {
            let bytes = chain
                .store()
                .tsp2_item(*item)
                .unwrap()
                .expect("the original canonical proof/funding bytes exist before pruning");
            assert!(!bytes.is_empty());
        }
        (rows(&source), items, original_anchor)
    };
    assert_eq!(
        items.len(),
        2,
        "the fixture executed a real ENTER and TRANSFER"
    );
    let floor = prune_source(&host, &provider.join(PACKAGES));
    {
        let source = source.read().unwrap();
        assert_eq!(
            rows(&source),
            before,
            "compact private recovery survives proof pruning"
        );
        for item in &items {
            assert!(source.chain().store().tsp2_item(*item).unwrap().is_none());
        }
        let chain = source.chain();
        let head = chain.finalized_head().unwrap();
        assert!(
            original_anchor.height() < floor,
            "raw proofs are older than the actual body floor"
        );
        assert!(
            head.height() < original_anchor.height() + MAX_TRANSACTION_VALIDITY_CUTS,
            "the accelerated two-day fixture remains inside the real private anchor validity window"
        );
        // Raw proof/funding bytes may retire while the certified state commitments remain
        // necessary for an otherwise valid statement anchored below the snapshot.
        let historical = chain
            .store()
            .historical_cut(chain.genesis(), chain.rules(), original_anchor.height())
            .unwrap()
            .expect("an anchor inside the signed validity window remains authenticated");
        assert_eq!(historical.candidate.id(), original_anchor.cut_id());
        assert_eq!(
            historical.candidate.state().root(),
            original_anchor.state_root()
        );
        let anchor = chain
            .store()
            .tsp2_anchor_state(chain.genesis(), chain.rules(), original_anchor)
            .unwrap()
            .expect("the still-valid private anchor state remains available");
        assert_eq!(anchor.head().cut_id(), original_anchor.cut_id());
        assert_eq!(anchor.state().root(), original_anchor.state_root());
        assert!(!source.chain().storage_status().unwrap().archive_capable);
    }

    let (listen, dial) = endpoints();
    let peer = peer_entry(&provider.to_path_buf(), &dial);
    let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
    settings.serve_snapshot_packages(provider.join(PACKAGES));
    let (serving, dir) = (host.clone(), provider.to_path_buf());
    let swarm = tokio::spawn(async move {
        run_public_swarm(serving, dir, settings).await.unwrap();
    });
    listening(&listen).await;
    let (rules, genesis) = manifest.build().unwrap();
    let started = try_start_compiled_mainnet_peer_bootstrap(
        client,
        rules,
        genesis,
        StorageConfig::default(),
        vec![peer.clone()],
        options(),
    )
    .await
    .unwrap()
    .expect("a pruned peer serves a verified package with a contiguous raw tail");
    let mut engine = started.into_parts().0;
    let mut node = NodeHost::new(engine.clone());
    let snapshot = node
        .chain_store()
        .unwrap()
        .recovery_snapshot_anchor()
        .unwrap();
    assert!(snapshot.height() >= floor);
    assert_eq!(node.storage_capability().mode, StorageMode::Full);
    assert!(
        !node
            .chain_store()
            .unwrap()
            .storage_status()
            .unwrap()
            .archive_capable
    );
    {
        let (here, there) = (engine.read().unwrap(), source.read().unwrap());
        assert_same(&here, &there);
        assert_eq!(
            statement_notes(&here),
            (1, 1),
            "seed recovery finds old unspent private coins"
        );
    }
    let double = std::fs::read(provider.join(DOUBLE_FRAME)).unwrap();
    assert!(matches!(
        engine.read().unwrap().admit_private_transfer(&double),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
    ));

    let mut syncing = sync(&node, client, &peer);
    let exit = std::fs::read(provider.join(EXIT_FRAME)).unwrap();
    source.read().unwrap().admit_private_exit(&exit).unwrap();
    for _ in 0..LIVE_CUTS {
        host.produce().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let until = host.head().unwrap().height();
    assert!(reach(&node, until, SYNCED).await);
    {
        let (here, there) = (engine.read().unwrap(), source.read().unwrap());
        assert_same(&here, &there);
        assert_eq!(statement_notes(&here), (1, 0));
    }
    // Cold reopen the same full-node database, then execute further live cuts.
    stop(syncing).await;
    drop((node, engine));
    node = opened(client, manifest, StorageConfig::default()).await;
    engine = node.shared_engine();
    assert!(matches!(
        engine.read().unwrap().admit_private_transfer(&double),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
    ));
    syncing = sync(&node, client, &peer);
    for _ in 0..LIVE_CUTS {
        host.produce().unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let until = host.head().unwrap().height();
    assert!(reach(&node, until, SYNCED).await);
    {
        let (here, there) = (engine.read().unwrap(), source.read().unwrap());
        assert_same(&here, &there);
        assert_eq!(statement_notes(&here), (1, 0));
    }
    stop(syncing).await;
    // This second recovery is a local package check, separate from the TCP bootstrap above.
    let chain = node.chain_store().unwrap();
    let restored = restore_with_known_committees(
        &chain,
        manifest,
        StorageConfig::pruned(1).unwrap(),
        cold_packages,
        cold,
    );
    let restored = CutEngine::new(restored, Vec::new()).unwrap();
    assert_same(&restored, &engine.read().unwrap());
    assert_eq!(statement_notes(&restored), (1, 0));
    assert!(matches!(
        restored.admit_private_transfer(&double),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
    ));
    drop((restored, chain));
    stop(swarm).await;
    eprintln!(
        "pruned-private bootstrap: raw floor {floor}, snapshot {}, live head {until}",
        snapshot.height()
    );
}
