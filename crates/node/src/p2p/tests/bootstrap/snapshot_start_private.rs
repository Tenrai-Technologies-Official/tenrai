//! Recover private state through certified bridges, then verify relay and tail
//! execution against pre-snapshot anchors. `TENRAI_SNAPSHOT_WAN` adds link latency.

use super::snapshot_start_tests::{
    PACKAGES, PACKAGES_CARRY, SYNCED, endpoints, listening, opened, options, sync,
};
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, seats};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::private_tests::{
    ACTIVATION, STATEMENT_ACCOUNTS, open, private_manifest, proven_enter, proven_exit,
    proven_transfer, proven_transfer_of, registration,
};
use crate::chain::snapshot_bridge_tests::{DAY_CUTS, epoch_ends, grow, store_bridge};
use crate::chain::snapshot_packages::export_snapshot_package;
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::bootstrap_client::test_roots;
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{finished, peer_entry, reach, stop};
use crate::p2p::saturated::copy_tree;
use crate::p2p::swarm::run_public_swarm;
use crate::p2p::swarm_socket_tests::{config, runtime, trace};
use crate::{StorageConfig, try_start_compiled_mainnet_peer_bootstrap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId};
use tenrai_traidag::tsp2::private_pool::Tsp2PoolError;

#[path = "snapshot_start_private/behind.rs"]
mod behind;
#[path = "snapshot_start_private/pruned.rs"]
mod pruned;

const HEIGHT: u64 = 2 * DAY_CUTS + 3;
/// Statements proven below the last epoch end and run or refused above it.
const EXIT_FRAME: &str = "exit-frame";
const DOUBLE_FRAME: &str = "double-frame";
/// The digest of the EXIT a provider ran before any node started from it.
const EXIT_DIGEST: &str = "exit-digest";
const BELOW_THE_END: u64 = 8;
/// Cuts the provider makes while a node starts from it.
const LIVE_CUTS: u64 = 5;

/// Where the provider runs the EXIT anchored below the snapshot.
#[derive(Clone, Copy)]
enum ExitRuns {
    /// Once the node started, so the relay brings it.
    Live,
    /// In the first cut above the snapshot, so the node replays it in the tail it takes from its
    /// pinned peer while it starts.
    InTheTail,
}

fn manifest() -> GenesisManifest {
    let mut manifest = private_manifest();
    manifest.cuts_per_day = Some(DAY_CUTS);
    manifest
}

/// A provider's data directory: a short-day chain with spent notes below its first epoch end, a stored bridge
/// to each end and the packages it kept. It is built once per genesis and copied for each run.
fn provider(manifest: &GenesisManifest, exit_runs: ExitRuns) -> PathBuf {
    // Serialize cache creation across tests.
    // Readers wait for the first complete copy before opening it.
    static BUILDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _building = BUILDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (_, genesis) = manifest.build().unwrap();
    let ran = match exit_runs {
        ExitRuns::Live => "",
        ExitRuns::InTheTail => "-exit-in-the-tail",
    };
    let cached = std::env::temp_dir().join(format!(
        "tenrai-snapshot-start-private-{}-{HEIGHT}{ran}",
        &genesis.descriptor().genesis_id().to_hex()[..16]
    ));
    let marker = cached.join("complete");
    if std::fs::read(&marker).is_ok_and(|carried| carried != PACKAGES_CARRY) {
        let _ = std::fs::remove_dir_all(&cached);
    }
    if !marker.exists() {
        let build = directory("snapshot-start-private-build");
        {
            let mut engine = open(&build, manifest);
            while engine.chain().finalized_head().unwrap().height() <= ACTIVATION {
                engine.advance().unwrap();
            }
            for entropy in STATEMENT_ACCOUNTS {
                let (_, signed) = registration(&engine, entropy);
                engine.admit_private_registration(&signed).unwrap();
            }
            engine.advance().unwrap();
            engine.admit_private_enter(&proven_enter(&engine)).unwrap();
            engine.advance().unwrap();
            engine
                .admit_private_transfer(&proven_transfer(&engine))
                .unwrap();
            engine.advance().unwrap();
            let ends = epoch_ends(engine.chain(), HEIGHT);
            assert_eq!(
                ends.len(),
                2,
                "two days, so the path has a link past the first"
            );
            for end in ends.iter().copied() {
                if end == ends[1] {
                    grow(&mut engine, end - BELOW_THE_END);
                    std::fs::write(build.join(EXIT_FRAME), proven_exit(&engine)).unwrap();
                    std::fs::write(
                        build.join(DOUBLE_FRAME),
                        proven_transfer_of(&engine, [0, 1]),
                    )
                    .unwrap();
                }
                grow(&mut engine, end);
                let chain = engine.chain();
                store_bridge(chain, end);
                export_snapshot_package(
                    chain,
                    chain.finalized_head().unwrap(),
                    &build.join(PACKAGES),
                    &|| false,
                )
                .unwrap()
                .expect("each epoch end gets a package");
            }
            if let ExitRuns::InTheTail = exit_runs {
                let exit = std::fs::read(build.join(EXIT_FRAME)).unwrap();
                let digest = engine.admit_private_exit(&exit).unwrap();
                engine.advance().unwrap();
                assert_eq!(engine.private_pool_counts().0, 0, "the EXIT ran");
                std::fs::write(build.join(EXIT_DIGEST), digest.to_hex()).unwrap();
            }
            grow(&mut engine, HEIGHT);
        }
        let _ = std::fs::remove_dir_all(&cached);
        copy_tree(&build, &cached);
        std::fs::write(&marker, PACKAGES_CARRY).unwrap();
        let _ = std::fs::remove_dir_all(&build);
    }
    let path = directory("snapshot-start-private-provider");
    copy_tree(&cached, &path);
    std::fs::remove_file(path.join("complete")).unwrap();
    path
}

/// A fresh node of `storage` starts from the newest package while the provider goes on, and follows.
fn start_from_a_package(
    manifest: &GenesisManifest,
    label: &str,
    storage: StorageConfig,
    exit_runs: ExitRuns,
) {
    let provider = provider(manifest, exit_runs);
    let client = directory(label);
    let exit = std::fs::read(provider.join(EXIT_FRAME)).unwrap();
    let double = std::fs::read(provider.join(DOUBLE_FRAME)).unwrap();
    let (rules, genesis) = manifest.build().unwrap();
    let began = Instant::now();
    runtime().block_on(async {
        let (listen, dial) = endpoints();
        let peer = peer_entry(&provider, &dial);
        let source = Arc::new(EngineLock::new(
            CutEngine::new(ChainStore::open(&provider, manifest).unwrap(), seats()).unwrap(),
        ));
        let host = NodeHost::new(source.clone());
        let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
        settings.serve_snapshot_packages(provider.join(PACKAGES));
        let (serving, dir) = (host.clone(), provider.clone());
        let swarm = tokio::spawn(async move {
            let _ = run_public_swarm(serving, dir, settings).await;
        });
        listening(&listen).await;
        let started = try_start_compiled_mainnet_peer_bootstrap(
            &client,
            rules,
            genesis,
            storage,
            vec![peer.clone()],
            options(),
        )
        .await
        .unwrap()
        .expect("the provider serves a package");
        let engine = started.into_parts().0;
        let node = NodeHost::new(engine.clone());
        let chain = node.chain_store().unwrap();
        let snapshot = chain
            .recovery_snapshot_anchor()
            .expect("it started from a package");
        assert_eq!(
            snapshot.height(),
            epoch_ends(&chain, HEIGHT)[1],
            "the newest package"
        );
        let syncing = sync(&node, &client, &peer);

        // The spent nullifiers came with the package: notes spent below the snapshot stay spent here.
        assert!(matches!(
            engine.read().unwrap().admit_private_transfer(&double),
            Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
        ));

        // The provider runs a statement anchored below the snapshot; it crosses the relay. Or it ran
        // above the snapshot already, and the node replayed it in its tail.
        let digest = match exit_runs {
            ExitRuns::Live => source.read().unwrap().admit_private_exit(&exit).unwrap(),
            ExitRuns::InTheTail => {
                Hash384::from_hex(&std::fs::read_to_string(provider.join(EXIT_DIGEST)).unwrap())
                    .unwrap()
            }
        };
        for _ in 0..LIVE_CUTS {
            host.produce().expect("the provider produces");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let until = host.head().unwrap().height();
        assert!(
            reach(&node, until, SYNCED).await,
            "the node syncs to {until}"
        );

        let (ended, expected) = (finished(&node), finished(&host));
        assert_eq!(
            (ended.head, ended.roots),
            (expected.head, expected.roots),
            "the same head and state"
        );
        {
            let (here, there) = (engine.read().unwrap(), source.read().unwrap());
            assert_eq!(
                here.private_state().unwrap(),
                there.private_state().unwrap()
            );
            let item = Tsp2ItemId::Statement(Tsp2StatementId {
                class: Tsp2StatementClass::Exit,
                digest,
            });
            assert_eq!(
                here.private_item(item).unwrap(),
                Some(exit.clone()),
                "it serves what it ran"
            );
            assert_eq!(
                here.private_nullifiers_from(snapshot.height() + 1, 8)
                    .unwrap()
                    .len(),
                1,
                "the row of the EXIT above the snapshot"
            );
            assert!(
                !here.private_notes_from(0, 8).unwrap().is_empty(),
                "old compact private recovery rows crossed the snapshot protocol",
            );
            assert_eq!(here.private_pool_counts().0, 0);
        }
        eprintln!(
            "{label}: at {} after {:.1} s",
            ended.head.height(),
            began.elapsed().as_secs_f64()
        );

        // After a restart it holds the same.
        let state = engine.read().unwrap().private_state().unwrap();
        stop(syncing).await;
        drop((node, engine, chain));
        let again = opened(&client, manifest, storage).await;
        assert_eq!(finished(&again).head, expected.head);
        drop(again);
        let reopened = CutEngine::new(
            ChainStore::open_with_storage_mode(&client, manifest, storage).unwrap(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(reopened.private_state().unwrap(), state);
        drop(reopened);
        stop(swarm).await;
    });
    let _ = std::fs::remove_dir_all(client);
    let _ = std::fs::remove_dir_all(provider);
}

#[test]
#[ignore = "needs the production prover binary; runs four real proofs"]
fn a_fresh_node_starts_from_a_package_of_a_chain_with_private_notes() {
    trace();
    let manifest = manifest();
    let (_, genesis) = manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let run = move || {
        start_from_a_package(
            &manifest,
            "snapshot-start-private-full",
            StorageConfig::default(),
            ExitRuns::Live,
        );
        start_from_a_package(
            &manifest,
            "snapshot-start-private-pruned",
            StorageConfig::pruned(1).unwrap(),
            ExitRuns::Live,
        );
        start_from_a_package(
            &manifest,
            "snapshot-start-private-tail",
            StorageConfig::pruned(1).unwrap(),
            ExitRuns::InTheTail,
        );
    };
    // The node runs on a thread with the stack tenraid gives its own.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}
