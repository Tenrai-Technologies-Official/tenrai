//! Catch up while the provider publishes newer snapshots.
//! Cover busy tail replies and a restart during bootstrap.

use super::*;
use crate::chain::bootstrap::AutomaticSnapshotRecoveryTarget;
use crate::p2p::bootstrap_open::GONE_BEFORE_THE_TAIL;
use tenrai_traidag::next_snapshot_bridge_anchor_height;

/// Epoch ends the provider passes while the node installs its snapshot.
const PASSED: u64 = 2;
/// How long the provider keeps its install lock as the tail begins, longer than a tail request
/// waits for it.
const BUSY: Duration = Duration::from_secs(20);

struct Moved {
    storage: StorageConfig,
    busy_tail: bool,
    restart: bool,
}

#[test]
fn a_full_node_whose_provider_moved_on_reaches_its_head() {
    moved_on(
        "snapshot-start-moved-on-full",
        Moved {
            storage: StorageConfig::full(2).unwrap(),
            busy_tail: false,
            restart: false,
        },
    );
}

#[test]
fn a_full_node_whose_tail_finds_the_moved_on_provider_busy_reaches_its_head() {
    moved_on(
        "snapshot-start-moved-on-busy",
        Moved {
            storage: StorageConfig::full(2).unwrap(),
            busy_tail: true,
            restart: false,
        },
    );
}

#[test]
fn a_pruned_node_whose_provider_moved_on_reaches_its_head_after_a_restart() {
    moved_on(
        "snapshot-start-moved-on-pruned",
        Moved {
            storage: StorageConfig::pruned(1).unwrap(),
            busy_tail: true,
            restart: true,
        },
    );
}

fn moved_on(label: &str, moved: Moved) {
    trace();
    let provider = provider();
    let (_, genesis) = funded().manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let client = directory(label);
    let (served, started) = (provider.clone(), client.clone());
    let ran = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || install_while_the_provider_moves_on(&served, &started, &moved))
        .unwrap()
        .join()
        .unwrap();
    ran.matches_the_provider();
    drop(ran);
    let _ = std::fs::remove_dir_all(client);
    let _ = std::fs::remove_dir_all(provider);
}

fn install_while_the_provider_moves_on(provider: &Path, client: &Path, moved: &Moved) -> Ran {
    let manifest = funded().manifest;
    let storage = moved.storage;
    runtime().block_on(async {
        let (listen, dial) = endpoints();
        let peer = peer_entry(&provider.to_path_buf(), &dial);
        let source = NodeHost::new(Arc::new(EngineLock::new(
            CutEngine::new(ChainStore::open(provider, &manifest).unwrap(), seats()).unwrap(),
        )));
        let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
        settings.serve_snapshot_packages(provider.join(PACKAGES));
        let (serving, dir) = (source.clone(), provider.to_path_buf());
        let swarm = tokio::spawn(async move {
            let _ = run_public_swarm(serving, dir, settings).await;
        });
        listening(&listen).await;

        // The node downloads and checks the newest package; its tail has to wait.
        GONE_BEFORE_THE_TAIL
            .lock()
            .unwrap()
            .push(client.to_path_buf());
        let (rules, genesis) = manifest.build().unwrap();
        let first = try_start_compiled_mainnet_peer_bootstrap(
            client,
            rules,
            genesis,
            storage,
            vec![peer.clone()],
            options(),
        )
        .await;
        let error = first.err().expect("the tail found no pinned peer");
        assert!(
            error.to_string().contains("could not be reached"),
            "the tail ends for peers that could not be reached: {error}"
        );
        let (rules, genesis) = manifest.build().unwrap();
        assert_eq!(
            ChainStore::begin_session(client, rules, genesis)
                .unwrap()
                .automatic_snapshot_recovery_target()
                .unwrap(),
            AutomaticSnapshotRecoveryTarget::Resume,
            "the checked snapshot stays staged"
        );
        let installed = newest_package(provider);

        // Meanwhile the provider passes more epoch ends, as the network does, and writes their
        // packages.
        let chain = source.chain_store().unwrap();
        let mut passed = 0;
        while passed < PASSED {
            let head = source.produce().expect("the provider produces");
            let end = next_snapshot_bridge_anchor_height(chain.rules(), head.height() - 1).unwrap();
            if head.height() == end {
                store_bridge(&chain, end);
                passed += 1;
            }
        }
        let written = Instant::now();
        while newest_package(provider) < installed + PASSED * DAY_CUTS {
            assert!(
                written.elapsed() < SYNCED,
                "the provider wrote no package past {installed}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        // The next start replays the tail after the staged snapshot and syncs on from there.
        let busy = moved.busy_tail.then(|| stall_installs(&source, BUSY));
        let (rules, genesis) = manifest.build().unwrap();
        let started = try_start_compiled_mainnet_peer_bootstrap(
            client,
            rules,
            genesis,
            storage,
            vec![peer.clone()],
            options(),
        )
        .await
        .unwrap()
        .expect("the next start replays the tail of the staged snapshot");
        if let Some(busy) = busy {
            tokio::task::spawn_blocking(move || busy.join().unwrap())
                .await
                .unwrap();
        }
        let mut node = NodeHost::new(started.into_parts().0);
        assert_eq!(
            node.chain_store()
                .unwrap()
                .recovery_snapshot_anchor()
                .map(|head| head.height()),
            Some(installed),
            "it started from the package it had checked"
        );
        let mut syncing = sync(&node, client, &peer);
        // The provider goes on producing while the node catches up.
        for _ in 0..LIVE_CUTS {
            source.produce().expect("the provider produces");
        }
        if moved.restart {
            let halfway = installed + (source.head().unwrap().height() - installed) / 2;
            assert!(
                reach(&node, halfway, SYNCED).await,
                "the node syncs to {halfway} before it restarts"
            );
            stop(syncing).await;
            drop(node);
            node = opened(client, &manifest, storage).await;
            syncing = sync(&node, client, &peer);
        }
        let until = source.head().unwrap().height();
        assert!(
            reach(&node, until, SYNCED).await,
            "the node syncs to {until}, at {}",
            node.head().unwrap().height()
        );
        stop(syncing).await;
        stop(swarm).await;
        Ran {
            node: finished(&node),
            provider: finished(&source),
            chain: node.chain_store().unwrap(),
        }
    })
}

/// The height of the newest package in the provider's package folder.
fn newest_package(provider: &Path) -> u64 {
    std::fs::read_dir(provider.join(PACKAGES))
        .unwrap()
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().into_string().ok()?;
            name.strip_prefix("height-")?.parse().ok()
        })
        .max()
        .expect("the provider keeps a package")
}
