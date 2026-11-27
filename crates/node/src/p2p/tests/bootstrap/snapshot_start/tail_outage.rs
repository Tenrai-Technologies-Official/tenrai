//! The pinned peers of a fresh node can drop out between the download of its snapshot and the
//! tail it replays from them. The checked snapshot then stays staged, and the next start replays
//! the tail from it instead of syncing from genesis.

use super::*;
use crate::chain::bootstrap::AutomaticSnapshotRecoveryTarget;
use crate::chain::engine::EngineLock;
use crate::p2p::bootstrap_open::GONE_BEFORE_THE_TAIL;

#[test]
fn a_snapshot_whose_tail_peers_were_gone_starts_on_the_next_try() {
    trace();
    let provider = provider();
    let (_, genesis) = funded().manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let client = directory("snapshot-start-tail-outage");
    let (served, started) = (provider.clone(), client.clone());
    let ran = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || gone_then_back(&served, &started))
        .unwrap()
        .join()
        .unwrap();
    ran.matches_the_provider();
    let _ = std::fs::remove_dir_all(client);
    let _ = std::fs::remove_dir_all(provider);
}

fn gone_then_back(provider: &Path, client: &Path) -> Ran {
    let manifest = funded().manifest;
    let storage = StorageConfig::pruned(1).unwrap();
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
        let target = ChainStore::begin_session(client, rules, genesis)
            .unwrap()
            .automatic_snapshot_recovery_target()
            .unwrap();
        assert_eq!(
            target,
            AutomaticSnapshotRecoveryTarget::Resume,
            "the checked snapshot stays staged"
        );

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
        let node = NodeHost::new(started.into_parts().0);
        let chain = node.chain_store().unwrap();
        assert!(
            chain.recovery_snapshot_anchor().is_some(),
            "it started from the package"
        );
        let syncing = sync(&node, client, &peer);
        let until = source.head().unwrap().height();
        assert!(
            reach(&node, until, SYNCED).await,
            "the node syncs to {until}"
        );
        stop(syncing).await;
        stop(swarm).await;
        Ran {
            node: finished(&node),
            provider: finished(&source),
            chain,
        }
    })
}
