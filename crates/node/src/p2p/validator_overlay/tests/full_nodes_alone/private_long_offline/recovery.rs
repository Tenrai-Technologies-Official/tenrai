use super::*;
use crate::chain::bootstrap::ChainStoreError;
use crate::chain::snapshot_slot::SnapshotSlotError;

pub(super) struct Follower {
    host: Option<NodeHost>,
    syncing: Option<JoinHandle<()>>,
    path: PathBuf,
    pub(super) peer: SwarmPeer,
    pub(super) storage: StorageConfig,
}

impl Follower {
    pub(super) async fn start(
        fixture: &Fixture,
        path: PathBuf,
        listen: Multiaddr,
        storage: StorageConfig,
        provider: bool,
    ) -> Self {
        let host = open_after_drain(&path, &fixture.manifest, storage).await;
        let peer = peer_entry(&path, &listen);
        let mut settings = config(
            vec![listen.clone()],
            fixture.public_peers(),
            "standard",
            true,
        );
        if provider {
            settings.serve_snapshot_packages(path.join("snapshots"));
        }
        let (node, dir) = (host.clone(), path.clone());
        let syncing = tokio::spawn(async move {
            run_public_swarm(node, dir, settings).await.unwrap();
        });
        listening(&listen).await;
        Self {
            host: Some(host),
            syncing: Some(syncing),
            path,
            peer,
            storage,
        }
    }

    pub(super) fn stopped(path: PathBuf, listen: &Multiaddr, storage: StorageConfig) -> Self {
        Self {
            host: None,
            syncing: None,
            peer: peer_entry(&path, listen),
            path,
            storage,
        }
    }

    pub(super) fn node(&self) -> &NodeHost {
        self.host.as_ref().expect("an open follower")
    }

    pub(super) async fn at(&self, height: u64) {
        assert!(
            reach(self.node(), height, SYNCED).await,
            "follower did not reach {height}"
        );
        if let Some(syncing) = &self.syncing {
            assert!(!syncing.is_finished(), "follower transport exited");
        }
    }

    pub(super) fn follow(&mut self, peer: &SwarmPeer) {
        assert!(self.syncing.is_none());
        self.syncing = Some(sync(self.node(), &self.path, peer));
    }

    pub(super) async fn stop(&mut self) {
        if let Some(syncing) = self.syncing.take() {
            stop(syncing).await;
        }
        // Dropping this real owner is necessary: a cancelled public future alone is no unlock.
        drop(self.host.take());
    }

    pub(super) async fn reopen(&mut self, fixture: &Fixture) {
        assert!(self.host.is_none() && self.syncing.is_none());
        self.host = Some(open_after_drain(&self.path, &fixture.manifest, self.storage).await);
    }

    pub(super) async fn handoff(
        &mut self,
        fixture: &Fixture,
        selected: &SwarmPeer,
        old: FinalizedHead,
    ) {
        let rows = capture(self.node()).rows;
        let mut notices = self.node().subscribe_history_recovery();
        self.follow(selected);
        let notice = tokio::time::timeout(PHASE, notices.recv())
            .await
            .expect("the old Full/Pruned node must notice the actual peer history gap")
            .unwrap();
        assert_eq!(notice.local_head, old);
        assert_eq!(notice.first_unserved_height, old.height() + 1);
        assert_eq!(
            self.node().head().unwrap(),
            old,
            "no partial or empty-range success advances the old node"
        );
        assert_eq!(
            capture(self.node()).rows,
            rows,
            "the nonempty private database remains selected before handoff"
        );
        self.stop().await;
        let (rules, genesis) = fixture.manifest.build().unwrap();

        // Ordinary automatic-fresh startup must detect this EXISTING database and leave it.
        let ordinary = crate::try_start_compiled_mainnet_peer_bootstrap(
            &self.path,
            rules,
            genesis.clone(),
            self.storage,
            vec![selected.clone()],
            options(),
        )
        .await
        .unwrap();
        assert!(
            ordinary.is_none(),
            "a previously initialized node is not a fresh genesis fallback"
        );
        self.reopen(fixture).await;
        assert_eq!(self.node().head().unwrap(), old);
        assert_eq!(capture(self.node()).rows, rows);
        self.stop().await;

        // Use tenraid's preserving recovery path after the notice.
        // Peer pins authenticate the transport.
        // The test genesis and certified bridges authenticate the snapshot.
        let replacement = tokio::time::timeout(
            SYNCED,
            crate::try_start_history_handoff_peer_bootstrap(
                &self.path,
                rules,
                genesis,
                self.storage,
                vec![selected.clone()],
                options(),
            ),
        )
        .await
        .expect("bounded existing-store verified snapshot handoff")
        .unwrap()
        .expect("a Full/Pruned provider must serve a bridge-verified newer snapshot and raw tail");
        let host = NodeHost::new(replacement.into_parts().0);
        let chain = host.chain_store().unwrap();
        let snapshot = chain
            .recovery_snapshot_anchor()
            .expect("the same old directory selected a recovered slot");
        assert!(snapshot.height() > old.height() + MAX_TRANSACTION_VALIDITY_CUTS);
        assert_eq!(
            chain.storage_status().unwrap().body_history_floor,
            snapshot.height() + 1
        );
        assert!(!chain.storage_status().unwrap().archive_capable);
        assert_eq!(
            capture(&host).rows,
            rows,
            "old records/capsules/spends crossed the snapshot protocol in full"
        );
        println!(
            "existing private store {} -> certified snapshot {} -> raw tail {} via {}",
            old.height(),
            snapshot.height(),
            host.head().unwrap().height(),
            selected.peer_id
        );
        drop(chain);
        self.host = Some(host);
        self.follow(selected);
    }
}

async fn open_after_drain(
    path: &Path,
    manifest: &GenesisManifest,
    storage: StorageConfig,
) -> NodeHost {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match ChainStore::open_with_storage_mode(path, manifest, storage) {
            Ok(chain) => {
                return NodeHost::new(Arc::new(EngineLock::new(
                    CutEngine::new(chain, Vec::new()).unwrap(),
                )));
            }
            Err(ChainStoreError::SnapshotSlot(SnapshotSlotError::DataDirectoryBusy))
                if Instant::now() < deadline =>
            {
                sleep(Duration::from_millis(50)).await
            }
            Err(error) => panic!("normal existing-store reopen failed: {error}"),
        }
    }
}

pub(super) struct Network {
    pub(super) nodes: Vec<Option<Running>>,
    pub(super) pruned: Follower,
    retentions: Vec<Retention>,
}

impl Network {
    pub(super) fn of(
        nodes: Vec<Option<Running>>,
        pruned: Follower,
        retentions: Vec<Retention>,
    ) -> Self {
        Self {
            nodes,
            pruned,
            retentions,
        }
    }

    pub(super) async fn start(phases: &mut Phases, fixture: &Fixture) -> Self {
        let nodes = (0..3)
            .map(|index| Some(fixture.start(index)))
            .collect::<Vec<_>>();
        let pruned = Follower::start(
            fixture,
            phases.path("pruned-provider"),
            phases.address("pruned-provider"),
            StorageConfig::pruned(2).unwrap(),
            true,
        )
        .await;
        let mut retentions = nodes
            .iter()
            .flatten()
            .map(|running| Retention::start(&running.node, fixture.storage))
            .collect::<Vec<_>>();
        retentions.push(Retention::start(pruned.node(), pruned.storage));
        Self::of(nodes, pruned, retentions)
    }

    pub(super) fn providers(&self) -> Vec<NodeHost> {
        let mut providers = self
            .nodes
            .iter()
            .flatten()
            .map(|running| running.node.clone())
            .collect::<Vec<_>>();
        providers.push(self.pruned.node().clone());
        providers
    }

    pub(super) async fn stop(mut self) {
        for retention in self.retentions.drain(..) {
            retention.stop().await;
        }
        self.pruned.stop().await;
        for running in self.nodes.iter_mut().filter_map(Option::take) {
            running.stop().await;
        }
    }
}
