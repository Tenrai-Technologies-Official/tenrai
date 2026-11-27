use super::source::{Below, SourceError};
use super::*;
use crate::StorageConfig;
use crate::chain::bootstrap::{ChainStore, history_store_path};
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to};
use crate::chain::snapshot_fixture::restore_snapshot;
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::resync_tests::{peer_entry, spawn_swarm, stop};
use crate::p2p::saturated::{Corpus, copy_tree, prepare_cached, served_image};
use crate::p2p::swarm_socket_tests::{Transport, exclusive, listen_addr, open, runtime};
use std::fs;
use tenrai_traidag::{ParentSet, WorkBody, tsp2::cut_items::Tsp2ItemId};

/// Serves a fixed history, as one peer would.
struct FixedHistory {
    from: PeerId,
    cuts: Vec<CutAnnouncement>,
    bodies: BTreeMap<Hash384, RawWorkPayload>,
    items: BTreeMap<Tsp2ItemId, Vec<u8>>,
    refused: Vec<PeerId>,
}

impl Below for FixedHistory {
    async fn cuts(
        &mut self,
        _: &NodeHost,
        head: FinalizedHead,
        maximum: u16,
    ) -> Result<(PeerId, Vec<CutAnnouncement>), SourceError> {
        let cuts = self
            .cuts
            .iter()
            .filter(|cut| cut.candidate.commitment().height() > head.height())
            .take(usize::from(maximum))
            .cloned()
            .collect::<Vec<_>>();
        if cuts.is_empty() || self.refused.contains(&self.from) {
            return Err(SourceError::Unavailable);
        }
        Ok((self.from, cuts))
    }

    async fn work(
        &mut self,
        _: PeerId,
        ids: &[Hash384],
    ) -> Result<BTreeMap<Hash384, RawWorkPayload>, SourceError> {
        ids.iter()
            .map(|id| {
                self.bodies
                    .get(id)
                    .cloned()
                    .map(|body| (*id, body))
                    .ok_or(SourceError::Unavailable)
            })
            .collect()
    }

    async fn private_items(
        &mut self,
        _: PeerId,
        ids: &[Tsp2ItemId],
    ) -> Result<Vec<(Tsp2ItemId, Vec<u8>)>, SourceError> {
        ids.iter()
            .map(|id| {
                self.items
                    .get(id)
                    .cloned()
                    .map(|bytes| (*id, bytes))
                    .ok_or(SourceError::Unavailable)
            })
            .collect()
    }

    fn refuse(&mut self, from: PeerId) {
        self.refused.push(from);
    }
}

/// A node started from a snapshot of a source chain, both in one test directory.
struct Fixture {
    root: PathBuf,
    target: PathBuf,
    genesis: GenesisState,
    manifest: GenesisManifest,
    source: NodeHost,
    live: NodeHost,
}

/// Only an archive checks the history below its snapshot: the others would let it go again.
pub(super) fn archive() -> StorageConfig {
    StorageConfig {
        mode: StorageMode::Archive,
        ..StorageConfig::default()
    }
}

impl Fixture {
    fn new(label: &str, anchor: u64) -> Self {
        Self::with_storage(label, anchor, archive())
    }

    fn with_storage(label: &str, anchor: u64, storage: StorageConfig) -> Self {
        let root = directory(label);
        let target = root.join("target");
        let (_, genesis) = manifest().build().unwrap();
        let source = source_chain(&root.join("source"), anchor, [7; 40]);
        let chain = restore_snapshot(
            &source,
            genesis.clone(),
            &target,
            &root.join("package"),
            storage,
        );
        assert_eq!(
            chain.recovery_snapshot_anchor().unwrap().height(),
            anchor,
            "the node starts from the snapshot"
        );
        Self {
            root,
            target,
            genesis,
            manifest: manifest(),
            source: host(source),
            live: host(CutEngine::new(chain, Vec::new()).unwrap()),
        }
    }

    fn check<B: Below>(&self, below: B) -> HistoryCheck<B> {
        HistoryCheck::open(
            self.live.clone(),
            self.target.clone(),
            &self.genesis,
            below,
            None,
        )
        .unwrap()
        .expect("a node on a snapshot checks its history")
    }

    /// The source chain grows by `cuts` and the live node follows it.
    fn grow(&self, cuts: u64) {
        {
            let engine = self.source.shared_engine();
            let mut engine = engine.write().unwrap();
            for _ in 0..cuts {
                let next = engine.chain().finalized_head().unwrap().height() + 1;
                mine_to(&mut engine, next, [7; 40], 1);
                engine.advance().unwrap();
            }
        }
        follow(&self.live, &self.source);
    }

    /// Everything the source holds up to `height`, served by one peer.
    fn history(&self, height: u64) -> FixedHistory {
        history_of(&self.source, height)
    }

    /// Stops the live node and opens its data directory as the next start does.
    fn restart(self) -> (ChainStore, PathBuf) {
        self.restart_with(archive())
    }

    fn restart_with(self, storage: StorageConfig) -> (ChainStore, PathBuf) {
        let Self {
            root,
            target,
            live,
            manifest,
            ..
        } = self;
        drop(live);
        (
            ChainStore::open_with_storage_mode(&target, &manifest, storage).unwrap(),
            root,
        )
    }
}

fn host(engine: CutEngine) -> NodeHost {
    NodeHost::new(Arc::new(EngineLock::new(engine)))
}

/// A development chain of `height` cuts with one mined block per cut.
fn source_chain(path: &Path, height: u64, reward: [u8; 40]) -> CutEngine {
    let mut source = engine(&path.to_path_buf());
    source.advance().unwrap();
    while source.chain().finalized_head().unwrap().height() < height {
        let next = source.chain().finalized_head().unwrap().height() + 1;
        mine_to(&mut source, next, reward, 0);
        source.advance().unwrap();
    }
    source
}

/// Installs the source's later cuts on the live node, as its sync does.
fn follow(live: &NodeHost, source: &NodeHost) {
    let from = live.head().unwrap().height() + 1;
    for cut in source.cuts_from(from, usize::MAX).unwrap() {
        let cut_id = cut.candidate.id();
        let height = cut.candidate.commitment().height();
        for id in live.missing_work(&cut).unwrap() {
            let work = source.work(id).unwrap().unwrap();
            live.submit_sync_work(cut_id, work.header, work.body, height)
                .unwrap();
        }
        let named: Vec<Tsp2ItemId> = cut.private.ids().collect();
        for (id, bytes) in source.private_items(&named, usize::MAX).unwrap() {
            live.admit_private_item(id, &bytes).unwrap();
        }
        live.submit_cut(cut).unwrap();
    }
}

fn history_of(source: &NodeHost, height: u64) -> FixedHistory {
    let cuts = source
        .cuts_from(1, usize::try_from(height).unwrap())
        .unwrap();
    assert_eq!(cuts.len() as u64, height);
    let mut bodies = BTreeMap::new();
    let mut items = BTreeMap::new();
    for cut in &cuts {
        let ids = cut.registrations.iter().copied().chain(
            cut.availability_receipt
                .outcome()
                .descriptors()
                .iter()
                .map(|descriptor| descriptor.block_id()),
        );
        for id in ids {
            if let Some(work) = source.work(id).unwrap() {
                bodies.insert(id, work);
            }
        }
        let named: Vec<Tsp2ItemId> = cut.private.ids().collect();
        items.extend(source.private_items(&named, usize::MAX).unwrap());
    }
    FixedHistory {
        from: PeerId::random(),
        cuts,
        bodies,
        items,
        refused: Vec::new(),
    }
}

/// Steps the check until `done`, without its pauses.
async fn drive<B: Below>(check: &mut HistoryCheck<B>, done: impl Fn(&HistoryCheck<B>) -> bool) {
    for _ in 0..400 {
        if done(check) {
            return;
        }
        if check.step().await.unwrap() == Progress::Finished {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(done(check), "the history check did not get there");
}

fn replayed<B>(check: &HistoryCheck<B>) -> u64 {
    check.history.head().unwrap().height()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_snapshot_node_checks_its_history_and_uses_it_from_the_next_start() {
    let fixture = Fixture::new("history-check", 5);
    fixture.grow(2);
    let mut check = fixture.check(fixture.history(5));
    assert_eq!(check.journal.phase(), HistoryCheckPhase::Replaying);
    assert_eq!(
        fixture.live.history_check(),
        Some(HistoryCheckReport {
            phase: HistoryCheckPhase::Replaying,
            snapshot_height: 5,
            checked_height: Some(0),
        })
    );

    drive(&mut check, |check| replayed(check) == 5).await;
    assert_eq!(check.journal.phase(), HistoryCheckPhase::Replaying);
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Verified && replayed(check) == 7
    })
    .await;
    assert_eq!(
        fixture.live.history_check(),
        Some(HistoryCheckReport {
            phase: HistoryCheckPhase::Verified,
            snapshot_height: 5,
            checked_height: Some(7),
        })
    );

    // The live node goes on while the check follows it.
    fixture.grow(2);
    drive(&mut check, |check| replayed(check) == 9).await;
    let head = check.history.head().unwrap();
    assert_eq!(head, fixture.live.head().unwrap());
    assert_eq!(
        history_journal::read(&fixture.target)
            .unwrap()
            .unwrap()
            .phase(),
        HistoryCheckPhase::Verified
    );
    let slot = check.journal.slot_id();
    drop(check);

    let target = fixture.target.clone();
    let (reopened, root) = fixture.restart();
    assert_eq!(reopened.finalized_head().unwrap(), head);
    assert!(reopened.recovery_snapshot_anchor().is_none());
    assert_eq!(reopened.storage_status().unwrap().body_history_floor, 0);
    assert_eq!(reopened.sync_history_anchor_floor().unwrap(), 0);
    assert!(reopened.database_path().ends_with("traidag.rocks"));
    assert!(history_journal::read(&target).unwrap().is_none());
    assert!(!history_store_path(&target, slot).exists());
    let reopened = host(CutEngine::new(reopened, Vec::new()).unwrap());
    assert_eq!(
        reopened.cuts_from(1, 9).unwrap().len(),
        9,
        "the checked history below the snapshot is served"
    );
    drop(reopened);
    let _ = fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_check_resumes_from_its_replayed_head() {
    let fixture = Fixture::new("history-check-restart", 6);
    let mut check = fixture.check(fixture.history(6));
    drive(&mut check, |check| replayed(check) >= 3).await;
    let head = check.history.head().unwrap();
    let slot = check.journal.slot_id();
    drop(check);

    let mut check = fixture.check(fixture.history(6));
    assert_eq!(check.journal.slot_id(), slot);
    assert_eq!(check.history.head().unwrap(), head);
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Verified
    })
    .await;
    drop(check);
    let (_, root) = fixture.restart();
    let _ = fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_that_does_not_continue_the_history_is_refused() {
    let fixture = Fixture::new("history-check-foreign-cut", 4);
    let other = host(source_chain(&fixture.root.join("other"), 4, [9; 40]));
    let mut damaged = fixture.history(4);
    let foreign = history_of(&other, 4);
    damaged.cuts[2] = foreign.cuts[2].clone();
    let mut check = fixture.check(damaged);
    for _ in 0..20 {
        let _ = check.step().await.unwrap();
    }
    assert_eq!(
        replayed(&check),
        2,
        "nothing after the damaged cut is installed"
    );
    assert_eq!(check.journal.phase(), HistoryCheckPhase::Replaying);
    assert_eq!(check.below.refused.len(), 1);

    check.below = fixture.history(4);
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Verified
    })
    .await;
    drop(check);
    drop(other);
    let (_, root) = fixture.restart();
    let _ = fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_that_does_not_match_its_certified_header_is_refused() {
    let fixture = Fixture::new("history-check-damaged-body", 4);
    let mut damaged = fixture.history(4);
    let rules = fixture.live.rules().unwrap().genesis().execution_rules();
    let first = *damaged.bodies.keys().next().unwrap();
    let original = damaged.bodies[&first].clone();
    damaged.bodies.insert(
        first,
        RawWorkPayload {
            header: original.header,
            body: WorkBody::new(
                ParentSet::new(vec![Hash384([1; 48])]).unwrap(),
                Vec::new(),
                rules.work_body(),
            )
            .unwrap(),
        },
    );
    let mut check = fixture.check(damaged);
    for _ in 0..20 {
        let _ = check.step().await.unwrap();
    }
    assert!(
        replayed(&check) < 4,
        "the cut of the damaged body is not installed"
    );
    assert_eq!(check.journal.phase(), HistoryCheckPhase::Replaying);
    assert_eq!(check.below.refused.len(), 1);
    drop(check);
    let (_, root) = fixture.restart();
    let _ = fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_that_ends_on_another_cut_than_the_snapshot_is_never_used() {
    let fixture = Fixture::new("history-check-other-chain", 4);
    let other = host(source_chain(&fixture.root.join("other"), 4, [9; 40]));
    let mut check = fixture.check(history_of(&other, 4));
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Failed
    })
    .await;
    assert_eq!(check.step().await.unwrap(), Progress::Finished);
    drop(check);
    drop(other);
    let failed = Some(HistoryCheckReport {
        phase: HistoryCheckPhase::Failed,
        snapshot_height: 4,
        checked_height: None,
    });
    assert_eq!(fixture.live.history_check(), failed);
    assert_eq!(
        history_journal::read(&fixture.target)
            .unwrap()
            .unwrap()
            .phase(),
        HistoryCheckPhase::Failed
    );
    let restarted = NodeHost::new(fixture.live.shared_engine());
    assert!(
        HistoryCheck::open(
            restarted.clone(),
            fixture.target.clone(),
            &fixture.genesis,
            fixture.history(4),
            None,
        )
        .unwrap()
        .is_none(),
        "a failed check does not start again by itself"
    );
    assert_eq!(
        restarted.history_check(),
        failed,
        "a later start still shows the failed check"
    );
    drop(restarted);

    let (reopened, root) = fixture.restart();
    assert_eq!(
        reopened.recovery_snapshot_anchor().unwrap().height(),
        4,
        "the node stays on its snapshot"
    );
    assert_eq!(reopened.storage_status().unwrap().body_history_floor, 5);
    drop(reopened);
    let _ = fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_activation_cut_short_after_moving_the_store_completes_at_the_next_start() {
    let fixture = Fixture::new("history-check-activation", 3);
    let mut check = fixture.check(fixture.history(3));
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Verified
    })
    .await;
    let journal = check.journal;
    let head = check.history.head().unwrap();
    drop(check);

    let target = fixture.target.clone();
    history_journal::write(&target, journal.activating().unwrap()).unwrap();
    fs::rename(
        history_store_path(&target, journal.slot_id()),
        target.join("traidag.rocks"),
    )
    .unwrap();
    let (reopened, root) = fixture.restart();
    assert_eq!(reopened.finalized_head().unwrap(), head);
    assert!(reopened.recovery_snapshot_anchor().is_none());
    assert_eq!(reopened.storage_status().unwrap().body_history_floor, 0);
    assert!(history_journal::read(&target).unwrap().is_none());
    drop(reopened);
    let _ = fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checked_store_that_lost_its_history_starts_over_and_is_not_activated() {
    let fixture = Fixture::new("history-check-lost-store", 3);
    let mut check = fixture.check(fixture.history(3));
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Verified
    })
    .await;
    let slot = check.journal.slot_id();
    drop(check);
    fs::remove_dir_all(history_store_path(&fixture.target, slot)).unwrap();

    let check = fixture.check(fixture.history(3));
    assert_eq!(check.journal.phase(), HistoryCheckPhase::Replaying);
    assert_ne!(check.journal.slot_id(), slot);
    assert_eq!(replayed(&check), 0);
    drop(check);
    let (reopened, root) = fixture.restart();
    assert_eq!(
        reopened.recovery_snapshot_anchor().unwrap().height(),
        3,
        "nothing unchecked replaces the snapshot store"
    );
    drop(reopened);
    let _ = fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_archive_node_on_a_snapshot_becomes_archive_capable_once_its_history_is_checked() {
    let archive = archive();
    let fixture = Fixture::with_storage("history-check-archive", 4, archive);
    let status = fixture.live.storage_status().unwrap();
    assert!(!status.archive_capable);
    assert_eq!(status.body_history_floor, 5);

    let mut check = fixture.check(fixture.history(4));
    drive(&mut check, |check| {
        check.journal.phase() == HistoryCheckPhase::Verified
    })
    .await;
    drop(check);
    let (reopened, root) = fixture.restart_with(archive);
    let status = reopened.storage_status().unwrap();
    assert!(status.archive_capable, "the full archive history verifies");
    assert_eq!(status.body_history_floor, 0);
    drop(reopened);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_peer_serves_the_history_below_the_snapshot_over_the_network() {
    let _guard = exclusive();
    let root = directory("history-check-network");
    let source_path = root.join("source");
    let target = root.join("target");
    let (_, genesis) = manifest().build().unwrap();
    let source = source_chain(&source_path, 5, [7; 40]);
    let chain = restore_snapshot(
        &source,
        genesis.clone(),
        &target,
        &root.join("package"),
        archive(),
    );
    drop(source);

    runtime().block_on(async {
        let source = open(&source_path);
        let listen = listen_addr(Transport::Quic);
        let peer = peer_entry(&source_path, &listen);
        let swarm = spawn_swarm(
            source.clone(),
            source_path.clone(),
            listen,
            Vec::new(),
            "bootstrap",
        );
        let live = host(CutEngine::new(chain, Vec::new()).unwrap());
        let below = PeerSources::new(genesis.descriptor(), live.rules().unwrap(), vec![peer]);
        let mut check = HistoryCheck::open(live.clone(), target.clone(), &genesis, below, None)
            .unwrap()
            .expect("a node on a snapshot checks its history");
        let checked = tokio::time::timeout(Duration::from_secs(60), async {
            while check.journal.phase() != HistoryCheckPhase::Verified {
                match check.step().await.unwrap() {
                    Progress::Advanced => {}
                    Progress::Wait(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    Progress::Finished => panic!("the history check failed"),
                }
            }
        })
        .await;
        assert!(
            checked.is_ok(),
            "the check reaches the snapshot through the peer"
        );
        assert_eq!(replayed(&check), 5);
        drop(check);
        drop(live);
        stop(swarm).await;
        drop(source);
    });
    let _ = fs::remove_dir_all(root);
}

/// How fast a history store replays loaded cuts: TenQ from the light cache, as on a node that
/// builds no dataset, and with the epoch's full dataset.
#[test]
#[ignore = "measurement; run with --release --ignored --test-threads=1"]
fn history_check_replay_rate() {
    let shape = Corpus {
        cuts: 24,
        ..Corpus::saturated()
    };
    let prepared = prepare_cached(shape);
    let served = served_image(&prepared, shape);
    for dataset in [false, true] {
        let root = directory("history-check-rate");
        copy_tree(&served, &root.join("source"));
        let manifest = &prepared.fixture.manifest;
        let (rules, genesis) = manifest.build().unwrap();
        let source = host(
            CutEngine::new(
                ChainStore::open(root.join("source"), manifest).unwrap(),
                Vec::new(),
            )
            .unwrap(),
        );
        let head = source.head().unwrap();
        let below = history_of(&source, head.height());
        let blocks = below.bodies.len();
        let payments = below
            .bodies
            .values()
            .map(|body| body.body.transactions().len())
            .sum::<usize>();
        let history = host(
            CutEngine::new(
                ChainStore::open(root.join("history"), manifest).unwrap(),
                Vec::new(),
            )
            .unwrap(),
        );
        let threads =
            std::thread::available_parallelism().map_or(4, |threads| threads.get().min(8));
        if dataset {
            let built = Instant::now();
            runtime()
                .block_on(crate::prepare_tenq_datasets(
                    history.shared_engine(),
                    crate::TenQDatasetSettings {
                        build_threads: threads,
                        prefetch_heights: 0,
                    },
                ))
                .unwrap();
            println!(
                "TenQ dataset built in {:.1} s with {threads} threads",
                built.elapsed().as_secs_f64()
            );
        }
        let journal = HistoryJournal::replaying(
            [7; SLOT_ID_BYTES],
            genesis.descriptor(),
            rules,
            head.encode(),
        )
        .unwrap();
        let mut check = HistoryCheck {
            data_dir: root.clone(),
            live: source.clone(),
            history,
            journal,
            anchor: head,
            below,
            live_refused_at: None,
            last_progress: Instant::now(),
        };

        let started = Instant::now();
        runtime().block_on(async {
            while check.journal.phase() == HistoryCheckPhase::Replaying {
                match check.step().await.unwrap() {
                    Progress::Advanced => {}
                    Progress::Wait(_) | Progress::Finished => break,
                }
            }
        });
        let seconds = started.elapsed().as_secs_f64();
        assert_eq!(check.journal.phase(), HistoryCheckPhase::Verified);
        println!(
            "history check replay ({}): {} cuts, {blocks} blocks, {payments} payments in {seconds:.1} s: {:.2} cuts/s, {:.0} blocks/s, {:.0} payments/s",
            if dataset {
                "full dataset"
            } else {
                "light cache"
            },
            head.height(),
            head.height() as f64 / seconds,
            blocks as f64 / seconds,
            payments as f64 / seconds,
        );
        drop(check);
        drop(source);
        let _ = fs::remove_dir_all(root);
    }
}

#[path = "history_check_private.rs"]
mod private;
