use super::install::{
    CertifiedCutInstallLimits, CertifiedCutRecordLimits, ExpectedFinalizedHead, StateWrite,
};
use super::install_tests::{
    genesis, head_for, identity, initialized_store, record_with_state, request, state,
};
use super::{StateHistoryError, TraiDagStore, schema};
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{CommitBudgetLimits, CommitFootprint, LockIndexHead, StoreIdentity};
use rocksdb::IteratorMode;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::path::Path;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::patricia::maps::{BLOCK_STATUS_MAP, UTXO_MAP};
use tenrai_traidag::patricia::{
    Key, MapError, MapValue, MemoryNodeStore, Node, NodeReader, PatriciaConfig, StateMap,
    StateUpdate,
};
use tenrai_traidag::{
    AnchorNodeStore, AnchorStateRebuild, FinalizedHead, KeyRegistry, StateCommitment, ValueRoot,
};

const DOMAIN: &[u8] = b"TRAI_STATE_RELEASE_TEST";

fn key(index: u64) -> Key {
    *sha384_domain_hash(DOMAIN, &[&index.to_be_bytes()]).as_bytes()
}

fn value(index: u64) -> MapValue {
    MapValue::new(vec![(index % 251) as u8; 32], u128::from(index) + 1)
}

fn limits() -> CertifiedCutInstallLimits {
    let budget = CommitBudgetLimits::new(
        CommitFootprint::new(200_000, 256 * 1024 * 1024),
        CommitFootprint::new(8, 8_192),
    )
    .unwrap();
    let records = CertifiedCutRecordLimits::new(16_384, 16, 16, 4_096, 4_096, 128, 4_096).unwrap();
    CertifiedCutInstallLimits::new(budget, records, 8).unwrap()
}

fn with_roots(state: StateCommitment, utxo: ValueRoot, block_status: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        utxo,
        state.queue_root(),
        state.availability_queue_root(),
        block_status,
        state.validator_registry_root(),
        state.key_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
        state.proposer_priority_root(),
        state.epoch_state_root(),
        state.emission_root(),
        state.emission_accounting_root(),
        state.daa_root(),
        state.settlement_root(),
        state.compute_root(),
        state.params_hash(),
    )
    .with_attendance_root(state.attendance_root())
}

/// A chain of cuts whose UTXO and block status roots are real maps.
struct Chain {
    store: Option<TraiDagStore>,
    identity: StoreIdentity,
    utxos: StateMap,
    statuses: StateMap,
    /// Every node ever built, to tell what each height's state holds.
    built: MemoryNodeStore,
    head: ExpectedFinalizedHead,
    previous: Hash384,
    roots: Vec<(Hash384, Hash384)>,
    /// Checks each new state ahead of its install, as a validator does while the votes run.
    precheck: bool,
    /// Expires old releases between installs, as the job does, instead of within them.
    deferred: bool,
    /// Holds that job back: cuts are installed and nothing else.
    holding: bool,
    /// Retain cache updates for the test to apply later.
    cache_later: bool,
    later: Vec<crate::InstalledNodes>,
    /// Runs with the ids of a cut's state nodes once they were checked and before they are
    /// written, where a check and its install are apart.
    after_check: Option<AfterCheck>,
}

/// What a test does between the check of a cut's state nodes and their write.
type AfterCheck = Box<dyn FnMut(&TraiDagStore, &[Hash384])>;

impl Chain {
    fn open(path: &Path) -> Self {
        let identity = identity();
        Self::on(initialized_store(path, identity), identity)
    }

    fn on(store: TraiDagStore, identity: StoreIdentity) -> Self {
        let head = genesis(identity);
        Self {
            store: Some(store),
            identity,
            utxos: StateMap::new(UTXO_MAP),
            statuses: StateMap::new(BLOCK_STATUS_MAP),
            built: MemoryNodeStore::default(),
            previous: FinalizedHead::decode_record(head.as_bytes())
                .unwrap()
                .cut_id(),
            head,
            roots: vec![(UTXO_MAP.empty_root(), BLOCK_STATUS_MAP.empty_root())],
            precheck: false,
            deferred: false,
            holding: false,
            cache_later: false,
            later: Vec::new(),
            after_check: None,
        }
    }

    fn store(&self) -> &TraiDagStore {
        self.store.as_ref().unwrap()
    }

    fn reopen(&mut self, path: &Path) {
        self.store = None;
        self.store = Some(TraiDagStore::open(path, self.identity).unwrap());
    }

    fn height(&self) -> u64 {
        self.roots.len() as u64 - 1
    }

    fn change(
        map: &mut StateMap,
        built: &mut MemoryNodeStore,
        insert: &[u64],
        remove: &[u64],
    ) -> Vec<(Hash384, Vec<u8>)> {
        let mut overlay = map.overlay(&*built);
        for index in remove {
            overlay.remove(key(*index)).unwrap();
        }
        for index in insert {
            overlay.put(key(*index), value(*index)).unwrap();
        }
        let update = overlay.finish().unwrap();
        let nodes = update
            .nodes()
            .map(|(id, bytes)| (id, bytes.to_vec()))
            .collect();
        *map = map.apply(&update).unwrap();
        built.apply(map, update).unwrap();
        nodes
    }

    /// Installs the next cut, every other one the checked way the node takes, and expires old
    /// releases between installs as the job does when the chain defers them.
    fn cut(&mut self, utxo: (&[u64], &[u64]), status: (&[u64], &[u64])) {
        self.install(utxo, status);
        let height = self.height();
        if self.deferred && !self.holding {
            assert!(self.complete(height), "the install lost a node at {height}");
            self.store().expire_deferred_for_test();
        }
        assert!(self.complete(height), "the head lost a node at {height}");
        assert!(
            !self.store().state_history.holds_prechecked(),
            "the install took its check"
        );
    }

    /// Installs the next cut and nothing else.
    fn install(&mut self, utxo: (&[u64], &[u64]), status: (&[u64], &[u64])) {
        let mut nodes = Self::change(&mut self.utxos, &mut self.built, utxo.0, utxo.1);
        nodes.extend(Self::change(
            &mut self.statuses,
            &mut self.built,
            status.0,
            status.1,
        ));
        let total = self.utxos.total(&self.built).unwrap();
        self.install_nodes(nodes, total);
    }

    fn install_nodes(&mut self, mut nodes: Vec<(Hash384, Vec<u8>)>, utxo_total: u128) {
        nodes.sort_by_key(|(id, _)| *id);
        nodes.dedup_by_key(|(id, _)| *id);
        let writes = nodes
            .into_iter()
            .map(|(id, bytes)| StateWrite::new(id, bytes))
            .collect::<Vec<_>>();
        let height = self.height() + 1;
        let state = with_roots(
            state(
                height,
                self.identity.chain_id(),
                self.identity.params_hash(),
                20,
            ),
            ValueRoot::new(self.utxos.root(), utxo_total),
            self.statuses.root(),
        );
        let ids = writes.iter().map(StateWrite::key).collect::<Vec<_>>();
        if self.precheck {
            assert!(
                self.store()
                    .precheck_install_state(
                        self.head.as_bytes(),
                        &state.encode(),
                        writes.as_slice().into(),
                    )
                    .unwrap()
            );
            self.checked(&ids);
        }
        let record = record_with_state(self.identity, self.previous, height, 20, state);
        let install = request(
            record.clone(),
            self.head.clone(),
            writes,
            Vec::new(),
            Vec::new(),
        );
        if height.is_multiple_of(2) {
            let checked = self.store().check_certified_cut(install, limits()).unwrap();
            if !self.precheck {
                self.checked(&ids);
            }
            if self.cache_later {
                let (_, nodes) = self
                    .store()
                    .install_checked_cut_cached_later(checked)
                    .unwrap();
                self.later.push(nodes);
            } else {
                self.store().install_checked_cut(&checked).unwrap();
            }
        } else {
            self.store()
                .install_certified_cut(&install, limits())
                .unwrap();
        }
        self.previous = record.cut_id();
        self.head = head_for(&record);
        self.roots.push((self.utxos.root(), self.statuses.root()));
    }

    fn checked(&mut self, ids: &[Hash384]) {
        if let (Some(after_check), Some(store)) = (self.after_check.as_mut(), self.store.as_ref()) {
            after_check(store, ids);
        }
    }

    fn reachable(&self, config: PatriciaConfig, root: Hash384) -> BTreeSet<Hash384> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![root];
        while let Some(id) = pending.pop() {
            if id == config.empty_root() || !seen.insert(id) {
                continue;
            }
            let bytes = self.built.node_bytes(id).unwrap();
            match Node::decode(config, id, bytes).unwrap() {
                Node::Leaf { .. } => {}
                Node::Branch { left, right, .. } => {
                    pending.push(left.hash);
                    pending.push(right.hash);
                }
                Node::Extension { child, .. } => pending.push(child.hash),
            }
        }
        seen
    }

    fn nodes_at(&self, height: u64) -> BTreeSet<Hash384> {
        let (utxo, status) = self.roots[height as usize];
        let mut nodes = self.reachable(UTXO_MAP, utxo);
        nodes.extend(self.reachable(BLOCK_STATUS_MAP, status));
        nodes
    }

    fn stored(&self, id: Hash384) -> bool {
        self.store()
            .db
            .get_cf(
                &self.store().cf(schema::CF_STATE_NODE).unwrap(),
                id.as_bytes(),
            )
            .unwrap()
            .is_some()
    }

    fn complete(&self, height: u64) -> bool {
        self.nodes_at(height).into_iter().all(|id| self.stored(id))
    }

    fn utxos_complete(&self, height: u64) -> bool {
        self.reachable(UTXO_MAP, self.roots[height as usize].0)
            .into_iter()
            .all(|id| self.stored(id))
    }

    /// The release bookkeeping; the anchor changes kept in the same column are not part of it.
    fn release_entries(&self) -> usize {
        self.store()
            .db
            .iterator_cf(
                &self.store().cf(schema::CF_STATE_RELEASE).unwrap(),
                IteratorMode::Start,
            )
            .filter(|entry| entry.as_ref().unwrap().0.first() != Some(&b'c'))
            .count()
    }

    /// Cuts that spend and create outputs and settle blocks, each letting the store keep only
    /// `keep` states below the head.
    fn busy_cuts(&mut self, first: u64, cuts: u64, keep: u64) {
        for step in first..first + cuts {
            self.cut(
                (
                    &[1_000 + step * 3, 1_001 + step * 3, 1_002 + step * 3],
                    &[step * 2, step * 2 + 1],
                ),
                (&[5_000 + step], &[step]),
            );
            let height = self.height();
            self.store()
                .retain_state_history_from(height.saturating_sub(keep), 0);
        }
    }
}

#[test]
fn a_check_ahead_of_every_install_leaves_the_same_states_and_releases() {
    let paths = [
        test_directory("state-release-plain"),
        test_directory("state-release-prechecked"),
    ];
    let mut chains = paths.each_ref().map(|path| Chain::open(path));
    chains[1].precheck = true;
    for chain in &mut chains {
        chain.store().keep_recent_state_history_for_test();
        chain.cut(
            (&(0..64).collect::<Vec<_>>(), &[]),
            (&(0..16).collect::<Vec<_>>(), &[]),
        );
        chain.busy_cuts(0, 12, 3);
    }
    let [plain, checked] = &chains;
    assert_eq!(
        plain.store().state_history_floor(),
        checked.store().state_history_floor()
    );
    assert_eq!(plain.release_entries(), checked.release_entries());
    for height in 0..=plain.height() {
        let nodes = plain.nodes_at(height);
        assert_eq!(nodes, checked.nodes_at(height));
        let stored = |chain: &Chain| nodes.iter().filter(|id| chain.stored(**id)).count();
        assert_eq!(stored(plain), stored(checked), "height {height}");
    }

    // A check for another head is not kept, and the install runs every check itself.
    assert!(
        !checked
            .store()
            .precheck_install_state(&[0; 8], &[0; 8], Vec::new().into())
            .unwrap()
    );
    assert!(!checked.store().state_history.holds_prechecked());
    drop(chains);
    for path in paths {
        remove_test_directory(path);
    }
}

#[test]
fn a_released_node_goes_once_no_kept_state_needs_it() {
    let path = test_directory("state-release-floor");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 12, 3);

    let floor = chain.store().state_history_floor();
    assert_eq!(floor, chain.height() - 1 - 3);
    let kept = (floor..=chain.height())
        .flat_map(|height| chain.nodes_at(height))
        .collect::<BTreeSet<_>>();
    let dropped = (0..floor)
        .flat_map(|height| chain.nodes_at(height))
        .filter(|id| !kept.contains(id))
        .collect::<BTreeSet<_>>();
    assert!(!dropped.is_empty());
    assert!(
        kept.iter().all(|id| chain.stored(*id)),
        "a kept state lost a node"
    );
    assert!(
        dropped.iter().all(|id| !chain.stored(*id)),
        "a node only states below the floor held is still there"
    );
    assert!(
        chain.release_entries() <= 2 * (chain.height() - floor + 2) as usize,
        "the log keeps a list per height, not an entry per node"
    );
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_view_reads_a_state_the_store_deleted_after_it_was_taken() {
    let path = test_directory("state-release-view");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    let viewed = chain.height();
    let nodes = chain.nodes_at(viewed);
    let store = chain.store().clone();
    let view = store.read_view();
    chain.busy_cuts(0, 12, 3);
    assert!(
        !chain.complete(viewed),
        "the store deleted part of the state at {viewed}"
    );
    for id in &nodes {
        assert!(
            store
                .get_value_uncached(schema::CF_STATE_NODE, id.as_bytes(), Some(&view))
                .unwrap()
                .is_some(),
            "the view still reads {id:?}"
        );
    }
    drop(view);
    assert!(
        nodes.iter().any(|id| store
            .get_value_uncached(schema::CF_STATE_NODE, id.as_bytes(), None)
            .unwrap()
            .is_none()),
        "without the view the deleted nodes are gone"
    );
    drop((store, chain));
    remove_test_directory(path);
}

#[test]
fn a_long_read_waits_while_a_cut_is_in_the_store_and_not_otherwise() {
    let path = test_directory("state-release-step-aside");
    let store = initialized_store(&path, identity());
    let started = std::time::Instant::now();
    store.step_aside_for_cuts();
    assert!(started.elapsed() < std::time::Duration::from_millis(50));

    store
        .cuts_in_store
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    let leaving = {
        let store = store.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            store
                .cuts_in_store
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        })
    };
    let started = std::time::Instant::now();
    store.step_aside_for_cuts();
    assert!(started.elapsed() >= std::time::Duration::from_millis(100));
    leaving.join().unwrap();
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_subtree_that_comes_back_after_a_restart_keeps_its_nodes() {
    let path = test_directory("state-release-return-restart");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut((&(0..32).collect::<Vec<_>>(), &[]), (&[0], &[]));
    chain.cut((&[500], &[]), (&[1], &[]));
    chain.store().retain_state_history_from(1, 0);
    chain.reopen(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.store().retain_state_history_from(1, 0);
    chain.cut((&[], &[500]), (&[2], &[]));
    assert_eq!(chain.roots[3].0, chain.roots[1].0);
    for step in 3..12 {
        chain.cut((&[], &[]), (&[step], &[step - 3]));
        let height = chain.height();
        chain.store().retain_state_history_from(height - 1, 0);
    }

    assert!(chain.store().state_history_floor() > 3);
    assert!(
        chain.utxos_complete(1),
        "the outputs that came back after the restart lost a node"
    );
    assert!(!chain.utxos_complete(2));
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_subtree_that_comes_back_keeps_its_nodes() {
    let path = test_directory("state-release-return");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut((&(0..32).collect::<Vec<_>>(), &[]), (&[0], &[]));
    chain.cut((&[500], &[]), (&[1], &[]));
    chain.store().retain_state_history_from(1, 0);
    chain.cut((&[], &[500]), (&[2], &[]));
    assert_eq!(chain.roots[3].0, chain.roots[1].0);
    for step in 3..12 {
        chain.cut((&[], &[]), (&[step], &[step - 3]));
        let height = chain.height();
        chain.store().retain_state_history_from(height - 1, 0);
    }

    assert!(chain.store().state_history_floor() > 3);
    assert!(
        chain.utxos_complete(1),
        "the outputs that came back lost a node"
    );
    assert!(
        !chain.utxos_complete(2),
        "the dropped output's path is still there"
    );
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn an_archive_keeps_every_state() {
    let path = test_directory("state-release-archive");
    let mut chain = Chain::open(&path);
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 10, 1);

    assert_eq!(chain.store().state_history_floor(), 0);
    for height in 0..=chain.height() {
        assert!(chain.complete(height));
    }
    assert_eq!(chain.release_entries(), 0);
    // An archive still keeps what the cuts the engine reads changed, so it writes packages like
    // any node.
    let below_head = chain.height() - 1;
    assert!(
        chain
            .store()
            .anchor_changes_at(below_head, None)
            .unwrap()
            .is_some()
    );
    assert!(chain.store().anchor_changes_at(1, None).unwrap().is_none());
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_pin_holds_the_floor_until_it_is_dropped() {
    let path = test_directory("state-release-pin");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 2, 1);
    let pinned = chain.store().clone();
    let pin = pinned.pin_state_history(2).unwrap();
    chain.busy_cuts(2, 8, 1);
    assert_eq!(chain.store().state_history_floor(), 2);
    for height in 2..=chain.height() {
        assert!(chain.complete(height));
    }

    drop(pin);
    chain.busy_cuts(10, 3, 1);
    let floor = chain.store().state_history_floor();
    assert!(floor > 2);
    assert!(!chain.complete(2));
    assert!(matches!(
        chain.store().pin_state_history(floor - 1),
        Err(StateHistoryError::Released { height, floor: kept }) if height == floor - 1 && kept == floor
    ));
    drop(chain.store().pin_state_history(floor).unwrap());
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn the_floor_and_the_release_log_survive_a_restart() {
    let path = test_directory("state-release-restart");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 6, 2);
    let floor = chain.store().state_history_floor();
    let entries = chain.release_entries();
    assert!(floor > 0 && entries > 0);

    chain.reopen(&path);
    assert_eq!(chain.store().state_history_floor(), floor);
    assert_eq!(chain.release_entries(), entries);

    chain.store().keep_recent_state_history_for_test();
    chain.busy_cuts(6, 6, 2);
    let moved = chain.store().state_history_floor();
    assert!(moved > floor);
    for height in moved..=chain.height() {
        assert!(chain.complete(height));
    }
    assert!(!chain.complete(floor));
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn the_address_index_holds_the_states_it_still_reads() {
    let path = test_directory("state-release-index-hold");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 2, 1);
    let index = LockIndexHead {
        height: chain.height(),
        cut_id: Hash384([3; 48]),
        state_root: Hash384([4; 48]),
    };
    chain.store().seed_lock_index(index, &[], true).unwrap();
    chain.busy_cuts(2, 6, 1);
    assert_eq!(chain.store().state_history_floor(), index.height);
    for height in index.height..=chain.height() {
        assert!(chain.complete(height));
    }

    // An index this far behind starts over at the head instead.
    let height = chain.height();
    chain
        .store()
        .retain_state_history_from(height - 1, index.height + 1);
    chain.busy_cuts(8, 2, 1);
    assert!(chain.store().state_history_floor() > index.height);
    drop(chain);
    remove_test_directory(path);
}

/// The nodes a node that started from the head of a chain holds, and what a rebuild of the states
/// below it adds.
struct StartedFrom {
    nodes: RefCell<BTreeMap<Hash384, Vec<u8>>>,
}

impl StartedFrom {
    fn head_of(chain: &Chain) -> Self {
        let root = chain.roots[chain.height() as usize].0;
        let nodes = chain
            .reachable(UTXO_MAP, root)
            .into_iter()
            .map(|id| (id, chain.built.node_bytes(id).unwrap().to_vec()))
            .collect();
        Self {
            nodes: RefCell::new(nodes),
        }
    }
}

impl NodeReader for StartedFrom {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.borrow().get(&id).cloned())
    }
}

impl AnchorNodeStore for StartedFrom {
    type WriteError = Infallible;

    fn write_anchor_nodes(&self, _height: u64, update: &StateUpdate) -> Result<(), Infallible> {
        self.nodes
            .borrow_mut()
            .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        Ok(())
    }
}

#[test]
fn the_kept_changes_rebuild_every_state_below_the_head() {
    let path = test_directory("state-release-anchor-changes");
    let mut chain = Chain::open(&path);
    chain.precheck = true;
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 8, 64);
    let head = chain.height();
    let started = StartedFrom::head_of(&chain);
    let registry = KeyRegistry::empty().root();
    let roots_at = |height: u64| {
        chain
            .roots
            .get(height as usize)
            .map(|(utxo, _)| [*utxo, registry])
    };
    let mut rebuild = AnchorStateRebuild::new(head, roots_at(head).unwrap(), 1, &started, roots_at);
    for height in (1..head).rev() {
        for change in chain
            .store()
            .anchor_changes_at(height, None)
            .unwrap()
            .unwrap()
        {
            rebuild.accept(change).unwrap();
        }
    }
    assert_eq!(rebuild.finish().unwrap().heights, head - 1);
    for height in 1..head {
        for id in chain.reachable(UTXO_MAP, chain.roots[height as usize].0) {
            assert!(
                started.nodes.borrow().contains_key(&id),
                "the state at {height} lacks a node"
            );
        }
    }
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn kept_changes_go_with_the_floor() {
    let path = test_directory("state-release-anchor-change-floor");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(
        (&(0..64).collect::<Vec<_>>(), &[]),
        (&(0..16).collect::<Vec<_>>(), &[]),
    );
    chain.busy_cuts(0, 10, 2);
    let floor = chain.store().state_history_floor();
    assert!(floor > 3);
    for height in 1..chain.height() {
        let kept = chain
            .store()
            .anchor_changes_at(height, None)
            .unwrap()
            .is_some();
        assert_eq!(kept, height >= floor, "height {height}");
    }
    drop(chain);
    remove_test_directory(path);
}

#[path = "state_release/deferred.rs"]
mod deferred;

#[path = "state_release/key_registry.rs"]
mod key_registry;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[path = "state_release/heap_replay.rs"]
mod heap_replay;

#[path = "state_release/precheck_wait.rs"]
mod precheck_wait;

#[path = "state_release/held_nodes.rs"]
mod held_nodes;

#[path = "state_release/export_hold.rs"]
mod export_hold;

#[test]
fn the_node_cache_takes_a_cut_when_its_share_is_applied() {
    let path = test_directory("state-release-cached-later");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.install((&(0..64).collect::<Vec<_>>(), &[]), (&[], &[]));
    let before = chain.nodes_at(1);
    chain.cache_later = true;
    chain.install(
        (&(64..96).collect::<Vec<_>>(), &(0..8).collect::<Vec<_>>()),
        (&[], &[]),
    );
    let after = chain.nodes_at(2);
    let written = after.difference(&before).copied().collect::<Vec<_>>();
    let released = before.difference(&after).copied().collect::<Vec<_>>();
    assert!(!written.is_empty() && !released.is_empty());
    let cache = chain.store().nodes();
    let upper = released
        .iter()
        .copied()
        .filter(|id| cache.holds_shallow(*id))
        .collect::<Vec<_>>();
    assert!(
        !upper.is_empty(),
        "the head's upper nodes sit in the shallow part"
    );
    assert!(written.iter().all(|id| chain.stored(*id)));
    assert!(written.iter().all(|id| cache.get(*id).is_none()));

    chain.later.pop().unwrap().apply();
    let cache = chain.store().nodes();
    assert!(written.iter().all(|id| cache.get(*id).is_some()));
    assert!(upper.iter().all(|id| !cache.holds_shallow(*id)));
    assert!(upper.iter().all(|id| cache.get(*id).is_some()));
    drop(chain);
    remove_test_directory(path);
}

/// A share nobody applies still reaches the node cache when it is dropped.
#[test]
fn a_dropped_share_of_an_install_still_fills_the_node_cache() {
    let path = test_directory("state-release-cached-on-drop");
    let mut chain = Chain::open(&path);
    chain.install((&(0..64).collect::<Vec<_>>(), &[]), (&[], &[]));
    let before = chain.nodes_at(1);
    chain.cache_later = true;
    chain.install((&(64..96).collect::<Vec<_>>(), &[]), (&[], &[]));
    let written = chain
        .nodes_at(2)
        .difference(&before)
        .copied()
        .collect::<Vec<_>>();
    assert!(!written.is_empty());

    drop(chain.later.pop());
    assert!(
        written
            .iter()
            .all(|id| chain.store().nodes().get(*id).is_some())
    );
    drop(chain);
    remove_test_directory(path);
}
