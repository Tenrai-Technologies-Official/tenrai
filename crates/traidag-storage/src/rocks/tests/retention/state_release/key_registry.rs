use super::*;
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;
use tenrai_traidag::patricia::maps::KEY_REGISTRY_MAP;
use tenrai_traidag::{KeyRegistryOverlayLimits, KeyRegistryRecord};

struct Keys {
    store: Option<TraiDagStore>,
    identity: StoreIdentity,
    registry: KeyRegistry,
    built: MemoryNodeStore,
    records: Vec<KeyRegistryRecord>,
    states: Vec<StateCommitment>,
    counts: Vec<usize>,
    head: ExpectedFinalizedHead,
    previous: Hash384,
}

struct ViewNodes<'view, 'store> {
    store: &'store TraiDagStore,
    view: &'view crate::rocks::ReadView<'store>,
}

impl NodeReader for ViewNodes<'_, '_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self
            .store
            .get_value_uncached(schema::CF_STATE_NODE, id.as_bytes(), Some(self.view))
            .unwrap())
    }
}

fn with_keys(state: StateCommitment, root: Hash384) -> StateCommitment {
    StateCommitment::new(
        state.protocol_version(),
        state.height(),
        state.utxo(),
        state.queue_root(),
        state.availability_queue_root(),
        state.block_status_root(),
        state.validator_registry_root(),
        root,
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

impl Keys {
    fn open(path: &Path) -> Self {
        let identity = identity();
        let head = genesis(identity);
        let registry = KeyRegistry::empty();
        let initial = with_keys(
            state(0, identity.chain_id(), identity.params_hash(), 20),
            registry.root(),
        );
        Self {
            store: Some(initialized_store(path, identity)),
            identity,
            registry,
            built: MemoryNodeStore::default(),
            records: Vec::new(),
            states: vec![initial],
            counts: vec![0],
            previous: FinalizedHead::decode_record(head.as_bytes())
                .unwrap()
                .cut_id(),
            head,
        }
    }

    fn store(&self) -> &TraiDagStore {
        self.store.as_ref().unwrap()
    }

    fn height(&self) -> u64 {
        self.states.len() as u64 - 1
    }

    fn cut(&mut self, added: usize) {
        let mut overlay = self
            .registry
            .overlay(&self.built, KeyRegistryOverlayLimits::default())
            .unwrap();
        for index in self.records.len()..self.records.len() + added {
            let mut bytes = [0x52; MLDSA65_PUBLIC_KEY_BYTES];
            bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
            let record = KeyRegistryRecord::new(bytes);
            overlay.insert(record.clone()).unwrap();
            self.records.push(record);
        }
        let update = overlay.finish().unwrap();
        let writes = update
            .nodes()
            .map(|(id, bytes)| StateWrite::new(id, bytes.to_vec()))
            .collect::<Vec<_>>();
        self.registry = self
            .registry
            .apply_to_memory_store(&mut self.built, &update)
            .unwrap();
        let height = self.height() + 1;
        let state = with_keys(
            state(
                height,
                self.identity.chain_id(),
                self.identity.params_hash(),
                20,
            ),
            self.registry.root(),
        );
        assert!(
            self.store()
                .precheck_install_state(self.head.as_bytes(), &state.encode(), &writes)
                .unwrap()
        );
        let record = record_with_state(self.identity, self.previous, height, 20, state);
        let install = request(
            record.clone(),
            self.head.clone(),
            writes,
            Vec::new(),
            Vec::new(),
        );
        if height.is_multiple_of(2) {
            let checked = self
                .store()
                .check_certified_cut(&install, limits())
                .unwrap();
            self.store()
                .install_checked_certified_cut(&install, limits(), &checked)
                .unwrap();
        } else {
            self.store()
                .install_certified_cut(&install, limits())
                .unwrap();
        }
        self.previous = record.cut_id();
        self.head = head_for(&record);
        self.states.push(state);
        self.counts.push(self.records.len());
    }

    fn advance(&mut self, count: u64) {
        for _ in 0..count {
            self.store()
                .retain_state_history_from(self.height().saturating_sub(2), 0);
            self.cut(12);
        }
    }

    fn nodes_at(&self, height: u64) -> BTreeSet<Hash384> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![self.states[height as usize].key_registry_root()];
        while let Some(id) = pending.pop() {
            if id == KEY_REGISTRY_MAP.empty_root() || !seen.insert(id) {
                continue;
            }
            match Node::decode(KEY_REGISTRY_MAP, id, self.built.node_bytes(id).unwrap()).unwrap() {
                Node::Leaf { .. } => {}
                Node::Branch { left, right, .. } => pending.extend([left.hash, right.hash]),
                Node::Extension { child, .. } => pending.push(child.hash),
            }
        }
        seen
    }

    fn stored(&self, id: Hash384) -> bool {
        self.store()
            .get_value(schema::CF_STATE_NODE, id.as_bytes())
            .unwrap()
            .is_some()
    }

    fn check_state<R: NodeReader>(&self, height: u64, reader: &R) {
        let state = self.states[height as usize];
        let registry = KeyRegistry::from_root(state.key_registry_root());
        for record in &self.records[..self.counts[height as usize]] {
            assert_eq!(
                registry.get(reader, record.lock()).unwrap().as_ref(),
                Some(record)
            );
            let proof = registry.prove(reader, record.lock()).unwrap();
            assert_eq!(
                registry
                    .verify_membership(record.lock(), &record.encode(), &proof)
                    .unwrap(),
                *record
            );
        }
        let unknown = KeyRegistryRecord::new([0x93; MLDSA65_PUBLIC_KEY_BYTES]);
        let proof = registry.prove(reader, unknown.lock()).unwrap();
        registry.verify_absence(unknown.lock(), &proof).unwrap();
        assert_eq!(registry.root(), state.key_registry_root());
    }

    fn check_expired(&self) {
        let floor = self.store().state_history_floor();
        let kept = (floor..=self.height())
            .flat_map(|height| self.nodes_at(height))
            .collect::<BTreeSet<_>>();
        let old = (1..floor)
            .flat_map(|height| self.nodes_at(height))
            .filter(|id| !kept.contains(id))
            .collect::<BTreeSet<_>>();
        assert!(
            !old.is_empty(),
            "old versions must differ from retained states"
        );
        let (mut branch, mut extension) = (false, false);
        for id in old {
            assert!(!self.stored(id), "an obsolete key-registry node remains");
            match Node::decode(KEY_REGISTRY_MAP, id, self.built.node_bytes(id).unwrap()).unwrap() {
                Node::Branch { .. } => branch = true,
                Node::Extension { .. } => extension = true,
                Node::Leaf { .. } => panic!("append-only live key records were released"),
            }
        }
        assert!(
            branch && extension,
            "both obsolete Patricia shapes are reclaimed"
        );
        assert!(kept.into_iter().all(|id| self.stored(id)));
        for height in floor..=self.height() {
            self.check_state(height, &self.store().state_nodes());
        }
    }
}

#[test]
fn expired_key_registry_versions_leave_all_live_keys_and_retained_anchor_proofs() {
    let path = test_directory("state-release-key-registry");
    let mut chain = Keys::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(32);
    chain.advance(8);
    chain.check_expired();
    let expected = chain.states.last().unwrap().key_registry_root();
    chain.store = None;
    chain.store = Some(TraiDagStore::open(&path, chain.identity).unwrap());
    chain.store().keep_recent_state_history_for_test();
    chain.check_state(chain.height(), &chain.store().state_nodes());
    assert_eq!(chain.registry.root(), expected);
    chain.advance(8);
    chain.check_expired();
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_pinned_key_anchor_stays_whole_and_a_query_view_survives_its_later_release() {
    let path = test_directory("state-release-key-registry-pin");
    let mut chain = Keys::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.cut(32);
    chain.cut(12);
    let anchor = chain.height();
    let store = chain.store().clone();
    let pin = store.pin_state_history(anchor).unwrap();
    chain.advance(9);
    assert_eq!(store.state_history_floor(), anchor);
    chain.check_state(anchor, &store.state_nodes());
    let view = store.read_view();
    let nodes = chain.nodes_at(anchor);
    drop(pin);
    chain.advance(8);
    assert!(store.state_history_floor() > anchor);
    assert!(nodes.iter().any(|id| !chain.stored(*id)));
    for id in nodes {
        assert!(
            store
                .get_value_uncached(schema::CF_STATE_NODE, id.as_bytes(), Some(&view))
                .unwrap()
                .is_some()
        );
    }
    chain.check_state(
        anchor,
        &ViewNodes {
            store: &store,
            view: &view,
        },
    );
    chain.check_expired();
    drop(view);
    drop(store);
    drop(chain);
    remove_test_directory(path);
}
