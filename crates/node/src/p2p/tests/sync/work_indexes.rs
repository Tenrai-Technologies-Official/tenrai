use super::*;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, StateCommitment};

#[derive(Debug, PartialEq, Eq)]
struct Inventory {
    state: StateCommitment,
    nodes: BTreeMap<Hash384, Vec<u8>>,
    work: BTreeSet<Hash384>,
}

fn inventory(chain: &ChainStore, height: u64) -> Inventory {
    let store = chain.store();
    let locator = if height == 0 {
        let head = chain.genesis().finalized_head();
        tenrai_traidag_storage::FinalizedStateLocator::new(0, head.cut_id(), head.state_root())
    } else {
        store
            .finalized_locator_at(chain.genesis(), chain.rules(), height)
            .unwrap()
            .unwrap_or_else(|| panic!("missing locator at {height}"))
    };
    let view = store
        .finalized_state_at(chain.genesis(), chain.rules(), locator)
        .unwrap();
    let reader = store.state_nodes();
    let state = view.state();
    let work = view
        .settlement_state()
        .unwrap()
        .work_index_nodes(&reader, 32_768)
        .unwrap();
    let mut nodes = tenrai_traidag::collect_finalized_snapshot_nodes(
        chain.rules(),
        state,
        view.settlement_record().unwrap(),
        &reader,
        tenrai_traidag::SnapshotStateNodeLimits::new(1 << 20, 1 << 28).unwrap(),
    )
    .unwrap();
    assert!(work.iter().all(|id| nodes.contains_key(id)));
    let private = view.tsp2_values().unwrap();
    let maps = [
        (UTXO_MAP, state.utxo().root()),
        (BLOCK_STATUS_MAP, state.block_status_root()),
        (
            tenrai_traidag::patricia::maps::KEY_REGISTRY_MAP,
            state.key_registry_root(),
        ),
    ];
    for (config, root) in maps
        .into_iter()
        .chain(private.iter().flat_map(|values| values.map_roots()))
    {
        for id in released_nodes(config, &reader, root, config.empty_root(), usize::MAX).unwrap() {
            nodes.insert(id, reader.read_node(id).unwrap().unwrap());
        }
    }
    let utxos = UtxoMap::from_root(state.utxo().root());
    utxos
        .validate_records(
            &reader,
            tenrai_traidag::patricia::ValidationLimits { max_nodes: 1 << 20 },
        )
        .unwrap();
    assert_eq!(utxos.commitment(&reader).unwrap(), state.utxo());
    Inventory { state, nodes, work }
}

fn sweep(chain: &ChainStore) {
    for _ in 0..100 {
        if chain
            .store()
            .sweep_work_indexes(chain.genesis(), chain.rules(), || true)
            .unwrap()
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("work index cleanup never got a turn");
}

fn check(kind: Kind) {
    let fixture = funded_manifest();
    let path = directory(&format!("work-index-{kind:?}"));
    let storage = kind.storage();
    let mut engine = engine(&path, &fixture, storage);
    let mut coin = Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    };
    let mut expected = BTreeMap::new();
    expected.insert(0, inventory(engine.chain(), 0));
    engine.advance().unwrap();
    for height in 1..=120 {
        grow(&mut engine, &fixture.owner, &mut coin, height);
        let chain = engine.chain();
        expected.insert(height, inventory(chain, height));
        assert!(
            !chain
                .store()
                .sweep_work_indexes(chain.genesis(), chain.rules(), || false)
                .unwrap()
        );
        if matches!(height, 10 | 81..=85 | 115..=116) {
            continue;
        }
        let store = chain.store();
        if height == 103 {
            let at = store
                .finalized_locator_at(chain.genesis(), chain.rules(), height)
                .unwrap()
                .unwrap();
            store
                .hold_package_export(tenrai_traidag_storage::PackageExportHold::new(
                    at,
                    store.state_history_floor(),
                    Hash384([3; 48]),
                ))
                .unwrap();
        }
        if height == 114 {
            store.release_package_export_hold(103).unwrap();
        }
        sweep(chain);
        if height == 113 {
            for id in &expected[&103].work {
                assert!(store.state_nodes().read_node(*id).unwrap().is_some());
            }
        }
    }
    let head: FinalizedHead = engine.chain().finalized_head().unwrap();
    let floor = engine.chain().store().state_history_floor();
    assert_eq!(floor > 1, kind.deletes(), "{kind:?} floor {floor}");
    drop(engine);

    let chain = ChainStore::open_with_storage_mode(&path, &fixture.manifest, storage).unwrap();
    assert_eq!(chain.finalized_head().unwrap(), head);
    let mut old = BTreeSet::new();
    let mut kept = BTreeSet::new();
    let mut compared = 0;
    for (height, before) in expected {
        if height == 0 || height >= floor {
            assert_eq!(before, inventory(&chain, height), "retained state {height}");
            compared += before.nodes.len();
            kept.extend(before.work);
        } else {
            old.extend(before.work);
        }
    }
    assert!(!kept.is_empty());
    let reader = chain.store().state_nodes();
    let removed = old
        .difference(&kept)
        .filter(|id| reader.read_node(**id).unwrap().is_none())
        .count();
    eprintln!(
        "{kind:?} floor {floor}, {compared} node byte comparisons, {} kept work nodes, {removed} released",
        kept.len()
    );
    assert_eq!(removed > 0, kind.deletes());
    if kind == Kind::Pruned {
        let packages = directory("work-cleanup-packages");
        let restored = directory("work-cleanup-restored");
        let copy = crate::chain::snapshot_packages::restored_from_new_package(
            &chain,
            &fixture.manifest,
            storage,
            &packages,
            &restored,
        );
        assert_eq!(copy.finalized_head().unwrap(), head);
        assert_eq!(
            inventory(&copy, head.height()),
            inventory(&chain, head.height())
        );
        let mut resumed = CutEngine::new(copy, seats()).unwrap();
        for _ in 0..3 {
            resumed.advance().unwrap();
        }
        assert_eq!(
            resumed.chain().finalized_head().unwrap().height(),
            head.height() + 3
        );
        drop(resumed);
        std::fs::remove_dir_all(restored).unwrap();
        std::fs::remove_dir_all(packages).unwrap();
    }
    drop(chain);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pruned_work_cleanup_survives_reopen_and_snapshot_restore() {
    let _guard = exclusive();
    check(Kind::Pruned);
}

#[test]
fn full_work_cleanup_preserves_every_retained_state() {
    let _guard = exclusive();
    check(Kind::Full);
}

#[test]
fn archive_work_cleanup_leaves_all_states_intact() {
    let _guard = exclusive();
    check(Kind::Archive);
}
