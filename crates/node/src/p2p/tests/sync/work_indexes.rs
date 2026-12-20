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
    let mut ids = work.clone();
    for (config, root) in [
        (UTXO_MAP, state.utxo().root()),
        (BLOCK_STATUS_MAP, state.block_status_root()),
    ] {
        ids.extend(released_nodes(config, &reader, root, config.empty_root(), usize::MAX).unwrap());
    }
    let nodes = ids
        .into_iter()
        .map(|id| (id, reader.read_node(id).unwrap().unwrap()))
        .collect();
    Inventory { state, nodes, work }
}

fn sweep(chain: &ChainStore) {
    for _ in 0..100 {
        if chain
            .store()
            .sweep_work_indexes(chain.genesis(), chain.rules(), None, || true)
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
                .sweep_work_indexes(chain.genesis(), chain.rules(), None, || false)
                .unwrap()
        );
        sweep(chain);
    }
    let head: FinalizedHead = engine.chain().finalized_head().unwrap();
    let floor = engine.chain().store().state_history_floor();
    assert_eq!(floor > 1, kind.deletes(), "{kind:?} floor {floor}");
    drop(engine);

    let chain = ChainStore::open_with_storage_mode(&path, &fixture.manifest, storage).unwrap();
    assert_eq!(chain.finalized_head().unwrap(), head);
    let mut old = BTreeSet::new();
    let mut kept = BTreeSet::new();
    for (height, before) in expected {
        if height == 0 || height >= floor {
            assert_eq!(before, inventory(&chain, height), "retained state {height}");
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
        "{kind:?} floor {floor}, {} kept work nodes, {removed} released",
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
