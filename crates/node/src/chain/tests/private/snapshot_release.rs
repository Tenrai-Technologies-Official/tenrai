//! The first cut after a snapshot may skip private maps below the snapshot.
//! Missing nodes in retained maps must still stop the release.

use super::*;
use std::collections::BTreeSet;
use tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS;
use tenrai_traidag::patricia::NodeReader;

/// The roots of the private maps of the source's state at `height`, each with the root of an empty
/// map, which no store holds as a node.
fn private_roots(source: &CutEngine, height: u64) -> Vec<(Hash384, Hash384)> {
    let chain = source.chain();
    chain
        .store()
        .finalized_state_at(chain.genesis(), chain.rules(), locator_at(source, height))
        .unwrap()
        .tsp2_values()
        .unwrap()
        .expect("private transfers run")
        .map_roots()
        .into_iter()
        .map(|(config, root)| (root, config.empty_root()))
        .collect()
}

fn holds(node: &CutEngine, id: Hash384) -> bool {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    NodeReader::read_node(&view.state_nodes(), id)
        .unwrap()
        .is_some()
}

/// How many nodes the release record of `height` names; none without a record.
fn released_at(node: &CutEngine, height: u64) -> usize {
    node.chain()
        .store()
        .state_release_counts_for_measurement()
        .unwrap()
        .into_iter()
        .find(|(at, _)| *at == height)
        .map_or(0, |(_, nodes)| nodes)
}

/// Include branches that the first post-snapshot cut replaces in both the
/// recipient registry and the block-status map.
fn snapshot_after_a_registration(
    label: &str,
) -> (PathBuf, PathBuf, GenesisManifest, CutEngine, CutEngine, u64) {
    let (root, source_path, manifest, mut source, _) = source_with_a_record(label);
    for _ in 0..3 {
        hold_a_block(&mut source);
        source.advance().unwrap();
    }
    for entropy in 0x50..0x58 {
        let (_, bytes) = registration(&source, [entropy; 32]);
        source.admit_private_registration(&bytes).unwrap();
    }
    source.advance().unwrap();
    let (_, bytes) = registration(&source, RECEIVER_ENTROPY);
    source.admit_private_registration(&bytes).unwrap();
    let snapshot = source.advance().unwrap().height();
    let mut node = restored(
        &source,
        &manifest,
        &root,
        "pruned",
        StorageConfig::pruned(1).unwrap(),
    );
    node.keep_state_history_cuts(1);
    assert_eq!(node.chain().finalized_head().unwrap().height(), snapshot);
    (root, source_path, manifest, source, node, snapshot)
}

/// The next cut of the source with a block in it, so that it replaces stored block statuses, and
/// with the private items it names; the node runs it too.
fn next_cut(source: &mut CutEngine, node: &mut CutEngine, items: &[Vec<u8>]) -> u64 {
    hold_a_block(source);
    let statuses = |node: &CutEngine| {
        let chain = node.chain();
        chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap()
            .state()
            .block_status_root()
    };
    let before = statuses(node);
    let outcome = source.advance_detailed().unwrap();
    for (id, bytes) in outcome.payload.private.ids().zip(items) {
        assert_eq!(
            node.admit_private_item(id, bytes),
            PrivateItemAdmission::Admitted
        );
    }
    node.apply_certified_cut(outcome.payload).unwrap();
    assert_ne!(
        statuses(node),
        before,
        "the cut at {} took the block",
        outcome.head.height()
    );
    outcome.head.height()
}

/// Mines a block without transactions for the source's next cut.
fn hold_a_block(source: &mut CutEngine) {
    let height = source.chain().finalized_head().unwrap().height();
    let rules = source
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .work_body();
    let body = tenrai_traidag::WorkBody::new(
        tenrai_traidag::ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules,
    )
    .unwrap();
    crate::chain::engine::tests::mine_for_availability(source, height + 1, body);
}

fn released_ids(node: &CutEngine, height: u64) -> BTreeSet<Hash384> {
    node.chain()
        .store()
        .state_release_ids_for_measurement(height)
        .unwrap()
        .into_iter()
        .collect()
}

fn released(node: &CutEngine) -> Vec<(u64, usize)> {
    node.chain()
        .store()
        .state_release_counts_for_measurement()
        .unwrap()
}

#[test]
fn the_first_cut_on_a_snapshot_lets_go_of_what_it_replaced() {
    let (root, source_path, manifest, mut source, mut node, snapshot) =
        snapshot_after_a_registration("private-release-first");
    // The snapshot has its own private maps and the branches they share
    // with the preceding cut. The first release walk skips the absent branches.
    let (below, at) = (
        private_roots(&source, snapshot - 1),
        private_roots(&source, snapshot),
    );
    assert_ne!(below, at, "the snapshot's own cut changed a private map");
    assert!(
        at.iter()
            .all(|(root, empty)| root == empty || holds(&node, *root))
    );
    for ((below, empty), (at, _)) in below.iter().zip(&at) {
        if below != empty {
            assert_eq!(holds(&node, *below), below == at);
        }
    }

    let first = next_cut(&mut source, &mut node, &[]);
    assert_eq!(first, snapshot + 1);
    // The source releases replaced snapshot nodes and private nodes
    // retired from the preceding cut. The restored store starts with
    // the snapshot state alone. Both stores must release the same
    // nodes from that shared state.
    let (ours, theirs) = (released_ids(&node, first), released_ids(&source, first));
    assert!(
        !ours.is_empty(),
        "the first cut above the snapshot lets go of what it replaced: {:?}",
        released(&node)
    );
    let held: BTreeSet<Hash384> = theirs
        .iter()
        .copied()
        .filter(|id| holds(&node, *id))
        .collect();
    assert_eq!(ours, held, "the node lets go of what the source does");
    assert!(
        theirs.len() > held.len(),
        "the source also lets go of private nodes the snapshot did not bring"
    );
    // The cuts after it do the same.
    for _ in 0..4 {
        let height = next_cut(&mut source, &mut node, &[]);
        assert!(
            released_at(&node, height) > 0,
            "{height}: {:?}",
            released(&node)
        );
    }
    // Keep states within the work registration window.
    // Once the floor passes the first cut after the snapshot,
    // the nodes retired by that cut can be collected.
    let mut height = source.chain().finalized_head().unwrap().height();
    while node.chain().store().state_history_floor() <= first {
        assert!(
            height < first + 2 * REGISTRATION_WINDOW_HEIGHTS,
            "the floor stays at {} with the head at {height}",
            node.chain().store().state_history_floor()
        );
        let outcome = source.advance_detailed().unwrap();
        node.apply_certified_cut(outcome.payload).unwrap();
        height = outcome.head.height();
    }
    // A job between installs expires the old releases a little later than an install would.
    assert!(
        node.chain()
            .store()
            .settle_state_expiry_for_measurement(std::time::Duration::from_secs(60))
            .unwrap()
    );
    let floor = node.chain().store().state_history_floor();
    let kept = node
        .chain()
        .store()
        .state_release_counts_for_measurement()
        .unwrap();
    assert!(
        kept.iter().all(|(height, _)| *height >= floor),
        "records below the floor {floor} stayed: {kept:?}"
    );
    let gone = |node: &CutEngine| {
        let store = node.chain().store();
        let on_disk = ours
            .iter()
            .filter(|id| store.state_node_on_disk_for_measurement(**id).unwrap())
            .count();
        let cached = ours
            .iter()
            .filter(|id| store.state_node_cached_for_measurement(**id))
            .count();
        assert_eq!(
            (on_disk, cached),
            (0, 0),
            "of {} released nodes, {on_disk} stayed in the tables and {cached} in the cache",
            ours.len()
        );
    };
    gone(&node);
    same_chain(&node, &source);
    // Compaction and restart must preserve the deletions.
    // The reopened node retains its head and can continue.
    node.chain()
        .store()
        .flush_and_compact_for_measurement()
        .unwrap();
    drop(node);
    let mut node = CutEngine::new(
        ChainStore::open_with_storage_mode(
            root.join("pruned"),
            &manifest,
            StorageConfig::pruned(1).unwrap(),
        )
        .unwrap(),
        Vec::new(),
    )
    .unwrap();
    gone(&node);
    assert!(ours.iter().all(|id| !holds(&node, *id)));
    same_chain(&node, &source);
    let outcome = source.advance_detailed().unwrap();
    node.apply_certified_cut(outcome.payload).unwrap();
    same_chain(&node, &source);

    drop((node, source));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&source_path);
}

#[test]
fn a_node_missing_from_a_map_the_store_holds_still_stops_the_release() {
    let (root, source_path, _, mut source, mut node, _) =
        snapshot_after_a_registration("private-release-strict");
    next_cut(&mut source, &mut node, &[]);
    // A registration changes the private maps of the next cut, so the release of the cut after it
    // walks the maps of the cut before, which this store holds.
    let held = source.chain().finalized_head().unwrap().height();
    let (_, bytes) = registration(&source, [0x43; 32]);
    source.admit_private_registration(&bytes).unwrap();
    let changed = next_cut(&mut source, &mut node, &[bytes]);
    // As every cut with a block, it let go of the block statuses it replaced.
    assert!(
        released_at(&node, changed) > 0,
        "{changed}: {:?}",
        released(&node)
    );
    let (before, after) = (
        private_roots(&source, held),
        private_roots(&source, changed),
    );
    let ((gone, _), _) = before
        .iter()
        .zip(&after)
        .find(|((before, _), (after, _))| before != after)
        .expect("the registration changed a private map");
    assert!(holds(&node, *gone));
    node.chain().store().forget_state_node(*gone).unwrap();

    let next = next_cut(&mut source, &mut node, &[]);
    assert_eq!(
        released_at(&node, next),
        0,
        "a release that lacks a node of a map the store holds lets nothing go"
    );
    same_chain(&node, &source);

    drop((node, source));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&source_path);
}
