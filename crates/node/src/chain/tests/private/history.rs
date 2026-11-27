//! Old private state on nodes that keep recent history: the nodes of the private maps and the private
//! values a cut no longer names leave such a node once no state it keeps and no statement's anchor
//! needs them. An archive keeps all of it, and the head reads the same everywhere.

use super::*;
use crate::{StorageConfig, StorageMode};
use tenrai_traidag::patricia::released_nodes;
use tenrai_traidag_storage::FinalizedStateLocator;

/// Cuts after the registrations: past the registration window that holds the state floor back.
const LATER_CUTS: usize = 110;

fn opened(path: &PathBuf, manifest: &GenesisManifest, mode: StorageMode) -> CutEngine {
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let storage = StorageConfig {
        mode,
        ..StorageConfig::default()
    };
    let chain = ChainStore::open_with_storage_mode(path, manifest, storage).unwrap();
    let mut engine = CutEngine::new(chain, seats()).unwrap();
    prepare_signer(&engine);
    engine.keep_state_history_cuts(0);
    engine.chain().store().keep_private_values_for_test(2);
    engine
}

fn locator(node: &CutEngine, height: u64) -> FinalizedStateLocator {
    let chain = node.chain();
    chain
        .store()
        .finalized_locator_at(chain.genesis(), chain.rules(), height)
        .unwrap()
        .unwrap()
}

/// The nodes of the private maps the state at `from` holds and the one at `to` does not.
fn left_behind(node: &CutEngine, from: u64, to: u64) -> Vec<Hash384> {
    let chain = node.chain();
    let roots = |height| {
        chain
            .store()
            .finalized_state_at(chain.genesis(), chain.rules(), locator(node, height))
            .unwrap()
            .tsp2_values()
            .unwrap()
            .expect("private transfers run")
            .map_roots()
    };
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let nodes = view.state_nodes();
    let mut left = Vec::new();
    for ((config, before), (_, after)) in roots(from).into_iter().zip(roots(to)) {
        left.extend(released_nodes(config, &nodes, before, after, 1 << 16).unwrap());
    }
    left
}

fn holds(node: &CutEngine, id: Hash384) -> bool {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    view.state_nodes().read_node(id).unwrap().is_some()
}

/// Whether a statement could still anchor to the cut at `height` on this node.
fn anchors_at(node: &CutEngine, height: u64) -> bool {
    let chain = node.chain();
    chain
        .store()
        .tsp2_anchor_state(chain.genesis(), chain.rules(), locator(node, height))
        .is_ok_and(|state| state.is_some())
}

fn registered(node: &CutEngine, owner: SpendLock) -> bool {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    state(node)
        .recipient(&view.state_nodes(), owner)
        .unwrap()
        .is_some()
}

#[test]
fn old_private_state_leaves_a_node_that_keeps_recent_history() {
    let (full_path, manifest) = private_chain("private-history-full");
    let (archive_path, _) = private_chain("private-history-archive");
    let mut nodes = [
        opened(&full_path, &manifest, StorageMode::Full),
        opened(&archive_path, &manifest, StorageMode::Archive),
    ];
    let mut owners = Vec::new();
    let mut heights = Vec::new();
    for node in &mut nodes {
        for _ in 1..=ACTIVATION {
            node.advance().unwrap();
        }
        heights.clear();
        owners.clear();
        for entropy in [SENDER_ENTROPY, RECEIVER_ENTROPY] {
            let (account, bytes) = registration(node, entropy);
            node.admit_private_registration(&bytes).unwrap();
            node.advance().unwrap();
            owners.push(account.owner());
            heights.push(node.chain().finalized_head().unwrap().height());
        }
    }
    let (first, second) = (heights[0], heights[1]);

    // What the second registration replaced of the registry index, while both states are there.
    let replaced = left_behind(&nodes[0], first, second);
    assert!(!replaced.is_empty());
    assert_eq!(replaced, left_behind(&nodes[1], first, second));
    for node in &mut nodes {
        for _ in 0..LATER_CUTS {
            node.advance().unwrap();
        }
    }
    let head = nodes[0].chain().finalized_head().unwrap();
    assert_eq!(nodes[1].chain().finalized_head().unwrap(), head);

    // A fresh open reads only what the stores hold.
    drop(nodes);
    let full = opened(&full_path, &manifest, StorageMode::Full);
    let archive = opened(&archive_path, &manifest, StorageMode::Archive);
    assert!(
        replaced.iter().all(|id| !holds(&full, *id)),
        "the full node let them go"
    );
    assert!(
        replaced.iter().all(|id| holds(&archive, *id)),
        "the archive keeps every state"
    );
    assert!(
        !anchors_at(&full, first),
        "the values of an old cut are gone"
    );
    assert!(anchors_at(&archive, first));
    assert!(
        anchors_at(&full, head.height() - 1),
        "a recent cut still serves as an anchor"
    );
    assert_eq!(state(&full), state(&archive));
    for owner in &owners {
        assert!(registered(&full, *owner) && registered(&archive, *owner));
    }

    // Both go on from what they kept.
    let mut nodes = [full, archive];
    for node in &mut nodes {
        let (_, bytes) = registration(node, [0x43; 32]);
        node.admit_private_registration(&bytes).unwrap();
        node.advance().unwrap();
        assert_eq!(state(node).record_count(), 3);
    }
    assert_eq!(
        nodes[0].chain().finalized_head().unwrap(),
        nodes[1].chain().finalized_head().unwrap()
    );

    drop(nodes);
    let _ = std::fs::remove_dir_all(&full_path);
    let _ = std::fs::remove_dir_all(&archive_path);
}
