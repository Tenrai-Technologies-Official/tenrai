//! A state node the store holds byte for byte is not written again, while the release
//! bookkeeping still names it; a check that found it stored counts for nothing once a node
//! deletion was committed after the check.

use super::*;
use crate::rocks::install::CertifiedCutInstallError;
use std::cell::Cell;
use std::rc::Rc;

const MASK: [u8; 32] = [33; 32];

fn masked(path: &Path) -> Chain {
    let identity = identity();
    let store = TraiDagStore::open_masked(path, identity, MASK).unwrap();
    store
        .initialize_genesis_head_for_test(genesis(identity))
        .unwrap();
    Chain::on(store, identity)
}

impl Chain {
    /// Puts and deletes the state node column took since the last `flush_nodes`.
    fn node_entries(&self) -> u64 {
        let store = self.store();
        store
            .db
            .property_int_value_cf(
                &store.cf(schema::CF_STATE_NODE).unwrap(),
                "rocksdb.num-entries-active-mem-table",
            )
            .unwrap()
            .unwrap()
    }

    fn flush_nodes(&self) {
        let store = self.store();
        store
            .db
            .flush_cf(&store.cf(schema::CF_STATE_NODE).unwrap())
            .unwrap();
        assert_eq!(self.node_entries(), 0);
    }

    /// Takes `keys` out of the UTXO map at even heights and puts them back at odd ones: from the
    /// third cut on each one builds only nodes an earlier state already had.
    fn toggle(&mut self, keys: &[u64]) {
        if (self.height() + 1).is_multiple_of(2) {
            self.cut((&[], keys), (&[], &[]));
        } else {
            self.cut((keys, &[]), (&[], &[]));
        }
    }

    fn all_complete(&self) -> bool {
        (0..=self.height()).all(|height| self.complete(height))
    }
}

fn first_cut(chain: &mut Chain, keys: u64) {
    chain.cut((&(0..keys).collect::<Vec<_>>(), &[]), (&[], &[]));
}

fn remove<const N: usize>(paths: [std::path::PathBuf; N], chains: Vec<Chain>) {
    drop(chains);
    for path in paths {
        remove_test_directory(path);
    }
}

#[test]
fn a_node_the_store_holds_byte_for_byte_is_not_written_again() {
    let paths = ["plain", "prechecked", "masked", "recent"]
        .map(|name| test_directory(&format!("held-nodes-{name}")));
    let mut chains = vec![
        Chain::open(&paths[0]),
        Chain::open(&paths[1]),
        masked(&paths[2]),
        Chain::open(&paths[3]),
    ];
    chains[1].precheck = true;
    chains[3].precheck = true;
    chains[3].store().keep_recent_state_history_for_test();
    for (index, chain) in chains.iter_mut().enumerate() {
        first_cut(chain, 64);
        chain.flush_nodes();
        chain.toggle(&[5, 41]);
        assert!(chain.node_entries() > 0, "a new node is written");
        let back = chain
            .nodes_at(1)
            .difference(&chain.nodes_at(2))
            .copied()
            .collect::<Vec<_>>();
        assert!(!back.is_empty());
        // Odd heights install in one step, even ones are checked first.
        for height in 3..=6 {
            chain.flush_nodes();
            chain.toggle(&[5, 41]);
            assert_eq!(
                chain.node_entries(),
                0,
                "chain {index}: the cut at {height} wrote a node the store held"
            );
        }
        assert!(chain.all_complete(), "chain {index} lost a node");
        if index == 3 {
            let taken = chain.store().taken_back_heights(&back).unwrap();
            assert!(
                taken.iter().all(|taken| *taken == Some(5)),
                "a node not written again is still taken back from its release"
            );
        }
    }
    remove(paths, chains);
}

/// Deletes after the check every node of the cut the store holds, and counts them.
fn forget_after_check(chain: &mut Chain) -> Rc<Cell<usize>> {
    let forgotten = Rc::new(Cell::new(0));
    let counted = forgotten.clone();
    chain.after_check = Some(Box::new(move |store: &TraiDagStore, ids: &[Hash384]| {
        for id in ids {
            if store.state_node_on_disk_for_measurement(*id).unwrap() {
                store.forget_state_node(*id).unwrap();
                counted.set(counted.get() + 1);
            }
        }
    }));
    forgotten
}

#[test]
fn a_deletion_after_the_check_makes_the_install_write_every_node() {
    let paths = ["checked-ahead", "checked-in-install"]
        .map(|name| test_directory(&format!("held-nodes-deleted-{name}")));
    let mut chains = vec![Chain::open(&paths[0]), Chain::open(&paths[1])];
    chains[0].precheck = true;
    for chain in &mut chains {
        first_cut(chain, 64);
        chain.toggle(&[5, 41]);
        let forgotten = forget_after_check(chain);
        for height in 3..=6 {
            let before = forgotten.get();
            chain.toggle(&[5, 41]);
            // Without a check ahead, only an even height's check is apart from its install.
            if chain.precheck || height % 2 == 0 {
                assert!(
                    forgotten.get() > before,
                    "nothing held was deleted at {height}"
                );
            }
        }
        assert!(
            chain.all_complete(),
            "an install skipped a node deleted after its check"
        );
    }
    remove(paths, chains);
}

#[test]
fn an_expiry_between_the_check_and_the_install_leaves_the_head_whole() {
    let path = test_directory("held-nodes-expiry");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.store().defer_state_expiry_for_test(4);
    chain.deferred = true;
    chain.holding = true;
    chain.precheck = true;
    let (armed, deleted) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(0)));
    let (arming, counted) = (armed.clone(), deleted.clone());
    // The job runs only between the check and the install of a cut that brings nodes back.
    chain.after_check = Some(Box::new(move |store: &TraiDagStore, ids: &[Hash384]| {
        if !arming.get() {
            return;
        }
        let held = |id: &&Hash384| store.state_node_on_disk_for_measurement(**id).unwrap();
        let before = ids.iter().filter(held).count();
        store.expire_deferred_for_test();
        counted.set(counted.get() + before - ids.iter().filter(held).count());
    }));
    first_cut(&mut chain, 64);
    let flipped = [3, 17, 40, 58];
    for round in 0..8 {
        // Out, an unrelated cut, back in: the release of the first is due by the third.
        for cut in 0..3 {
            armed.set(cut == 2);
            match cut {
                0 => chain.cut((&[], &flipped), (&[], &[])),
                1 => chain.cut((&[100 + round], &[]), (&[round], &[])),
                _ => chain.cut((&flipped, &[]), (&[], &[])),
            }
            let height = chain.height();
            chain.store().retain_state_history_from(height, 0);
        }
    }
    assert!(
        deleted.get() > 0,
        "the job never deleted a node a cut was about to bring back"
    );
    for height in chain.store().state_history_floor()..=chain.height() {
        assert!(chain.complete(height), "the state at {height} lost a node");
    }
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_node_stored_with_other_bytes_still_stops_the_cut() {
    let path = test_directory("held-nodes-conflict");
    let mut chain = Chain::open(&path);
    first_cut(&mut chain, 16);
    let held = *chain.nodes_at(1).first().unwrap();
    let bytes = chain.built.node_bytes(held).unwrap().to_vec();
    let height = chain.height() + 1;
    let after = state(
        height,
        chain.identity.chain_id(),
        chain.identity.params_hash(),
        20,
    );
    let writes = vec![StateWrite::new(held, b"other".to_vec())];
    let install = || {
        request(
            record_with_state(chain.identity, chain.previous, height, 20, after),
            chain.head.clone(),
            writes.clone(),
            Vec::new(),
            Vec::new(),
        )
    };
    let conflict = |result: Result<(), CertifiedCutInstallError>| {
        matches!(result, Err(CertifiedCutInstallError::StateNodeConflict))
    };
    let store = chain.store();
    assert!(conflict(
        store
            .precheck_install_state(
                chain.head.as_bytes(),
                &after.encode(),
                writes.as_slice().into(),
            )
            .map(drop)
    ));
    assert!(conflict(
        store.check_certified_cut(install(), limits()).map(drop)
    ));
    assert!(conflict(
        store.install_certified_cut(&install(), limits()).map(drop)
    ));
    assert_eq!(
        store
            .get_value(schema::CF_STATE_NODE, held.as_bytes())
            .unwrap(),
        Some(bytes)
    );
    assert!(chain.all_complete());
    drop(chain);
    remove_test_directory(path);
}

#[test]
fn a_large_cut_of_held_nodes_is_checked_in_parts_and_not_written() {
    let paths =
        ["plain", "prechecked"].map(|name| test_directory(&format!("held-nodes-large-{name}")));
    let mut chains = vec![Chain::open(&paths[0]), Chain::open(&paths[1])];
    chains[1].precheck = true;
    let half = (0..4_000).step_by(2).collect::<Vec<_>>();
    for chain in &mut chains {
        first_cut(chain, 4_000);
        chain.toggle(&half);
        for _ in 0..2 {
            chain.flush_nodes();
            chain.toggle(&half);
            assert_eq!(chain.node_entries(), 0, "a held node was written again");
        }
        assert!(chain.all_complete());
    }
    remove(paths, chains);
}

/// The install hands the address index the nodes it wrote and the ones it replaced, so the index
/// reads a cut's changes without the store.
#[test]
fn an_install_holds_the_nodes_the_address_index_reads() {
    let path = test_directory("held-nodes-index");
    let mut chain = Chain::open(&path);
    chain.store().keep_recent_state_history_for_test();
    chain.precheck = true;
    first_cut(&mut chain, 64);
    for step in 0..4_u64 {
        chain.cut((&[100 + step], &[step * 3, step * 3 + 1]), (&[], &[]));
        let height = chain.height();
        let (before, after) = (
            chain.roots[height as usize - 1].0,
            chain.roots[height as usize].0,
        );
        let reader = chain.store().held_state_nodes(height);
        assert!(reader.holds_the_cut());
        let changes =
            tenrai_traidag::patricia::diff_leaves(UTXO_MAP, &reader, before, after, 4_096).unwrap();
        assert_eq!(changes.len(), 3, "one output in, two out");
        assert_eq!(
            reader.reads().1,
            0,
            "the cut at {height} was read from the store"
        );
        chain.store().release_index_hold_through(height);
        assert!(!chain.store().held_state_nodes(height).holds_the_cut());
    }
    drop(chain);
    remove_test_directory(path);
}
