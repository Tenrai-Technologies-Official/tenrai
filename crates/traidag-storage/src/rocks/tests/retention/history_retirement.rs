use super::*;
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use tenrai_traidag::{ValueRoot, disabled_compute_root};

fn root(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn identity() -> StoreIdentity {
    StoreIdentity::new(root(1), root(2), root(3)).unwrap()
}

/// A state of this queue and priority; the rest stays the same in every state.
fn state(height: u64, queue: u8, priority: u8) -> StateCommitment {
    StateCommitment::new(
        1,
        height,
        ValueRoot::new(root(10), 0),
        root(queue),
        root(11),
        root(12),
        root(13),
        root(14),
        root(15),
        root(16),
        root(priority),
        root(17),
        root(18),
        root(19),
        root(20),
        root(21),
        disabled_compute_root(),
        root(22),
    )
}

/// What retiring the state at `height` deletes of `values`, written as the install writes them.
fn retire(
    store: &TraiDagStore,
    height: u64,
    current: StateCommitment,
    next: StateCommitment,
    kept: &[StateCommitment],
) {
    let mut batch = WriteBatch::default();
    store
        .stage_values_left_behind(&mut batch, height, current, next, kept)
        .unwrap();
    store.write_sync(batch).unwrap();
}

fn write_value(store: &TraiDagStore, marker: u8, height: u64) {
    store.retire_old_cuts().unwrap();
    let mut batch = WriteBatch::default();
    store
        .put_value(
            &mut batch,
            schema::CF_STATE_VALUE,
            root(marker).as_bytes(),
            &[marker],
        )
        .unwrap();
    store
        .stage_value_use(&mut batch, root(marker), height)
        .unwrap();
    store.write_sync(batch).unwrap();
}

fn holds(store: &TraiDagStore, marker: u8) -> bool {
    store
        .get_value(schema::CF_STATE_VALUE, root(marker).as_bytes())
        .unwrap()
        .is_some()
}

#[test]
fn a_root_a_later_state_came_back_to_stays_until_that_state_goes() {
    let path = test_directory("history-retirement-root-reuse");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        // Exercise an empty queue that fills again.
        write_value(&store, 40, 10);
        write_value(&store, 41, 11);
        write_value(&store, 40, 12);
        let (at_10, at_11, at_12, at_13) = (
            state(10, 40, 50),
            state(11, 41, 50),
            state(12, 40, 50),
            state(13, 42, 50),
        );

        retire(&store, 10, at_10, at_11, &[]);
        assert!(holds(&store, 40), "the state at 12 still holds it");
        retire(&store, 11, at_11, at_12, &[]);
        assert!(!holds(&store, 41), "nothing after 11 wrote this one");
        retire(&store, 12, at_12, at_13, &[]);
        assert!(!holds(&store, 40), "the last state that held it is gone");
    }
    remove_test_directory(path);
}

#[test]
fn a_root_written_again_after_it_was_deleted_stands_for_the_new_state() {
    let path = test_directory("history-retirement-root-return");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        write_value(&store, 40, 10);
        retire(&store, 10, state(10, 40, 50), state(11, 41, 50), &[]);
        assert!(!holds(&store, 40));

        write_value(&store, 40, 20);
        retire(&store, 19, state(19, 40, 50), state(20, 41, 50), &[]);
        assert!(holds(&store, 40), "the state at 20 holds it again");
        retire(&store, 20, state(20, 40, 50), state(21, 41, 50), &[]);
        assert!(!holds(&store, 40));
    }
    remove_test_directory(path);
}

#[test]
fn a_root_the_next_state_keeps_stays() {
    let path = test_directory("history-retirement-root-kept");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        write_value(&store, 40, 10);
        retire(&store, 10, state(10, 40, 50), state(11, 40, 50), &[]);
        assert!(holds(&store, 40));
    }
    remove_test_directory(path);
}

#[test]
fn a_root_with_no_record_of_its_use_stays() {
    let path = test_directory("history-retirement-root-unknown");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        let mut batch = WriteBatch::default();
        store
            .put_value(
                &mut batch,
                schema::CF_STATE_VALUE,
                root(40).as_bytes(),
                &[40],
            )
            .unwrap();
        store.write_sync(batch).unwrap();
        retire(&store, 10, state(10, 40, 50), state(11, 41, 50), &[]);
        assert!(holds(&store, 40));
    }
    remove_test_directory(path);
}

#[test]
fn a_root_a_kept_state_holds_stays() {
    let path = test_directory("history-retirement-root-anchor");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        write_value(&store, 40, 10);
        retire(
            &store,
            10,
            state(10, 40, 50),
            state(11, 41, 50),
            &[state(7, 40, 50)],
        );
        assert!(
            holds(&store, 40),
            "a store checks its anchor each time it opens"
        );
    }
    remove_test_directory(path);
}

#[test]
fn retirement_keeps_a_genesis_priority_reused_by_an_old_cut() {
    let path = test_directory("history-retirement-genesis-priority");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        let genesis_id = root(70);
        let genesis = state(0, 40, 50);
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &store.cf(schema::CF_CUT_HEIGHT).unwrap(),
            0_u64.to_be_bytes(),
            genesis_id.as_bytes(),
        );
        batch.put_cf(
            &store.cf(schema::CF_CUT_STATE).unwrap(),
            genesis_id.as_bytes(),
            genesis.encode(),
        );
        store.write_sync(batch).unwrap();

        write_value(&store, 50, 10);
        write_value(&store, 41, 10);
        let kept = store
            .states_at(&store.heights_kept_for_good(None).unwrap())
            .unwrap();
        retire(&store, 10, state(10, 41, 50), state(11, 42, 51), &kept);

        assert!(holds(&store, 50));
        assert!(!holds(&store, 41));
    }
    remove_test_directory(path);
}

#[test]
fn a_value_a_held_cut_kept_goes_with_it_unless_a_state_above_holds_it() {
    let path = test_directory("history-retirement-held-values");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        write_value(&store, 40, 10);
        write_value(&store, 41, 11);
        write_value(&store, 42, 11);
        write_value(&store, 42, 15);
        // Keep the pinned cut at 10 after advancing the floor to 13.
        let above = state(13, 41, 50);

        retire(&store, 12, state(10, 41, 50), above, &[]);
        assert!(holds(&store, 41), "the state above still holds it");
        retire(&store, 12, state(10, 42, 50), above, &[]);
        assert!(holds(&store, 42), "a state above wrote it again");
        retire(
            &store,
            12,
            state(10, 40, 50),
            above,
            &[above, state(9, 40, 50)],
        );
        assert!(holds(&store, 40), "another kept state holds it");
        retire(&store, 12, state(10, 40, 50), above, &[]);
        assert!(!holds(&store, 40), "nothing above holds it");
    }
    remove_test_directory(path);
}

#[test]
fn values_of_every_kind_go_with_their_last_state() {
    let path = test_directory("history-retirement-kinds");
    {
        let store = TraiDagStore::open(&path, identity()).unwrap();
        // The rotating priority repeats while the queue advances.
        write_value(&store, 50, 10);
        write_value(&store, 40, 10);
        write_value(&store, 51, 11);
        write_value(&store, 41, 11);
        write_value(&store, 50, 12);
        write_value(&store, 42, 12);
        retire(&store, 10, state(10, 40, 50), state(11, 41, 51), &[]);
        assert!(!holds(&store, 40));
        assert!(holds(&store, 50), "the priority came back at 12");
        retire(&store, 11, state(11, 41, 51), state(12, 42, 50), &[]);
        assert!(!holds(&store, 51));
        assert!(!holds(&store, 41));
        retire(&store, 12, state(12, 42, 50), state(13, 43, 52), &[]);
        assert!(!holds(&store, 50));
        assert!(!holds(&store, 42));
    }
    remove_test_directory(path);
}
