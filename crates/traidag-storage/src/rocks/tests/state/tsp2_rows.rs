use super::tsp2_rows::{Tsp2RowsKept, tsp2_anchor_key, tsp2_row_ends_key, tsp2_statement_key};
use super::{TraiDagStore, Tsp2RowError, schema};
use crate::{
    StoreIdentity,
    rocks::test_support::{remove_test_directory, test_directory},
};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::Tsp2NoteNullifier;
use tenrai_traidag::tsp2::cut_items::{
    Tsp2CutItems, Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId,
};

fn identity() -> StoreIdentity {
    StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap()
}

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

fn cut_items(marker: u8) -> Tsp2CutItems {
    Tsp2CutItems::new(
        vec![hash(marker)],
        vec![Tsp2StatementId {
            class: Tsp2StatementClass::Exit,
            digest: hash(marker + 1),
        }],
    )
    .unwrap()
}

/// Writes one cut's rows as an install does.
fn write_cut(store: &TraiDagStore, height: u64, items: &Tsp2CutItems) {
    let mut batch = WriteBatch::default();
    for id in items.ids() {
        store
            .put_value(
                &mut batch,
                schema::CF_TSP2_ITEM,
                &id.encode(),
                &[height as u8; 32],
            )
            .unwrap();
    }
    store
        .put_value(
            &mut batch,
            schema::CF_TSP2_CUT_ITEMS,
            &height.to_be_bytes(),
            &items.encode(),
        )
        .unwrap();
    store.write_sync(batch).unwrap();
}

fn write_nullifiers(store: &TraiDagStore, height: u64, markers: &[u8]) {
    let mut batch = WriteBatch::default();
    for (position, marker) in markers.iter().enumerate() {
        let mut key = height.to_be_bytes().to_vec();
        key.push(position as u8);
        store
            .put_value(
                &mut batch,
                schema::CF_TSP2_NULLIFIER,
                &key,
                hash(*marker).as_bytes(),
            )
            .unwrap();
    }
    store.write_sync(batch).unwrap();
}

#[test]
fn a_cut_keeps_its_items_until_they_fall_below_the_floor() {
    let path = test_directory("tsp2-rows-items");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let (early, late) = (cut_items(10), cut_items(20));
    write_cut(&store, 5, &early);
    write_cut(&store, 9, &late);

    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    assert_eq!(store.tsp2_cut_items(6).unwrap(), Tsp2CutItems::default());
    let id = early.ids().next().unwrap();
    assert_eq!(store.tsp2_item(id).unwrap(), Some(vec![5; 32]));
    assert_eq!(
        store.tsp2_item(Tsp2ItemId::Registration(hash(99))).unwrap(),
        None
    );

    // A floor at the height of a cut keeps that cut.
    assert!(!store.drop_tsp2_items_below(5, 8, false).unwrap());
    assert_eq!(store.tsp2_item(id).unwrap(), Some(vec![5; 32]));

    // At most `maximum` cuts per call; the rest wait for the next.
    assert!(store.drop_tsp2_items_below(10, 1, false).unwrap());
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    assert_eq!(store.tsp2_item(id).unwrap(), None);
    let later = late.ids().next().unwrap();
    assert_eq!(store.tsp2_item(later).unwrap(), Some(vec![9; 32]));
    assert!(!store.drop_tsp2_items_below(10, 1, false).unwrap());
    assert_eq!(store.tsp2_item(later).unwrap(), None);
    assert_eq!(store.tsp2_cut_items(9).unwrap(), late);
    assert_eq!(store.retire_tsp2_metadata_below(10, 1).unwrap(), 1);
    assert!(store.tsp2_cut_items(5).unwrap().is_empty());
    assert_eq!(store.tsp2_cut_items(9).unwrap(), late);
    assert_eq!(store.retire_tsp2_metadata_below(10, 1).unwrap(), 1);
    assert!(store.tsp2_cut_items(9).unwrap().is_empty());

    drop(store);
    remove_test_directory(path);
}

#[test]
fn the_cuts_that_ran_items_come_newest_first_below_a_height() {
    let path = test_directory("tsp2-rows-before");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let (first, second, third) = (cut_items(10), cut_items(20), cut_items(30));
    write_cut(&store, 5, &first);
    write_cut(&store, 9, &second);
    write_cut(&store, 300, &third);

    let heights = |before, maximum| -> Vec<u64> {
        store
            .tsp2_cut_items_before(before, maximum)
            .unwrap()
            .into_iter()
            .map(|(height, _)| height)
            .collect()
    };
    assert_eq!(heights(1_000, 8), [300, 9, 5]);
    assert_eq!(heights(1_000, 2), [300, 9], "at most `maximum`");
    assert_eq!(heights(300, 8), [9, 5], "below the height, not at it");
    assert_eq!(heights(9, 8), [5]);
    assert_eq!(heights(5, 8), Vec::<u64>::new());
    assert_eq!(heights(0, 8), Vec::<u64>::new());
    assert_eq!(store.tsp2_cut_items_before(301, 1).unwrap(), [(300, third)]);

    drop(store);
    remove_test_directory(path);
}

#[test]
fn nullifiers_come_in_whole_cuts_in_height_order() {
    let path = test_directory("tsp2-rows-nullifiers");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    write_nullifiers(&store, 300, &[3, 4]);
    write_nullifiers(&store, 5, &[1, 2]);
    write_nullifiers(&store, 7, &[5]);

    let heights = |from, limit| -> Vec<u64> {
        store
            .tsp2_nullifiers_from(from, limit)
            .unwrap()
            .into_iter()
            .map(|row| row.height)
            .collect()
    };
    assert_eq!(heights(0, 16), [5, 5, 7, 300, 300]);
    assert_eq!(heights(6, 16), [7, 300, 300], "from a height on");
    assert_eq!(heights(301, 16), Vec::<u64>::new());
    assert_eq!(heights(0, 1), [5, 5], "a page never ends inside a cut");
    assert_eq!(heights(0, 3), [5, 5, 7]);
    let first = &store.tsp2_nullifiers_from(5, 1).unwrap()[0];
    assert_eq!(
        first.nullifier,
        Tsp2NoteNullifier::from_hash384(hash(1)).unwrap()
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_malformed_row_is_refused() {
    let path = test_directory("tsp2-rows-malformed");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let mut batch = WriteBatch::default();
    store
        .put_value(
            &mut batch,
            schema::CF_TSP2_CUT_ITEMS,
            &5_u64.to_be_bytes(),
            &[9],
        )
        .unwrap();
    let mut key = 6_u64.to_be_bytes().to_vec();
    key.push(0);
    store
        .put_value(&mut batch, schema::CF_TSP2_NULLIFIER, &key, &[1; 47])
        .unwrap();
    store.write_sync(batch).unwrap();

    assert!(matches!(
        store.tsp2_cut_items(5),
        Err(Tsp2RowError::Malformed(5))
    ));
    assert!(matches!(
        store.tsp2_nullifiers_from(6, 8),
        Err(Tsp2RowError::Malformed(_))
    ));

    drop(store);
    remove_test_directory(path);
}

/// The notes and records of a cut and where its notes end, as an install writes them.
fn write_rows(
    store: &TraiDagStore,
    height: u64,
    items: &Tsp2CutItems,
    notes: std::ops::Range<u64>,
    records: std::ops::Range<u64>,
) {
    let mut batch = WriteBatch::default();
    for note in notes.clone() {
        let key = note.to_be_bytes();
        store
            .put_value(&mut batch, schema::CF_TSP2_NOTE_ENTRY, &key, &[1; 8])
            .unwrap();
        store
            .put_value(&mut batch, schema::CF_TSP2_CAPSULE, &key, &[2; 8])
            .unwrap();
    }
    for record in records {
        store
            .put_value(
                &mut batch,
                schema::CF_TSP2_HISTORY_META,
                &record.to_be_bytes(),
                &[3; 8],
            )
            .unwrap();
    }
    for statement in items.statements() {
        store
            .put_value(
                &mut batch,
                schema::CF_TSP2_HISTORY_META,
                &tsp2_statement_key(*statement),
                &height.to_be_bytes(),
            )
            .unwrap();
    }
    if !notes.is_empty() {
        store
            .put_value(
                &mut batch,
                schema::CF_TSP2_HISTORY_META,
                &tsp2_row_ends_key(height),
                &notes.end.to_be_bytes(),
            )
            .unwrap();
    }
    store.write_sync(batch).unwrap();
}

/// Two cuts with notes, records, spends and a statement each, and a row of another kind.
fn store_with_rows(path: &std::path::Path) -> (TraiDagStore, Tsp2CutItems, Tsp2CutItems) {
    let store = TraiDagStore::open(path, identity()).unwrap();
    let (early, late) = (cut_items(10), cut_items(20));
    write_cut(&store, 5, &early);
    write_cut(&store, 9, &late);
    write_rows(&store, 5, &early, 0..4, 0..1);
    write_rows(&store, 9, &late, 4..6, 1..3);
    write_nullifiers(&store, 5, &[1, 2]);
    write_nullifiers(&store, 9, &[3]);
    let mut batch = WriteBatch::default();
    store
        .put_value(
            &mut batch,
            schema::CF_TSP2_HISTORY_META,
            &tsp2_anchor_key(2),
            &[4; 8],
        )
        .unwrap();
    store.write_sync(batch).unwrap();
    (store, early, late)
}

fn holds(store: &TraiDagStore, column: &'static str, index: u64) -> bool {
    store
        .get_value(column, &index.to_be_bytes())
        .unwrap()
        .is_some()
}

#[test]
fn the_rows_of_a_cut_go_with_its_items_but_the_record_log_stays_whole() {
    let path = test_directory("tsp2-rows-retired");
    let (store, early, late) = store_with_rows(&path);
    assert_eq!(
        store.tsp2_rows_kept().unwrap(),
        Tsp2RowsKept::default(),
        "nothing went yet"
    );
    let height_of = |items: &Tsp2CutItems| {
        store
            .tsp2_statement_height(*items.statements().first().unwrap())
            .unwrap()
    };
    assert_eq!(height_of(&early), Some(5));

    assert!(
        !store.drop_tsp2_items_below(5, 8, false).unwrap(),
        "a floor at a cut keeps that cut"
    );
    assert!(holds(&store, schema::CF_TSP2_NOTE_ENTRY, 0));
    assert_eq!(store.tsp2_rows_kept().unwrap(), Tsp2RowsKept::default());

    assert!(!store.drop_tsp2_items_below(6, 8, false).unwrap());
    assert_eq!(
        store.tsp2_rows_kept().unwrap(),
        Tsp2RowsKept {
            first_note: 4,
            first_spend_height: 6
        }
    );
    for index in 0..4 {
        assert!(
            !holds(&store, schema::CF_TSP2_NOTE_ENTRY, index),
            "the entry of note {index}"
        );
        assert!(
            !holds(&store, schema::CF_TSP2_CAPSULE, index),
            "the capsule of note {index}"
        );
    }
    for index in 4..6 {
        assert!(
            holds(&store, schema::CF_TSP2_NOTE_ENTRY, index),
            "the entry of note {index}"
        );
        assert!(
            holds(&store, schema::CF_TSP2_CAPSULE, index),
            "the capsule of note {index}"
        );
    }
    for index in 0..3 {
        assert!(
            holds(&store, schema::CF_TSP2_HISTORY_META, index),
            "the record {index}"
        );
    }
    assert_eq!(height_of(&early), Some(5));
    assert_eq!(store.retire_tsp2_metadata_below(6, 8).unwrap(), 1);
    assert_eq!(height_of(&early), None);
    assert_eq!(height_of(&late), Some(9));
    let left = store.tsp2_nullifiers_from(0, 8).unwrap();
    assert_eq!(left.iter().map(|row| row.height).collect::<Vec<_>>(), [9]);
    assert!(
        store
            .get_value(schema::CF_TSP2_HISTORY_META, &tsp2_anchor_key(2))
            .unwrap()
            .is_some(),
        "rows of other kinds in the column stay"
    );
    assert!(
        store
            .get_value(schema::CF_TSP2_HISTORY_META, &tsp2_row_ends_key(9))
            .unwrap()
            .is_some(),
        "the late cut still knows where its notes end"
    );

    // The next floor takes the rest, and a store that reopens still knows.
    assert!(!store.drop_tsp2_items_below(10, 8, false).unwrap());
    let kept = Tsp2RowsKept {
        first_note: 6,
        first_spend_height: 10,
    };
    assert_eq!(store.tsp2_rows_kept().unwrap(), kept);
    assert!(!holds(&store, schema::CF_TSP2_NOTE_ENTRY, 5));
    assert!(store.tsp2_nullifiers_from(0, 8).unwrap().is_empty());
    assert!(
        holds(&store, schema::CF_TSP2_HISTORY_META, 2),
        "the record log stays whole"
    );
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(store.tsp2_rows_kept().unwrap(), kept);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_node_that_keeps_private_rows_drops_only_the_items_and_where_their_notes_end() {
    let path = test_directory("tsp2-rows-kept");
    let (store, early, _) = store_with_rows(&path);
    assert!(!store.drop_tsp2_items_below(10, 8, true).unwrap());
    assert_eq!(
        store.tsp2_rows_kept().unwrap(),
        Tsp2RowsKept::default(),
        "it holds them all"
    );
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    assert_eq!(store.tsp2_item(early.ids().next().unwrap()).unwrap(), None);
    for index in 0..6 {
        assert!(
            holds(&store, schema::CF_TSP2_NOTE_ENTRY, index),
            "the entry of note {index}"
        );
        assert!(
            holds(&store, schema::CF_TSP2_CAPSULE, index),
            "the capsule of note {index}"
        );
    }
    assert_eq!(store.tsp2_nullifiers_from(0, 8).unwrap().len(), 3);
    assert_eq!(
        store
            .tsp2_statement_height(*early.statements().first().unwrap())
            .unwrap(),
        Some(5)
    );
    assert_eq!(store.retire_tsp2_metadata_below(10, 8).unwrap(), 2);
    assert!(store.tsp2_cut_items(5).unwrap().is_empty());
    assert_eq!(
        store
            .tsp2_statement_height(*early.statements().first().unwrap())
            .unwrap(),
        None
    );
    assert_eq!(store.tsp2_nullifiers_from(0, 8).unwrap().len(), 3);
    for index in 0..6 {
        assert!(holds(&store, schema::CF_TSP2_NOTE_ENTRY, index));
        assert!(holds(&store, schema::CF_TSP2_CAPSULE, index));
    }
    drop(store);
    remove_test_directory(path);
}

#[test]
fn raw_private_cursor_restarts_without_deleting_compact_identifiers() {
    let path = test_directory("private-raw-cursor-restart");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let (early, late) = (cut_items(40), cut_items(50));
    write_cut(&store, 5, &early);
    write_cut(&store, 9, &late);
    assert!(store.drop_tsp2_items_below(10, 1, true).unwrap());
    assert!(
        store
            .tsp2_item(early.ids().next().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .tsp2_item(late.ids().next().unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert!(!store.drop_tsp2_items_below(10, 1, true).unwrap());
    assert!(
        store
            .tsp2_item(late.ids().next().unwrap())
            .unwrap()
            .is_none()
    );
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    assert_eq!(store.tsp2_cut_items(9).unwrap(), late);
    assert!(!store.drop_tsp2_items_below(10, 1, true).unwrap());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_bad_private_list_cannot_partially_delete_frames_or_advance_raw_progress() {
    let path = test_directory("private-raw-batch-corruption");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let early = cut_items(40);
    write_cut(&store, 5, &early);
    let mut batch = WriteBatch::default();
    store
        .put_value(
            &mut batch,
            schema::CF_TSP2_CUT_ITEMS,
            &9u64.to_be_bytes(),
            &[255],
        )
        .unwrap();
    store.write_sync(batch).unwrap();
    assert!(store.drop_tsp2_items_below(10, 8, true).is_err());
    assert!(
        store
            .tsp2_item(early.ids().next().unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    assert_eq!(store.tsp2_rows_kept().unwrap(), Tsp2RowsKept::default());
    assert!(store.retire_tsp2_metadata_below(10, 8).is_err());
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    assert_eq!(store.read_compact_history_floor().unwrap(), 0);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn production_private_retirement_reuses_one_store_lock_and_completes() {
    let path = test_directory("private-production-retirement-lock");
    let (store, early, late) = store_with_rows(&path);
    store
        .db
        .put_cf(
            &store.cf(schema::CF_RETENTION).unwrap(),
            super::retention::BODY_HISTORY_FLOOR_KEY,
            6u64.to_be_bytes(),
        )
        .unwrap();
    let worker_store = store.clone();
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        send.send(
            worker_store.retire_tsp2_items(crate::BodyPruningLimits::new(8, 64).unwrap(), true),
        )
        .unwrap();
    });
    assert!(
        !receive
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("production raw retirement must not reacquire its own mutex")
            .unwrap()
    );
    worker.join().unwrap();
    assert!(
        store
            .tsp2_item(early.ids().next().unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .tsp2_item(late.ids().next().unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    assert!(holds(&store, schema::CF_TSP2_NOTE_ENTRY, 0));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_different_stores_lock_cannot_authorize_private_raw_retirement() {
    let path = test_directory("private-retirement-wrong-lock");
    let other_path = test_directory("private-retirement-other-lock");
    let (store, early, _) = store_with_rows(&path);
    let other = TraiDagStore::open(&other_path, identity()).unwrap();
    let guard = other.acquire_install_lock().unwrap();
    assert!(
        store
            .drop_tsp2_items_below_locked(&guard, 6, 8, true)
            .is_err()
    );
    assert!(
        store
            .tsp2_item(early.ids().next().unwrap())
            .unwrap()
            .is_some()
    );
    assert_eq!(store.tsp2_cut_items(5).unwrap(), early);
    drop(guard);
    drop((store, other));
    remove_test_directory(path);
    remove_test_directory(other_path);
}
