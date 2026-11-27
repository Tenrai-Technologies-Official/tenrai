use super::*;
use crate::rocks::install_tests::identity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use tenrai_primitives::sha384_domain_hash;

fn id(index: u64) -> Hash384 {
    sha384_domain_hash(b"TRAI_TAKEN_BACK_TEST", &[&index.to_be_bytes()])
}

#[test]
fn take_backs_looked_up_in_parts_match_one_batch() {
    let path = test_directory("taken-back-parts");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let column = store.cf(schema::CF_STATE_RELEASE).unwrap();
    // Reacquire every third node at a separate height.
    // Records of other kinds bracket the take-backs in key order.
    for index in (0..30_000_u64).step_by(3) {
        let key = node_key(TAKEN_BACK, id(index));
        store
            .db
            .put_cf(&column, key, (index + 7).to_be_bytes())
            .unwrap();
    }
    let released = height_key(RELEASED, 5);
    store
        .db
        .put_cf(&column, released, encode_ids(&[id(2)]))
        .unwrap();
    let value_use = node_key(VALUE_WRITTEN, id(4));
    store
        .db
        .put_cf(&column, value_use, 9_u64.to_be_bytes())
        .unwrap();

    // Three parts of the release, a node twice and one never taken back.
    let ids = (0..20_000)
        .map(|index| id(index * 2))
        .chain([id(3), id(3), id(99_999)])
        .collect::<Vec<_>>();
    let one_batch = store.looked_up_take_backs(&ids).unwrap();
    assert_eq!(one_batch.iter().flatten().count(), 5_002);
    assert_eq!(one_batch[20_000], Some(10));
    assert_eq!(one_batch[20_001], Some(10));
    assert_eq!(one_batch[20_002], None);
    assert_eq!(store.taken_back_heights(&ids).unwrap(), one_batch);
    assert!(store.taken_back_heights(&[]).unwrap().is_empty());
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_install_expires_whole_heights_up_to_its_bound() {
    let path = test_directory("expiry-bound");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let column = store.cf(schema::CF_STATE_RELEASE).unwrap();
    for height in 10..13_u64 {
        let ids = (0..3)
            .map(|index| id(height * 10 + index))
            .collect::<Vec<_>>();
        store
            .db
            .put_cf(&column, height_key(RELEASED, height), encode_ids(&ids))
            .unwrap();
    }
    let expire = |most| {
        store
            .expired_releases(10, 12, &[], &[], most, Lookups::Install)
            .unwrap()
    };
    // The job between installs looks up on threads behind the node's own work, with the same
    // answers.
    let behind = store
        .expired_releases(10, 12, &[], &[], 100, Lookups::Behind)
        .unwrap();
    let install = expire(100);
    assert_eq!(
        (behind.finished, behind.expired, behind.next),
        (install.finished, install.expired, install.next)
    );
    // Past the bound the height under way still goes whole, and the next one waits.
    let two = expire(5);
    assert_eq!(
        (two.finished.clone(), two.expired.len(), two.next),
        (vec![10, 11], 6, 12)
    );
    let one = expire(2);
    assert_eq!(
        (one.finished.clone(), one.expired.len(), one.next),
        (vec![10], 3, 11)
    );
    let all = expire(100);
    assert_eq!(
        (all.finished, all.expired.len(), all.next),
        (vec![10, 11, 12], 9, 13)
    );
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_release_looks_up_only_take_backs_the_filter_names_and_finds_the_same() {
    let path = test_directory("taken-back-filter");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let column = store.cf(schema::CF_STATE_RELEASE).unwrap();
    let meta = store.cf(schema::CF_META).unwrap();
    // Start the cursor at height 20. Each later height owns a tenth of the records.
    // The unreferenced record at height 12 should survive the scan.
    store
        .db
        .put_cf(&meta, STATE_RELEASE_CURSOR_KEY, 20_u64.to_be_bytes())
        .unwrap();
    for height in 20..30_u64 {
        let ids = (0..1_000_u64)
            .filter(|index| index % 10 == height - 20)
            .map(id)
            .collect::<Vec<_>>();
        for taken in &ids {
            store
                .db
                .put_cf(&column, node_key(TAKEN_BACK, *taken), height.to_be_bytes())
                .unwrap();
        }
        store
            .db
            .put_cf(&column, height_key(TAKEN_BACK_AT, height), encode_ids(&ids))
            .unwrap();
    }
    store
        .db
        .put_cf(
            &column,
            node_key(TAKEN_BACK, id(5_000)),
            12_u64.to_be_bytes(),
        )
        .unwrap();

    let released = (0..2_000_u64)
        .map(id)
        .chain([id(5_000)])
        .collect::<Vec<_>>();
    let filtered = store
        .taken_back_heights_of_release(&released, Lookups::Install)
        .unwrap();
    let all = store.taken_back_heights(&released).unwrap();
    // The cursor scan must match individual lookups for every recorded node.
    for (index, (filtered, all)) in filtered.iter().zip(&all).enumerate() {
        match all {
            Some(height) if *height >= 20 => assert_eq!(filtered, all, "node {index}"),
            _ => assert!(filtered.is_none() || filtered == all, "node {index}"),
        }
    }
    assert_eq!(filtered[..2_000].iter().flatten().count(), 1_000);
    // The older entry must be absent from both read paths.
    assert!(all[2_000].is_some_and(|height| height < 20));

    // Merge the install's take-backs and drop heights below the new cursor.
    store.note_take_backs(30, &[id(1_500)], None);
    store
        .db
        .put_cf(
            &column,
            node_key(TAKEN_BACK, id(1_500)),
            30_u64.to_be_bytes(),
        )
        .unwrap();
    assert_eq!(
        store
            .taken_back_heights_of_release(&[id(1_500)], Lookups::Behind)
            .unwrap(),
        vec![Some(30)]
    );
    store.forget_take_backs_below(64);
    assert_eq!(
        store
            .taken_back_heights_of_release(&[id(1_500), id(3)], Lookups::Install)
            .unwrap(),
        vec![None, None]
    );
    drop((column, meta));
    drop(store);
    remove_test_directory(path);
}
