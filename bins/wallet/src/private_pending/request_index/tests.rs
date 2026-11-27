use super::*;
use std::collections::BTreeMap;
fn db() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE private_request_index(key TEXT PRIMARY KEY,node BLOB NOT NULL) WITHOUT ROWID;").unwrap();
    db
}
fn key(n: u64) -> String {
    digest(b"test-request-key", &n.to_be_bytes())
}
fn value(n: u64) -> String {
    digest(b"test-request-value", &n.to_be_bytes())
}
#[test]
fn ordered_reverse_and_random_inserts_match_complete_reference_map() {
    for mode in 0..3 {
        let db = db();
        let mut root = None;
        let mut expected = BTreeMap::new();
        let mut order = (0..512u64).collect::<Vec<_>>();
        if mode < 2 {
            order.sort_by_key(|n| key(*n));
        }
        if mode == 1 {
            order.reverse();
        }
        if mode == 2 {
            let mut state = 9u64;
            for i in (1..order.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let at = (state % (i as u64 + 1)) as usize;
                order.swap(i, at);
            }
        }
        for n in order {
            let (k, v) = (key(n), value(n));
            root = Some(insert(&db, &root, &k, &v).unwrap());
            expected.insert(k, v);
            assert_eq!(root.as_ref().unwrap().count, expected.len() as u64);
            assert!(root.as_ref().unwrap().height < 20);
        }
        for (k, v) in &expected {
            assert_eq!(lookup(&db, &root, k).unwrap().as_ref(), Some(v));
        }
        for n in 512..640 {
            assert_eq!(lookup(&db, &root, &key(n)).unwrap(), None);
        }
        for n in (0..512).step_by(7) {
            let k = key(n);
            let v = value(n + 1000);
            root = Some(insert(&db, &root, &k, &v).unwrap());
            expected.insert(k, v);
        }
        assert_eq!(root.as_ref().unwrap().count, 512);
        for (k, v) in &expected {
            assert_eq!(lookup(&db, &root, k).unwrap().as_ref(), Some(v));
        }
    }
}
#[test]
fn rolled_back_rotations_restore_every_prior_path_and_absence() {
    let mut db = db();
    let mut root = None;
    for n in 0..40 {
        root = Some(insert(&db, &root, &key(n), &value(n)).unwrap());
    }
    let tx = db.transaction().unwrap();
    let mut tentative = root.clone();
    for n in 40..96 {
        tentative = Some(insert(&tx, &tentative, &key(n), &value(n)).unwrap());
    }
    assert_eq!(lookup(&tx, &tentative, &key(80)).unwrap(), Some(value(80)));
    tx.rollback().unwrap();
    for n in 0..40 {
        assert_eq!(lookup(&db, &root, &key(n)).unwrap(), Some(value(n)));
    }
    for n in 40..96 {
        assert_eq!(lookup(&db, &root, &key(n)).unwrap(), None);
    }
}
#[test]
fn missing_or_substituted_nodes_are_errors_never_authenticated_absence() {
    let db = db();
    let mut root = None;
    for n in 0..16 {
        root = Some(insert(&db, &root, &key(n), &value(n)).unwrap());
    }
    let r = root.as_ref().unwrap();
    let original: Vec<u8> = db
        .query_row(
            "SELECT node FROM private_request_index WHERE key=?1",
            [&r.key],
            |x| x.get(0),
        )
        .unwrap();
    db.execute("DELETE FROM private_request_index WHERE key=?1", [&r.key])
        .unwrap();
    assert!(lookup(&db, &root, &key(1000)).is_err());
    let mut altered: Node = serde_json::from_slice(&original).unwrap();
    altered.value = value(4000);
    db.execute(
        "INSERT INTO private_request_index VALUES(?1,?2)",
        params![r.key, serde_json::to_vec(&altered).unwrap()],
    )
    .unwrap();
    assert!(lookup(&db, &root, &r.key).is_err());
    db.execute(
        "UPDATE private_request_index SET node=?1 WHERE key=?2",
        params![original, r.key],
    )
    .unwrap();
    let mut wrong = root.clone().unwrap();
    wrong.count += 1;
    assert!(lookup(&db, &Some(wrong), &key(1000)).is_err());
}

#[test]
fn authenticated_pages_exhaust_the_same_sorted_map_without_offset_gaps() {
    let db = db();
    let mut root = None;
    let mut expected = BTreeMap::new();
    for n in 0..160 {
        let (k, v) = (key(n), value(n));
        root = Some(insert(&db, &root, &k, &v).unwrap());
        expected.insert(k, v);
    }
    let mut actual = Vec::new();
    let mut after = None;
    loop {
        let page = page(&db, &root, after.as_deref(), 7).unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 7);
        assert!(page.windows(2).all(|p| p[0].0 < p[1].0));
        if let Some(previous) = &after {
            assert!(page[0].0 > *previous);
        }
        after = page.last().map(|p| p.0.clone());
        actual.extend(page);
    }
    assert_eq!(actual, expected.into_iter().collect::<Vec<_>>());
}

fn ranked_key(n: u64) -> String {
    format!("{n:096x}")
}
fn assert_complete_tree(
    db: &Connection,
    root: &Option<Pointer>,
    expected: &BTreeMap<String, String>,
) {
    fn walk(
        db: &Connection,
        pointer: &Option<Pointer>,
        low: Option<&str>,
        high: Option<&str>,
        actual: &mut BTreeMap<String, String>,
    ) -> (u8, u64) {
        let Some(pointer) = pointer else {
            return (0, 0);
        };
        let node = read(db, pointer).unwrap();
        assert!(low.is_none_or(|low| node.key.as_str() > low));
        assert!(high.is_none_or(|high| node.key.as_str() < high));
        let (lh, lc) = walk(db, &node.left, low, Some(&node.key), actual);
        let (rh, rc) = walk(db, &node.right, Some(&node.key), high, actual);
        assert!((i16::from(lh) - i16::from(rh)).abs() <= 1);
        let (height, count) = (lh.max(rh) + 1, lc + rc + 1);
        assert_eq!((pointer.height, pointer.count), (height, count));
        assert!(actual.insert(node.key, node.value).is_none());
        (height, count)
    }
    let mut actual = BTreeMap::new();
    walk(db, root, None, None, &mut actual);
    assert_eq!(&actual, expected);
    let rows: u64 = db
        .query_row("SELECT COUNT(*) FROM private_request_index", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(rows, expected.len() as u64);
    for (key, value) in expected {
        assert_eq!(lookup(db, root, key).unwrap().as_ref(), Some(value));
    }
    for missing in [0, 99] {
        assert_eq!(lookup(db, root, &ranked_key(missing)).unwrap(), None);
    }
}

#[test]
fn fused_double_rotations_persist_only_balanced_authenticated_nodes() {
    // Cover both rotation directions, both pivot skews and height-two trees.
    // The first and third cases exercise rotations through an unbalanced intermediate node.
    let cases: &[(&[u64], u64)] = &[
        (&[50, 20, 70, 10, 40, 30], 40),
        (&[50, 20, 70, 10, 30, 40], 30),
        (&[20, 10, 50, 30, 70, 40], 30),
        (&[20, 10, 50, 40, 70, 30], 40),
        (&[30, 10, 20], 20),
        (&[10, 30, 20], 20),
    ];
    for &(order, expected_root) in cases {
        let db = db();
        let mut root = None;
        let mut expected = BTreeMap::new();
        for &n in order {
            let (key, value) = (ranked_key(n), value(n));
            root = Some(insert(&db, &root, &key, &value).unwrap());
            expected.insert(key, value);
            assert_complete_tree(&db, &root, &expected);
        }
        assert_eq!(root.as_ref().unwrap().key, ranked_key(expected_root));
        assert_eq!(
            page(&db, &root, None, 65).unwrap(),
            expected.into_iter().collect::<Vec<_>>()
        );
    }
}

fn stored_rows(db: &Connection) -> Vec<(String, Vec<u8>)> {
    let mut statement = db
        .prepare("SELECT key,node FROM private_request_index ORDER BY key")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

#[test]
fn fused_double_rotations_roll_back_exactly_and_preserve_authenticated_roots() {
    for order in [[50, 20, 70, 10, 40, 30], [20, 10, 50, 30, 70, 40]] {
        let mut db = db();
        let mut root = None;
        let mut expected = BTreeMap::new();
        for &n in &order[..5] {
            let (key, value) = (ranked_key(n), value(n));
            root = Some(insert(&db, &root, &key, &value).unwrap());
            expected.insert(key, value);
        }
        let before = stored_rows(&db);
        let (key, new_value) = (ranked_key(order[5]), value(order[5]));
        let tx = db.transaction().unwrap();
        let tentative = Some(insert(&tx, &root, &key, &new_value).unwrap());
        let mut tentative_expected = expected.clone();
        tentative_expected.insert(key.clone(), new_value.clone());
        assert_complete_tree(&tx, &tentative, &tentative_expected);
        tx.rollback().unwrap();
        assert_eq!(stored_rows(&db), before);
        assert_complete_tree(&db, &root, &expected);
        assert_eq!(lookup(&db, &root, &key).unwrap(), None);

        root = Some(insert(&db, &root, &key, &new_value).unwrap());
        expected.insert(key.clone(), new_value);
        let replacement = value(1000);
        root = Some(insert(&db, &root, &key, &replacement).unwrap());
        expected.insert(key, replacement);
        assert_complete_tree(&db, &root, &expected);
        assert_eq!(root.as_ref().unwrap().count, 6);
    }
}

#[test]
fn unbalanced_final_nodes_still_fail_without_rewriting_authenticated_rows() {
    let db = db();
    let leaf = write(
        &db,
        Node {
            key: ranked_key(10),
            value: value(10),
            left: None,
            right: None,
        },
    )
    .unwrap();
    let child = write(
        &db,
        Node {
            key: ranked_key(20),
            value: value(20),
            left: Some(leaf),
            right: None,
        },
    )
    .unwrap();
    let before = stored_rows(&db);
    let error = write(
        &db,
        Node {
            key: ranked_key(30),
            value: value(30),
            left: Some(child),
            right: None,
        },
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unbalanced private request index write")
    );
    assert_eq!(stored_rows(&db), before);
}
