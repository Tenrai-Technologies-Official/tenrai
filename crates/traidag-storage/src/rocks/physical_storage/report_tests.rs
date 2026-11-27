use super::*;

#[test]
fn an_unsupported_cf_does_not_become_a_partial_database_total() {
    assert_eq!(complete_total([Some(9), None, Some(11)]), None);
    assert_eq!(complete_total([Some(9), Some(11)]), Some(20));
    assert!(database_counter("rocksdb.num-running-compactions"));
    assert!(database_counter("rocksdb.num-running-flushes"));
    for property in [
        "rocksdb.total-sst-files-size",
        "rocksdb.total-blob-file-size",
        "rocksdb.size-all-mem-tables",
    ] {
        assert!(!database_counter(property));
    }
}

#[test]
#[should_panic(expected = "physical measurement property total exceeds u64")]
fn a_database_total_never_wraps() {
    let _ = complete_total([Some(u64::MAX), Some(1)]);
}

#[test]
fn nondefault_cf_bytes_are_in_database_totals_and_written_report() {
    let path = crate::rocks::test_support::test_directory("physical-property-totals");
    std::fs::create_dir_all(&path).unwrap();
    let store = TraiDagStore::open(path.join("rocks"), identity()).unwrap();
    let column = store.cf(schema::CF_WORK_BODY).unwrap();
    store.db.put_cf(&column, [71; 48], vec![83; 8_192]).unwrap();
    store.db.flush_cf(&column).unwrap();
    let name = "rocksdb.total-blob-file-size";
    let default_only = store.db.property_int_value(name).unwrap().unwrap();
    let sum = complete_total(schema::COLUMN_FAMILY_NAMES.into_iter().map(|name| {
        store
            .db
            .property_int_value_cf(&store.cf(name).unwrap(), "rocksdb.total-blob-file-size")
            .unwrap()
    }))
    .unwrap();
    assert!(
        sum > default_only,
        "the fixture puts a blob in a nondefault CF"
    );
    assert_eq!(database_property(&store, name), Some(sum));
    sample(&store, &path, "nondefault");
    let report = std::fs::read_to_string(path.join("properties.tsv")).unwrap();
    assert!(
        report
            .lines()
            .any(|line| line == format!("nondefault\tGLOBAL\t{name}\t{sum}"))
    );
    for counter in [
        "rocksdb.num-running-compactions",
        "rocksdb.num-running-flushes",
    ] {
        assert_eq!(
            database_property(&store, counter),
            store.db.property_int_value(counter).unwrap()
        );
    }
    drop(column);
    drop(store);
    crate::rocks::test_support::remove_test_directory(path);
}
