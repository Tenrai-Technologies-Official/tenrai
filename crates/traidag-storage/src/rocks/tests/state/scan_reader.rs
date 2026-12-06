use super::*;
use crate::StoreIdentity;
use crate::rocks::test_support::{remove_test_directory, test_directory};

#[test]
fn a_walk_of_a_whole_state_ends_at_its_next_read_once_the_node_stops() {
    let path = test_directory("scan-reader-stop");
    let identity =
        StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let reader = StateNodeScanReader {
        store: &store,
        view: None,
    };
    assert_eq!(reader.read_node(Hash384([7; 48])).unwrap(), None);
    store.stop_whole_state_walks();
    let error = reader.read_node(Hash384([7; 48])).unwrap_err();
    assert!(error.to_string().contains("the node stops"), "{error}");
    drop(store);
    remove_test_directory(path);
}
