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
        paced: false,
        stop: None,
    };
    assert_eq!(reader.read_node(Hash384([7; 48])).unwrap(), None);
    store.stop_whole_state_walks();
    let error = reader.read_node(Hash384([7; 48])).unwrap_err();
    assert!(error.to_string().contains("the node stops"), "{error}");
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_walk_with_its_own_stop_ends_alone() {
    let path = test_directory("scan-reader-own-stop");
    let identity =
        StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let stopped = StateNodeScanReader {
        store: &store,
        view: None,
        paced: false,
        stop: Some(&stop),
    };
    let other = StateNodeScanReader {
        store: &store,
        view: None,
        paced: false,
        stop: None,
    };
    assert_eq!(stopped.read_node(Hash384([7; 48])).unwrap(), None);
    stop.store(true, std::sync::atomic::Ordering::Release);
    let error = stopped.read_node(Hash384([7; 48])).unwrap_err();
    assert!(error.to_string().contains("the node stops"), "{error}");
    assert!(!store.walks_stopped(), "the store walks on");
    assert_eq!(other.read_node(Hash384([7; 48])).unwrap(), None);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_paced_walk_takes_the_walks_rate_also_without_a_view() {
    let path = test_directory("scan-reader-paced");
    let identity =
        StoreIdentity::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap();
    let store = TraiDagStore::open(&path, identity).unwrap();
    let before = store.walk_pace.next_start();
    let unpaced = StateNodeScanReader {
        store: &store,
        view: None,
        paced: false,
        stop: None,
    };
    assert_eq!(unpaced.read_node(Hash384([7; 48])).unwrap(), None);
    assert_eq!(
        store.walk_pace.next_start(),
        before,
        "no charge without pacing"
    );
    let paced = StateNodeScanReader {
        store: &store,
        view: None,
        paced: true,
        stop: None,
    };
    assert_eq!(paced.read_node(Hash384([7; 48])).unwrap(), None);
    assert!(
        store.walk_pace.next_start() > before,
        "a paced read is charged to the walks' rate"
    );
    drop(store);
    remove_test_directory(path);
}
