use super::*;
use crate::rocks::install_tests::identity;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[test]
fn a_walk_reads_with_all_its_readers_while_no_cut_reads() {
    let path = test_directory("cut-reads-idle");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let first = store.walk_turn();
    let second = store.walk_turn();
    assert!(!first.takes_turns() && !second.takes_turns());
    drop((first, second));
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_walk_reads_two_nodes_at_a_time_while_a_cut_reads_and_never_stops() {
    let path = test_directory("cut-reads-busy");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let reading = store.reading_for_a_cut();
    let nested = store.reading_for_a_cut();
    drop(nested);
    assert!(store.cut_reads_running());

    let turn = store.walk_turn();
    let second = store.walk_turn();
    assert!(turn.takes_turns() && second.takes_turns());
    let waited = AtomicBool::new(true);
    std::thread::scope(|scope| {
        let other = scope.spawn(|| {
            let next = store.walk_turn();
            waited.load(Ordering::Acquire) && next.takes_turns()
        });
        std::thread::sleep(Duration::from_millis(50));
        waited.store(false, Ordering::Release);
        drop(turn);
        assert!(
            !other.join().unwrap(),
            "a third reader waited for a turn to end"
        );
    });
    drop(second);
    // Every reader still gets its turn while cuts never end.
    for _ in 0..1_000 {
        drop(store.walk_turn());
    }
    drop(reading);
    assert!(!store.cut_reads_running());
    assert!(!store.walk_turn().takes_turns());
    drop(store);
    remove_test_directory(path);
}

#[test]
fn walks_read_the_ten_second_share_of_a_pressure_report() {
    let report = "some avg10=12.50 avg60=20.80 avg300=23.28 total=132794442925\n\
                  full avg10=9.84 avg60=19.22 avg300=21.34 total=121468870444\n";
    assert_eq!(super::waited_share(report), Some(12.5));
    assert_eq!(
        super::waited_share("full avg10=3.00 avg60=1.00 avg300=1.00 total=1\n"),
        None
    );
    assert_eq!(super::waited_share(""), None);
}
