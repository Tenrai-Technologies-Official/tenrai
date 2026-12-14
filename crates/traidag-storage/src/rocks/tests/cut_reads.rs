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
fn walks_read_the_ten_second_stall_share_of_a_pressure_report() {
    let report = "some avg10=12.50 avg60=20.80 avg300=23.28 total=132794442925\n\
                  full avg10=9.84 avg60=19.22 avg300=21.34 total=121468870444\n";
    assert_eq!(super::stalled_share(report), Some(9.84));
    assert_eq!(
        super::stalled_share("some avg10=63.00 avg60=1.00 avg300=1.00 total=1\n"),
        None,
        "tasks that only some of the time wait, a walk's own reads among them, are no stall"
    );
    assert_eq!(super::stalled_share(""), None);
}

#[test]
fn a_walk_steps_back_only_for_a_while_after_a_slow_durable_write() {
    let slow = SlowSyncs::default();
    assert!(!slow.within(SLOW_SYNC_BACKOFF));
    slow.note();
    assert!(slow.within(SLOW_SYNC_BACKOFF));
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        !slow.within(Duration::from_millis(5)),
        "the step back ends after its window"
    );
    assert!(slow.within(SLOW_SYNC_BACKOFF));
}

#[test]
fn only_a_slow_durable_write_makes_the_walks_of_a_store_step_back() {
    let path = test_directory("cut-reads-slow-sync");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let at = std::panic::Location::caller();
    let slow = super::super::SLOW_SYNC_WRITE;
    assert!(!store.walk_steps_back());
    store.note_slow_sync(Duration::ZERO, slow - Duration::from_millis(1), at);
    assert!(!store.walk_steps_back(), "a write below the slow mark");
    store.note_slow_sync(slow / 2, slow - slow / 2, at);
    assert!(
        store.walk_steps_back(),
        "a write that waited and took the slow mark"
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn walks_share_one_read_rate_and_a_wait_earns_no_burst() {
    let pace = WalkPace::new(1_000, 250);
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    assert_eq!(pace.start_at(1, false, t0), t0);
    assert_eq!(
        pace.start_at(1, false, t0),
        t0 + ms(1),
        "the next reader waits its slot"
    );
    assert_eq!(pace.start_at(10, false, t0), t0 + ms(2));
    assert_eq!(
        pace.start_at(1, false, t0),
        t0 + ms(12),
        "a batch takes a slot per node"
    );
    let idle = t0 + ms(500);
    assert_eq!(
        pace.start_at(1, false, idle),
        idle,
        "time without reads is not saved up"
    );
    assert_eq!(pace.start_at(1, false, idle), idle + ms(1));
    assert_eq!(pace.start_at(1, true, idle), idle + ms(2));
    assert_eq!(
        pace.start_at(1, false, idle),
        idle + ms(6),
        "after a slow durable write a read takes the slot of the lower rate"
    );
}

#[test]
fn reads_charged_and_not_made_go_back_but_never_more_than_their_charge() {
    let pace = WalkPace::new(1_024, 256);
    let t0 = Instant::now();
    let us = Duration::from_micros;
    assert_eq!(pace.start_at(512, false, t0), t0);
    pace.give_back(496);
    assert_eq!(
        pace.start_at(1, false, t0),
        t0 + us(15_625),
        "only the reads made stay charged"
    );
    pace.give_back(1);
    assert_eq!(pace.start_at(16, true, t0), t0 + us(15_625));
    pace.give_back(16);
    assert_eq!(
        pace.start_at(1, false, t0),
        t0 + us(62_500),
        "reads charged at the lower rate go back at the higher one"
    );
}

#[test]
fn an_export_checkpoint_reads_at_the_rate_of_its_store() {
    let path = test_directory("cut-reads-shared-pace");
    let live = TraiDagStore::open(&path, identity()).unwrap();
    live.write_export_checkpoint(5).unwrap();
    let checkpoint = live.open_export_checkpoint(5).unwrap();
    assert!(Arc::ptr_eq(&live.walk_pace, &checkpoint.walk_pace));
    drop(checkpoint);
    live.remove_export_checkpoints_except(None).unwrap();
    drop(live);
    remove_test_directory(path);
}

#[test]
fn walk_turns_keep_to_the_rate() {
    let path = test_directory("cut-reads-rate");
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let reads = WALK_READS_PER_SECOND / 20;
    let started = Instant::now();
    for _ in 0..reads {
        drop(store.walk_turn());
    }
    drop(store.walk_turn_for(usize::try_from(reads).unwrap()));
    drop(store.walk_turn());
    assert!(
        started.elapsed() >= Duration::from_millis(99),
        "two twentieths of the rate take a tenth of a second at least"
    );
    drop(store);
    remove_test_directory(path);
}
