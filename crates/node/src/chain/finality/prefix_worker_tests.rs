use super::PrefixWorker;
use crate::chain::engine::prefix::PREFIX_RUNS;
use crate::chain::engine::tests::{directory, engine, mine, receipt_for_current_head};
use std::time::{Duration, Instant};

fn prefix_runs() -> usize {
    PREFIX_RUNS.with(std::cell::Cell::get)
}

#[test]
fn the_worker_runs_the_next_prefix_before_the_build_asks_for_it() {
    let path = directory("prefix-worker");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block_id = mine(&mut node, 2);
    for _ in 0..4 {
        if node
            .queue()
            .entries()
            .iter()
            .any(|entry| entry.registered().block_id() == block_id)
        {
            break;
        }
        node.advance().unwrap();
    }
    assert!(
        !node.queue().entries().is_empty(),
        "the next cut executes work"
    );

    let worker = PrefixWorker::start();
    worker.request(node.next_prefix_run().unwrap().expect("no prefix ran yet"));
    let deadline = Instant::now() + Duration::from_secs(30);
    while node.next_prefix_run().unwrap().is_some() {
        assert!(Instant::now() < deadline, "the worker never took the run");
        std::thread::sleep(Duration::from_millis(10));
    }
    let runs = prefix_runs();
    node.build_receipt_candidate(
        node.next_transition_proof().unwrap(),
        receipt_for_current_head(&node),
    )
    .unwrap();
    assert_eq!(
        prefix_runs(),
        runs,
        "the build took the prefix the worker ran"
    );
    drop(worker);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
