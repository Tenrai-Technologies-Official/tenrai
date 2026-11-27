use super::in_order;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Fails at the `failing` indices, each with its own error. Lower indices take longer, so with
/// several threads later ones finish first.
fn outcome(index: usize, failing: &[usize]) -> Result<usize, usize> {
    let mut spin = 0_usize;
    for step in 0..(64 - index % 64) * 500 {
        spin = std::hint::black_box(spin.wrapping_add(step));
    }
    std::hint::black_box(spin);
    if failing.contains(&index) {
        Err(index)
    } else {
        Ok(index * 3)
    }
}

#[test]
fn parallel_preparation_returns_what_one_thread_returns() {
    let cases: [(usize, &[usize]); 10] = [
        (0, &[]),
        (1, &[]),
        (7, &[]),
        (40, &[]),
        (1, &[0]),
        (12, &[11]),
        (12, &[3, 9]),
        (40, &[0, 39]),
        (40, &[30, 5, 17]),
        (64, &[63]),
    ];
    for (count, failing) in cases {
        let sequential = (0..count)
            .map(|index| outcome(index, failing))
            .collect::<Result<Vec<_>, _>>();
        for workers in [0, 1, 2, 3, 4, 8, 64] {
            assert_eq!(
                in_order(count, workers, |index| outcome(index, failing)),
                sequential,
                "count {count}, workers {workers}, failing {failing:?}"
            );
        }
    }
}

#[test]
fn every_block_before_a_failure_is_prepared_once() {
    for workers in [2, 4, 8] {
        let runs = (0..32).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>();
        let result = in_order(32, workers, |index| {
            runs[index].fetch_add(1, Ordering::Relaxed);
            outcome(index, &[20])
        });
        assert_eq!(result, Err(20));
        assert!(
            runs[..=20]
                .iter()
                .all(|runs| runs.load(Ordering::Relaxed) == 1)
        );
        assert!(runs.iter().all(|runs| runs.load(Ordering::Relaxed) <= 1));
    }
}
