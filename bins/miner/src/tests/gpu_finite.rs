use super::*;

const BUDGET: Duration = Duration::from_millis(200);
const CHANCE: f64 = 0.001;

fn cost(batch: u32) -> Duration {
    Duration::from_micros(1_552 + u64::from(batch))
}

fn replay(tuner: &mut FiniteTuner, quota: u8) {
    for index in 0..256 {
        let max = [1_998, 2_000, 1_999][index % 3];
        let batch = tuner.batch(max, BUDGET, CHANCE, quota);
        assert!(batch <= max);
        tuner.record(batch, BUDGET, cost(batch), cost(batch));
    }
}

#[test]
fn binomial_score_has_the_expected_endpoints() {
    assert_eq!(expected_blocks(2, 0.5, 1), 0.75);
    assert_eq!(expected_blocks(2, 0.5, 2), 1.0);
    assert_eq!(expected_blocks(0, 1.0, 2), 0.0);
    assert_eq!(expected_blocks(1, 0.0, 2), 0.0);
    assert_eq!(expected_blocks(1, 1.0, 2), 1.0);
    assert_eq!(expected_blocks(2, 1.0, 2), 2.0);
    assert_eq!(expected_blocks(1, 0.5, 2), 0.5);
    let tiny = expected_blocks(1_024, f64::EPSILON, 2);
    assert!((tiny / (1_024.0 * f64::EPSILON) - 1.0).abs() < 1e-10);
    assert_eq!(expected_blocks(64, 1.0 - f64::EPSILON, 2), 2.0);
}

#[test]
fn caps_around_two_thousand_keep_the_same_single_proof_optimum() {
    let mut tuner = FiniteTuner::new(480);
    replay(&mut tuner, 1);
    for max in [1_998, 2_000, 1_999] {
        assert_eq!(tuner.batch(max, BUDGET, CHANCE, 1), 1_280);
    }
    let clipped = tuner.batch(700, BUDGET, CHANCE, 1);
    assert!(clipped <= 700);
    tuner.record(clipped, BUDGET, cost(clipped), cost(clipped));
    assert_eq!(tuner.batch(2_000, BUDGET, CHANCE, 1), 1_280);
}

#[test]
fn empty_burst_and_remaining_single_proof_choose_different_batches() {
    let mut tuner = FiniteTuner::new(480);
    replay(&mut tuner, 1);
    replay(&mut tuner, 2);
    for _ in 0..8 {
        assert_eq!(tuner.batch(2_000, BUDGET, CHANCE, 2), 1_536);
        assert_eq!(tuner.batch(2_000, BUDGET, CHANCE, 1), 1_280);
    }
}

#[test]
fn slower_share_batches_stay_within_the_measured_launch_budget() {
    let mut tuner = FiniteTuner::new(1_024);
    replay(&mut tuner, 1);
    for _ in 0..192 {
        let batch = tuner.batch(5_000, SHARE_BATCH_TIME, CHANCE, 1);
        let latency = Duration::from_micros(u64::from(batch) * 100);
        tuner.record(batch, SHARE_BATCH_TIME, latency, latency);
    }
    let share_batch = tuner.batch(5_000, SHARE_BATCH_TIME, CHANCE, 1);
    assert!(share_batch <= 320);
    assert_eq!(tuner.batch(2_000, BUDGET, CHANCE, 1), 1_280);
}

#[test]
fn score_uses_the_actual_period_when_launches_are_throttled() {
    let mut tuner = FiniteTuner::new(1_024);
    for _ in 0..192 {
        let batch = tuner.batch(2_000, BUDGET, CHANCE, 1);
        let latency = cost(batch);
        let period = if batch >= 1_024 { latency * 2 } else { latency };
        tuner.record(batch, BUDGET, latency, period);
    }
    assert_eq!(tuner.batch(2_000, BUDGET, CHANCE, 1), 896);
}

#[test]
fn replay_improves_single_proof_work_over_the_previous_auto_tuner() {
    use super::super::super::tune::{Limits, Tuner};

    let mut previous = Tuner::auto(
        480,
        Limits {
            target: BUDGET,
            min: 64,
            max: 2_000,
        },
    );
    let mut candidate = FiniteTuner::new(480);
    for index in 0..256 {
        let max = [1_998, 2_000, 1_999][index % 3];
        previous.set_limits(max, BUDGET);
        previous.record(cost(previous.batch()));
        let batch = candidate.batch(max, BUDGET, CHANCE, 1);
        candidate.record(batch, BUDGET, cost(batch), cost(batch));
    }

    let before = previous.batch();
    let after = candidate.batch(2_000, BUDGET, CHANCE, 1);
    let useful_rate = |batch| expected_blocks(batch, CHANCE, 1) / cost(batch).as_secs_f64();
    assert!(useful_rate(after) > useful_rate(before) * 1.04);
}
