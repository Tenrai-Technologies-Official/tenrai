use super::*;

const LIMITS: Limits = Limits {
    target: Duration::from_millis(200),
    min: 64,
    max: 1 << 22,
};

fn seconds(value: f64) -> Duration {
    Duration::from_secs_f64(value)
}

/// Feeds the tuner the time `cost` gives each batch until a tuning run settles.
fn settle(tuner: &mut Tuner, cost: impl Fn(f64) -> f64) -> u32 {
    for _ in 0..10_000 {
        if tuner.record(seconds(cost(f64::from(tuner.batch())))) {
            return tuner.batch();
        }
    }
    panic!("the tuner never settled");
}

fn timed(batch: u32, elapsed: Duration) -> u32 {
    let mut tuner = Tuner::timed(batch, LIMITS);
    assert!(!tuner.record(elapsed));
    tuner.batch()
}

#[test]
fn the_standard_setting_holds_a_batch_at_the_target_time_within_bounds() {
    assert_eq!(timed(1_000, LIMITS.target), 1_000);
    assert_eq!(timed(1_000, LIMITS.target * 4), 500);
    assert_eq!(timed(1_000, Duration::from_millis(1)), 2_000);
    assert_eq!(timed(LIMITS.max, Duration::from_millis(1)), LIMITS.max);
    assert_eq!(timed(LIMITS.min, Duration::from_secs(10)), LIMITS.min);
}

#[test]
fn a_fixed_batch_never_changes() {
    let mut tuner = Tuner::fixed(4_096);
    for millis in [1, 200, 5_000] {
        assert!(!tuner.record(Duration::from_millis(millis)));
        tuner.restart();
        assert_eq!(tuner.batch(), 4_096);
    }
}

#[test]
fn a_device_without_a_better_size_stays_at_the_target_time() {
    let mut tuner = Tuner::auto(448, LIMITS);
    let batch = settle(&mut tuner, |batch| batch * 50e-6);
    assert!((3_000..=5_400).contains(&batch), "{batch}");

    let mut tuner = Tuner::auto(448, LIMITS);
    let nearly_flat = settle(&mut tuner, |batch| 0.002 + batch * 50e-6);
    assert_eq!(nearly_flat, batch, "a gain of one percent is noise");
}

#[test]
fn time_lost_between_batches_moves_a_device_to_larger_ones() {
    let cost = |batch: f64| 0.020 + batch * 100e-6;
    let mut calibrated = Tuner::timed(448, LIMITS);
    for _ in 0..16 {
        calibrated.record(seconds(cost(f64::from(calibrated.batch()))));
    }
    let mut tuner = Tuner::auto(448, LIMITS);
    let batch = settle(&mut tuner, cost);
    assert!(batch >= calibrated.batch() * 3, "{batch}");
    assert!(cost(f64::from(batch)) <= LIMITS.target.as_secs_f64() * 4.0);
}

#[test]
fn a_device_that_slows_down_with_the_size_moves_to_smaller_ones() {
    let cost = |batch: f64| batch * 50e-6 * (1.0 + batch / 20_000.0);
    let mut tuner = Tuner::auto(448, LIMITS);
    let batch = settle(&mut tuner, cost);
    assert!(batch < 2_500, "{batch}");
    assert!(cost(f64::from(batch)) >= LIMITS.target.as_secs_f64() / 4.0);
}

#[test]
fn a_device_that_gets_faster_or_slower_by_itself_keeps_its_size() {
    for drift in [0.3, -0.2] {
        let clock = std::cell::Cell::new(0.0_f64);
        let cost = |batch: f64| {
            let elapsed = batch * 50e-6 * (1.0 + drift * (-clock.get() / 20.0).exp());
            clock.set(clock.get() + elapsed);
            elapsed
        };
        let mut tuner = Tuner::auto(448, LIMITS);
        let batch = settle(&mut tuner, cost);
        assert!((2_250..=5_400).contains(&batch), "{drift}: {batch}");
    }
}

#[test]
fn work_that_got_far_slower_is_tuned_again() {
    let mut tuner = Tuner::auto(448, LIMITS);
    let full = settle(&mut tuner, |batch| batch * 50e-6);
    let light = settle(&mut tuner, |batch| batch * 1_000e-6);
    assert!(light * 10 < full, "{light} against {full}");

    for _ in 0..16 {
        assert!(!tuner.record(seconds(f64::from(light) * 1_500e-6)));
    }
    assert_eq!(
        tuner.batch(),
        light,
        "a batch within the range is left alone"
    );
}

#[test]
fn new_tables_start_a_tuning_run() {
    let mut tuner = Tuner::auto(448, LIMITS);
    let batch = settle(&mut tuner, |batch| batch * 50e-6);
    tuner.restart();
    assert_eq!(tuner.batch(), batch);
    assert_eq!(settle(&mut tuner, |batch| batch * 50e-6), batch);
}
