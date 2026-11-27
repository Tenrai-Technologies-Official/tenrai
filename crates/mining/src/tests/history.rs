use super::*;

const NAMES: &[&str] = &["hashrate", "network_hashrate"];

#[test]
fn a_minute_keeps_its_newest_reading() {
    let mut history = History::new(NAMES);
    history.record(6_000, &[Some(1.0), None]);
    history.record(6_059, &[Some(2.0), Some(9.0)]);
    history.record(6_060, &[Some(3.0), Some(f64::NAN)]);
    history.record(6_010, &[Some(4.0), Some(4.0)]);
    history.record(6_120, &[Some(-0.0), None]);
    let view = history.view();
    assert_eq!(view.step_seconds, 60);
    assert_eq!(view.times, [6_000, 6_060, 6_120]);
    assert_eq!(view.series["hashrate"], [Some(2.0), Some(3.0), Some(0.0)]);
    assert!(view.series["hashrate"][2].unwrap().is_sign_positive());
    assert_eq!(view.series["network_hashrate"], [Some(9.0), None, None]);
}

#[test]
fn only_the_last_day_is_kept() {
    let mut history = History::new(NAMES);
    for minute in 0..1_500_u64 {
        history.record(minute * 60, &[Some(minute as f64)]);
    }
    let view = history.view();
    assert_eq!(view.times.len(), 1_440);
    assert_eq!(view.times[0], 60 * 60);
    assert_eq!(view.series["network_hashrate"][0], None);

    history.record(5_000 * 60, &[Some(1.0), Some(1.0)]);
    assert_eq!(history.view().times, [5_000 * 60]);
}

#[test]
fn a_series_keeps_the_newest_reading_of_each_minute_for_a_day() {
    let mut series = Series::default();
    series.record(120, 5.0);
    series.record(150, 7.5);
    series.record(60, 1.0);
    series.record(180, f64::NAN);
    series.record(181, -0.0);
    let view = series.view("hashrate");
    assert_eq!(view.times, [120, 180]);
    assert_eq!(view.series["hashrate"], [Some(7.5), Some(0.0)]);
    series.record(180 + 60 * 1_440, 3.0);
    assert_eq!(series.view("hashrate").times, [180 + 60 * 1_440]);
    assert_eq!(series.latest(), Some(180 + 60 * 1_440));
}
