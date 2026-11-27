use super::*;

#[test]
fn a_rate_divides_by_the_time_actually_covered() {
    let start = Instant::now();
    let mut window = RateWindow::new(Duration::from_secs(10), 30, start);
    window.add(start + Duration::from_secs(20), 600.0);
    assert_eq!(window.rate(start + Duration::from_secs(30)), 20.0);
    window.add(start + Duration::from_secs(400), 2_900.0);
    assert_eq!(window.rate(start + Duration::from_secs(400)), 10.0);
    assert_eq!(window.rate(start + Duration::from_secs(1_000)), 0.0);
}

#[test]
fn a_steady_counter_can_divide_by_the_real_elapsed_time() {
    let start = Instant::now();
    let mut window =
        RateWindow::new(Duration::from_secs(60), 15, start).with_floor(Duration::from_secs(1));
    window.add(start + Duration::from_secs(10), 1_000.0);
    assert_eq!(window.rate(start + Duration::from_secs(10)), 100.0);
}
