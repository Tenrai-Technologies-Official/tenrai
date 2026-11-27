use super::thread_cpu_time;

#[test]
fn busy_work_moves_the_thread_clock() {
    let Some(before) = thread_cpu_time() else {
        return;
    };
    let mut value = 1_u64;
    let started = std::time::Instant::now();
    while started.elapsed() < std::time::Duration::from_millis(60) {
        value = std::hint::black_box(
            value
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1),
        );
    }
    let used = thread_cpu_time().unwrap() - before;
    assert!(used > std::time::Duration::ZERO, "{value}");
}
