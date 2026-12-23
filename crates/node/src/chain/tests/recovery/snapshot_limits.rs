use super::*;

#[test]
fn a_snapshot_may_grow_for_many_years() {
    // Every reward of 50 blocks a second left unspent, at about 600 bytes an output.
    const REWARD_BYTES_A_DAY: u64 = 50 * 86_400 * 600;
    let limits = snapshot_semantic_limits().unwrap();
    assert!(limits.max_encoded_bytes() / REWARD_BYTES_A_DAY > 18 * 365);
    assert!(limits.state_nodes().max_total_bytes() as u64 >= limits.max_encoded_bytes());
    let package = bootstrap_package_limits().unwrap();
    assert!(package.maximum_total_bytes() > limits.max_encoded_bytes());
    assert_eq!(
        package.snapshot().maximum_encoded_bytes(),
        limits.max_encoded_bytes()
    );
}

#[test]
fn package_supports_a_full_day_of_large_exit_certificates() {
    let limits = bootstrap_package_limits().unwrap().continuation();
    let mut size = tenrai_traidag::BootstrapContinuation::initial_encoded_bytes();
    for i in 0..(2 * 34560) {
        size = limits.admit_append(i, size, 48, 1_800_000).unwrap();
    }
    assert!(size > u64::from(u32::MAX));
    assert!(
        limits
            .admit_append(0, limits.maximum_encoded_bytes(), 48, 1)
            .is_err()
    );
}
