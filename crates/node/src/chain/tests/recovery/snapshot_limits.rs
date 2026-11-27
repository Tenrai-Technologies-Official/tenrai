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
