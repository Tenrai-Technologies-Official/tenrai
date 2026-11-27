use super::EmissionPolicy;
use tenrai_primitives::{Hash384, params::consensus::TESTNET_100};

#[test]
fn testnet_100_policy_uses_the_daily_emission_schedule() {
    let policy = EmissionPolicy::tenrai_testnet_100().unwrap();

    assert_eq!(
        policy.reduction_interval_heights(),
        TESTNET_100.cuts_per_day()
    );
    assert_eq!(policy.reduction_interval_heights(), 57_600);
    assert_eq!(policy.initial_subsidy_atoms(), 937_500_000);

    // A period releases the same amount on every profile; only its cut count differs.
    let release = EmissionPolicy::tenrai_release().unwrap();
    assert_eq!(
        policy.initial_subsidy_atoms() * u128::from(policy.reduction_interval_heights()),
        release.initial_subsidy_atoms() * u128::from(release.reduction_interval_heights())
    );
}

#[test]
fn testnet_100_policy_splits_the_initial_subsidy_evenly() {
    let policy = EmissionPolicy::tenrai_testnet_100().unwrap();
    let (work_atoms, stake_atoms, carry) = policy
        .split_reward(policy.initial_subsidy_atoms(), 0)
        .unwrap();

    assert_eq!(policy.work_share_numerator(), 1);
    assert_eq!(policy.stake_share_numerator(), 1);
    assert_eq!(policy.share_denominator(), 2);
    assert_eq!(work_atoms, 468_750_000);
    assert_eq!(stake_atoms, 468_750_000);
    assert_eq!(carry, 0);
}

#[test]
fn manifest_id_binds_the_network_and_every_emission_parameter() {
    let release = EmissionPolicy::tenrai_release().unwrap();
    let testnet_100 = EmissionPolicy::tenrai_testnet_100().unwrap();
    let chain_a = Hash384([1; 48]);
    let chain_b = Hash384([2; 48]);

    assert_eq!(release.manifest_id(chain_a), release.manifest_id(chain_a));
    assert_ne!(release.manifest_id(chain_a), release.manifest_id(chain_b));
    assert_ne!(
        release.manifest_id(chain_a),
        testnet_100.manifest_id(chain_a)
    );
}
