use super::*;

fn identity() -> NetworkIdentity {
    let mut initial = [0_u8; 32];
    initial[31] = 1;
    let mut limit = [0_u8; 32];
    limit[31] = 2;
    NetworkIdentity {
        chain_id: Hash384([1; 48]),
        work_profile_id: Hash384([2; 48]),
        registration_profile_id: Hash384([3; 48]),
        controller_segment_id: Hash384([4; 48]),
        initial_target: Target::from_be_bytes(initial).unwrap(),
        pow_limit: Target::from_be_bytes(limit).unwrap(),
    }
}

#[test]
fn every_network_builds_from_its_params() {
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Testnet100,
        Network::Development,
    ] {
        let params = network.params();
        let profile = ConsensusProfile::for_network(network, identity())
            .unwrap_or_else(|error| panic!("{network:?}: {error}"));
        let rate = profile.operating_work().rate();
        assert_eq!(rate.work_blocks_per_second(), params.work_blocks_per_second);
        assert_eq!(
            rate.target_cut_interval_millis(),
            params.cut_interval_millis
        );
        assert_eq!(
            profile.emission().reduction_interval_heights(),
            params.cuts_per_day()
        );
        assert_eq!(
            profile.epoch_rules().cuts_per_epoch(),
            params.cuts_per_day()
        );
        assert_eq!(
            profile.committee_limits().max_active_validators,
            params.max_active_validators
        );
        assert_eq!(
            profile.execution_rules().tenq_profile() == TenQProfile::Test,
            !params.full_tenq_dataset
        );
    }
}

#[test]
fn mainnet_runs_the_pinned_private_profile_from_genesis() {
    let profile = ConsensusProfile::for_network(Network::Mainnet, identity()).unwrap();
    assert_eq!(
        profile.tsp2_parameters().private_profile(),
        Some(crate::tsp2::profile::Tsp2Profile::release())
    );
    let schedule = crate::RuleSchedule::genesis_only(profile);
    assert_eq!(schedule.private_transfers_from(), Some(0));
    for height in [0, 1, 34_560, u64::MAX] {
        assert_eq!(
            schedule.at(height).tsp2_parameters(),
            profile.tsp2_parameters()
        );
    }
    for network in [Network::Testnet, Network::Testnet100, Network::Development] {
        let other = ConsensusProfile::for_network(network, identity()).unwrap();
        assert!(other.tsp2_parameters().private_profile().is_none());
    }
}

#[test]
fn public_transaction_cap_matches_the_work_mass_rules() {
    let rules = execution_rules(
        Network::Testnet,
        Hash384([1; 48]),
        Hash384([2; 48]),
        consensus::WORK_TRANSACTIONS,
    )
    .unwrap();
    assert_eq!(
        maximum_transaction_mass(),
        rules.work_mass().maximum_single_transaction_mass().unwrap()
    );
}

#[test]
fn canonical_ledger_hash_is_stable() {
    assert_eq!(
        ledger().unwrap().hash().to_hex(),
        "7b41e97b403a23784f306eee8c0d608f59c1f1302eb37aaccf41851cdc2193e3774f4a7dfe691cf8f87e37ea6b55c62a"
    );
}
