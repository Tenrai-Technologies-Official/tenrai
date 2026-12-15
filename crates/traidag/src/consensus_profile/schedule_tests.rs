use super::*;
use crate::consensus_profile::{ConsensusProfileError, NetworkIdentity};
use crate::{GENESIS_PROTOCOL_VERSION, Network, Target};
use tenrai_primitives::RuleSetParameters;
use tenrai_primitives::params::consensus::{
    ConsensusParams, DEVELOPMENT, DEVELOPMENT_100, TESTNET_100,
};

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

fn genesis() -> ConsensusProfile {
    ConsensusProfile::for_network(Network::Development, identity()).unwrap()
}

fn upgrade(params: ConsensusParams, protocol_version: u16) -> ConsensusProfile {
    ConsensusProfile::upgrade_for(
        Network::Development,
        identity(),
        params,
        RuleSetParameters::v1(),
        protocol_version,
    )
    .unwrap()
}

/// Mainnet timing, then Testnet100 timing from height 40, then the same again from height 100.
fn twice_upgraded() -> RuleSchedule {
    RuleSchedule::new(
        genesis(),
        [
            (40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1)),
            (100, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 2)),
        ],
    )
    .unwrap()
}

fn day() -> u64 {
    DEVELOPMENT.cuts_per_day()
}

fn faster_day() -> u64 {
    DEVELOPMENT_100.cuts_per_day()
}

#[test]
fn a_chain_without_upgrades_runs_its_genesis_rules_at_every_height() {
    let schedule = RuleSchedule::genesis_only(genesis());
    assert_eq!(schedule.at(1), genesis());
    assert_eq!(schedule.at(u64::MAX), genesis());
    assert_eq!(schedule.id_at(7), genesis().id());
    assert_eq!(schedule.upgrade_at(day()), None);
    assert_eq!(schedule.next_after(0), None);
    assert!(schedule.expects(5, genesis().id()));
    assert_eq!(schedule.profiles().count(), 1);
    assert_eq!(RuleSchedule::new(genesis(), []), Ok(schedule));
    assert_eq!(RuleSchedule::from(genesis()), schedule);
}

#[test]
fn each_height_follows_the_last_upgrade_at_or_before_it() {
    let schedule = twice_upgraded();
    let [first, second] = [schedule.upgrades()[0], schedule.upgrades()[1]];

    assert_eq!(schedule.at(39), schedule.genesis());
    assert_eq!(schedule.at(40), first.profile());
    assert_eq!(schedule.at(99), first.profile());
    assert_eq!(schedule.at(100), second.profile());
    assert_eq!(schedule.id_at(39), genesis().id());
    assert_eq!(schedule.id_at(40), first.profile().id());
    assert_eq!(first.id(), first.profile().id());
    assert_eq!(schedule.upgrade_at(40), Some(first));
    assert_eq!(schedule.upgrade_at(41), None);
    assert_eq!(schedule.next_after(39), Some(first));
    assert_eq!(schedule.next_after(40), Some(second));
    assert_eq!(schedule.next_after(100), None);
    assert!(schedule.expects(39, genesis().id()));
    assert!(!schedule.expects(40, genesis().id()));
    assert!(schedule.expects(40, first.id()));
    assert!(!schedule.expects(39, first.id()));
    assert!(!schedule.expects(100, first.id()));
    assert_eq!(schedule.profiles().count(), 3);
    assert_eq!(
        schedule.largest(|profile| profile.execution_limits().max_blocks),
        300
    );
}

#[test]
fn the_genesis_rules_keep_their_hash_when_a_release_adds_an_upgrade() {
    let schedule = RuleSchedule::new(
        genesis(),
        [(40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
    )
    .unwrap();
    assert_eq!(schedule.genesis().id(), genesis().id());
    assert_eq!(schedule.at(39).id(), genesis().id());
    assert_eq!(
        schedule.at(39).rule_set_parameters(),
        RuleSetParameters::v1()
    );
    assert_ne!(
        schedule.at(40).params_hash(),
        upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1).params_hash(),
        "where its days begin and which work it takes are part of an upgrade's rules"
    );
}

#[test]
fn the_day_in_progress_ends_where_it_was_going_to() {
    let schedule = RuleSchedule::new(
        genesis(),
        [(40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
    )
    .unwrap();

    for rules in [schedule.genesis(), schedule.at(40)] {
        let epochs = rules.epoch_rules();
        assert_eq!(epochs.epoch_at_finalized_height(39), 0);
        assert_eq!(epochs.epoch_at_finalized_height(40), 0);
        assert_eq!(epochs.epoch_at_finalized_height(day() - 1), 0);
        assert_eq!(epochs.epoch_at_finalized_height(day()), 1);
        assert_eq!(
            epochs.epoch_at_finalized_height(day() + faster_day() - 1),
            1
        );
        assert_eq!(epochs.epoch_at_finalized_height(day() + faster_day()), 2);
        assert!(!epochs.is_epoch_activation_boundary(40));
        assert!(epochs.is_epoch_activation_boundary(day()));
        assert!(!epochs.is_epoch_activation_boundary(2 * day()));
        assert!(epochs.is_epoch_activation_boundary(day() + faster_day()));
        assert_eq!(epochs.epoch_length(0), Ok(day()));
        assert_eq!(epochs.epoch_length(1), Ok(faster_day()));
        assert_eq!(epochs.snapshot_source_height(1), Ok(day() - 2));
        assert_eq!(
            epochs.snapshot_source_height(2),
            Ok(day() + faster_day() - 2)
        );
    }
    let own = schedule.at(40).epoch_rules();
    assert_eq!(own.cuts_per_epoch(), faster_day());
    assert_eq!((own.first_height(), own.first_epoch()), (day(), 1));
}

#[test]
fn an_upgrade_on_a_day_start_begins_its_own_days_there() {
    let first = 2 * day();
    let schedule = RuleSchedule::new(
        genesis(),
        [(
            first,
            upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1),
        )],
    )
    .unwrap();
    let epochs = schedule.at(first).epoch_rules();

    assert_eq!(epochs.epoch_at_finalized_height(first - 1), 1);
    assert_eq!(epochs.epoch_at_finalized_height(first), 2);
    assert_eq!(epochs.epoch_at_finalized_height(first + faster_day()), 3);
    assert!(epochs.is_epoch_activation_boundary(first));
    assert_eq!((epochs.first_height(), epochs.first_epoch()), (first, 2));
}

#[test]
fn upgrades_within_one_day_share_the_day_they_start_from() {
    let schedule = twice_upgraded();
    let [first, second] = [40, 100].map(|height| schedule.at(height).epoch_rules());

    assert_eq!((first.first_height(), first.first_epoch()), (day(), 1));
    assert_eq!((second.first_height(), second.first_epoch()), (day(), 1));
    assert_eq!(second.epoch_length(0), Ok(day()));
    assert_eq!(second.epoch_length(1), Ok(faster_day()));
    assert_eq!(second.epoch_at_finalized_height(day() + faster_day()), 2);
}

#[test]
fn every_upgrade_gets_a_difficulty_segment_of_its_own() {
    let schedule = twice_upgraded();
    let later = RuleSchedule::new(
        genesis(),
        [(41, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
    )
    .unwrap();
    let segments = [schedule.genesis(), schedule.at(40), schedule.at(100)]
        .map(ConsensusProfile::controller_segment_id);
    let registrations = [schedule.genesis(), schedule.at(40), schedule.at(100)]
        .map(|profile| profile.admission().profile_id());

    assert_eq!(segments[0], identity().controller_segment_id);
    assert_eq!(registrations[0], identity().registration_profile_id);
    assert!(segments[0] != segments[1] && segments[1] != segments[2] && segments[0] != segments[2]);
    assert!(registrations[0] != registrations[1] && registrations[1] != registrations[2]);
    assert_eq!(schedule, twice_upgraded());
    assert_ne!(
        later.at(41).controller_segment_id(),
        segments[1],
        "the segment follows from where the upgrade activates"
    );
    assert_eq!(
        schedule.at(40).execution_rules().work_profile_id(),
        identity().work_profile_id
    );
}

#[test]
fn transactions_signed_for_earlier_rules_stay_valid() {
    let schedule = twice_upgraded();
    let ledger = genesis().execution_rules().ledger().hash();

    assert!(
        schedule
            .genesis()
            .execution_rules()
            .earlier_transactions()
            .is_empty()
    );
    assert_eq!(
        schedule.at(40).execution_rules().earlier_transactions(),
        [TransactionEra::new(GENESIS_PROTOCOL_VERSION, ledger)]
    );
    assert_eq!(
        schedule.at(100).execution_rules().earlier_transactions(),
        [
            TransactionEra::new(GENESIS_PROTOCOL_VERSION, ledger),
            TransactionEra::new(GENESIS_PROTOCOL_VERSION + 1, ledger)
        ]
    );
}

#[test]
fn upgrades_activate_after_genesis_at_increasing_heights() {
    assert_eq!(
        RuleSchedule::new(
            genesis(),
            [(0, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))]
        ),
        Err(RuleScheduleError::GenesisHeight)
    );
    assert_eq!(
        RuleSchedule::new(
            genesis(),
            [
                (40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1)),
                (40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 2)),
            ],
        ),
        Err(RuleScheduleError::Order)
    );
    assert!(
        RuleSchedule::new(
            genesis(),
            [(1, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))]
        )
        .is_ok()
    );
    assert_eq!(
        RuleSchedule::new(
            genesis(),
            [(
                u64::MAX,
                upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1)
            )]
        ),
        Err(RuleScheduleError::HeightRange)
    );
}

#[test]
fn upgrades_keep_the_attendance_mode() {
    let minimum = ATTENDANCE_SLOTS_PER_EPOCH as u64;
    let with_epoch_length = |profile: ConsensusProfile, cuts_per_epoch| ConsensusProfile {
        epoch: EpochRules::new(cuts_per_epoch, 1).unwrap(),
        ..profile
    };

    assert_eq!(validate_attendance_mode(minimum, minimum), Ok(()));
    assert_eq!(validate_attendance_mode(minimum + 1, minimum), Ok(()));
    assert_eq!(validate_attendance_mode(minimum - 1, minimum - 2), Ok(()));
    assert_eq!(
        validate_attendance_mode(minimum, minimum - 1),
        Err(RuleScheduleError::AttendanceMode)
    );
    assert_eq!(
        validate_attendance_mode(minimum - 1, minimum),
        Err(RuleScheduleError::AttendanceMode)
    );

    let disabled = with_epoch_length(
        upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1),
        minimum - 1,
    );
    assert_eq!(
        RuleSchedule::new(genesis(), [(40, disabled)]),
        Err(RuleScheduleError::AttendanceMode)
    );
    let disabled_genesis = with_epoch_length(genesis(), minimum - 1);
    assert_eq!(
        RuleSchedule::new(
            disabled_genesis,
            [(40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
        ),
        Err(RuleScheduleError::AttendanceMode)
    );
    let still_enabled = with_epoch_length(
        upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1),
        minimum + 1,
    );
    assert!(RuleSchedule::new(genesis(), [(40, still_enabled)]).is_ok());
}

#[test]
fn an_upgrade_raises_the_protocol_version_and_keeps_the_chain() {
    assert_eq!(
        RuleSchedule::new(
            genesis(),
            [(40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION))]
        ),
        Err(RuleScheduleError::ProtocolVersion)
    );
    assert_eq!(
        RuleSchedule::new(
            genesis(),
            [
                (40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 2)),
                (100, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 2)),
            ],
        ),
        Err(RuleScheduleError::ProtocolVersion)
    );
    let on = |identity: NetworkIdentity| {
        ConsensusProfile::upgrade_for(
            Network::Development,
            identity,
            DEVELOPMENT_100,
            RuleSetParameters::v1(),
            GENESIS_PROTOCOL_VERSION + 1,
        )
        .unwrap()
    };
    for other in [
        NetworkIdentity {
            chain_id: Hash384([9; 48]),
            ..identity()
        },
        NetworkIdentity {
            controller_segment_id: Hash384([9; 48]),
            ..identity()
        },
        NetworkIdentity {
            registration_profile_id: Hash384([9; 48]),
            ..identity()
        },
    ] {
        assert_eq!(
            RuleSchedule::new(genesis(), [(40, on(other))]),
            Err(RuleScheduleError::Identity)
        );
    }
}

#[test]
fn an_upgrade_cannot_lower_what_a_cut_takes() {
    assert_eq!(
        RuleSchedule::new(
            genesis(),
            [
                (40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1)),
                (100, upgrade(DEVELOPMENT, GENESIS_PROTOCOL_VERSION + 2)),
            ],
        ),
        Err(RuleScheduleError::LowersLimits)
    );
    assert!(
        RuleSchedule::new(
            genesis(),
            [(40, upgrade(DEVELOPMENT, GENESIS_PROTOCOL_VERSION + 1))]
        )
        .is_ok()
    );
}

#[test]
fn an_upgrade_cannot_lower_the_stake_release_budget() {
    let before = upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1);
    let limits = before.epoch_snapshot_limits();
    let after = ConsensusProfile {
        epoch_snapshot: crate::EpochSnapshotLimits::new(
            limits.max_validator_records(),
            limits.max_stake_positions(),
            limits.max_nodes_per_map(),
            limits.max_stake_releases_per_cut() - 1,
        )
        .unwrap(),
        ..upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 2)
    };

    assert_eq!(
        RuleSchedule::new(genesis(), [(40, before), (100, after)]),
        Err(RuleScheduleError::LowersLimits)
    );
}

#[test]
fn an_upgrade_cannot_lower_the_positions_one_validator_holds() {
    let before = upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1);
    let limits = before.epoch_snapshot_limits();
    let after = ConsensusProfile {
        epoch_snapshot: crate::EpochSnapshotLimits::new(
            limits.max_validator_records() * 2,
            limits.max_stake_positions(),
            limits.max_nodes_per_map(),
            limits.max_stake_releases_per_cut(),
        )
        .unwrap(),
        ..upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 2)
    };
    assert!(
        after.epoch_snapshot_limits().max_positions_per_validator()
            < limits.max_positions_per_validator()
    );

    assert_eq!(
        RuleSchedule::new(genesis(), [(40, before), (100, after)]),
        Err(RuleScheduleError::LowersLimits),
        "more validators sharing the same positions leave each one fewer"
    );
}

#[test]
fn public_networks_take_only_their_known_parameter_sets() {
    assert_eq!(
        ConsensusProfile::upgrade_for(
            Network::Mainnet,
            identity(),
            TESTNET_100,
            RuleSetParameters::v1(),
            2,
        ),
        Err(ConsensusProfileError::MainnetOperatingProfile)
    );
}

#[test]
fn the_digest_binds_the_genesis_and_every_upgrade() {
    let genesis_id = Hash384([7; 48]);
    let plain = RuleSchedule::genesis_only(genesis());
    let upgraded = RuleSchedule::new(
        genesis(),
        [(40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
    )
    .unwrap();
    let later = RuleSchedule::new(
        genesis(),
        [(41, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
    )
    .unwrap();

    assert_eq!(
        plain.digest(genesis_id),
        RuleSchedule::genesis_only(genesis()).digest(genesis_id)
    );
    assert_ne!(plain.digest(genesis_id), plain.digest(Hash384([8; 48])));
    assert_ne!(plain.digest(genesis_id), upgraded.digest(genesis_id));
    assert_ne!(upgraded.digest(genesis_id), later.digest(genesis_id));
}

#[test]
fn peers_on_older_and_newer_releases_are_told_apart_from_another_chain() {
    let genesis_id = Hash384([7; 48]);
    let plain = RuleSchedule::genesis_only(genesis());
    let once = RuleSchedule::new(
        genesis(),
        [(40, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
    )
    .unwrap();
    let twice = twice_upgraded();
    let elsewhere = RuleSchedule::new(
        genesis(),
        [(41, upgrade(DEVELOPMENT_100, GENESIS_PROTOCOL_VERSION + 1))],
    )
    .unwrap();
    let announced = |schedule: RuleSchedule| schedule.announcement(genesis_id);

    assert_eq!(announced(twice).last_height, 100);
    assert_eq!(announced(twice).last_version, GENESIS_PROTOCOL_VERSION + 2);
    assert_eq!(
        twice.relation(genesis_id, announced(twice)),
        RulesRelation::Same
    );
    assert_eq!(
        twice.relation(genesis_id, announced(once)),
        RulesRelation::Behind
    );
    assert_eq!(
        twice.relation(genesis_id, announced(plain)),
        RulesRelation::Behind
    );
    assert_eq!(
        plain.relation(genesis_id, announced(twice)),
        RulesRelation::Ahead
    );
    assert_eq!(
        once.relation(genesis_id, announced(elsewhere)),
        RulesRelation::Conflicting
    );
    assert_eq!(
        twice.relation(genesis_id, announced(elsewhere)),
        RulesRelation::Conflicting
    );
    assert_eq!(
        plain.relation(Hash384([8; 48]), announced(plain)),
        RulesRelation::Conflicting
    );
}

/// Mainnet runs private transfers from its genesis, and a later upgrade keeps them; testnet and
/// testnet100 run none and no upgrade starts them there; only a development chain names a genesis
/// set of its own.
#[test]
fn private_transfers_run_from_the_genesis_of_mainnet() {
    use crate::consensus_profile::canonical::committee;
    use tenrai_primitives::params::consensus::{DEVELOPMENT_PRIVATE, MAINNET};

    let mainnet_genesis = ConsensusProfile::for_network(Network::Mainnet, identity()).unwrap();
    assert!(
        mainnet_genesis
            .tsp2_parameters()
            .private_profile()
            .is_some()
    );
    assert_eq!(
        RuleSchedule::genesis_only(mainnet_genesis).private_transfers_from(),
        Some(0)
    );
    for network in [Network::Testnet, Network::Testnet100] {
        let genesis = ConsensusProfile::for_network(network, identity()).unwrap();
        assert!(
            genesis.tsp2_parameters().private_profile().is_none(),
            "{network:?}"
        );
        assert_eq!(
            ConsensusProfile::upgrade_for(
                network,
                identity(),
                ConsensusParams {
                    private_transfers: true,
                    ..network.params()
                },
                RuleSetParameters::v1(),
                GENESIS_PROTOCOL_VERSION + 1,
            )
            .err(),
            Some(ConsensusProfileError::Tsp2ActivationUnavailable),
            "{network:?}"
        );
    }
    let mainnet = ConsensusProfile::for_network(Network::Mainnet, identity()).unwrap();
    let later = ConsensusProfile::upgrade_for(
        Network::Mainnet,
        identity(),
        MAINNET,
        Network::Mainnet.rule_set_parameters(),
        GENESIS_PROTOCOL_VERSION + 1,
    )
    .unwrap();
    let rules = RuleSchedule::new(mainnet, [(40, later)]).expect("a later mainnet upgrade");
    assert!(
        rules.at(39).tsp2_parameters().private_profile()
            == rules.at(40).tsp2_parameters().private_profile(),
        "the upgrade keeps the private rules as they are"
    );
    assert_eq!(
        RuleSchedule::for_network_from(
            Network::Testnet100,
            identity(),
            committee(Network::Testnet100),
            DEVELOPMENT_PRIVATE,
            &[],
        )
        .err(),
        Some(RuleScheduleError::ManifestUpgrades),
    );
    let private_genesis = RuleSchedule::for_network_from(
        Network::Development,
        identity(),
        committee(Network::Development),
        DEVELOPMENT_PRIVATE,
        &[],
    )
    .unwrap();
    assert_eq!(private_genesis.private_transfers_from(), Some(0));

    let upgraded = upgrade(DEVELOPMENT_PRIVATE, GENESIS_PROTOCOL_VERSION + 1);
    assert!(upgraded.tsp2_parameters().private_profile().is_some());
    assert_ne!(upgraded.params_hash(), genesis().params_hash());
    let rules = RuleSchedule::new(genesis(), [(5, upgraded)]).unwrap();
    assert!(rules.at(4).tsp2_parameters().private_profile().is_none());
    assert!(rules.at(5).tsp2_parameters().private_profile().is_some());
    assert_eq!(
        RuleSchedule::new(
            genesis(),
            [
                (5, upgraded),
                (9, upgrade(DEVELOPMENT, GENESIS_PROTOCOL_VERSION + 2))
            ]
        )
        .err(),
        Some(RuleScheduleError::Tsp2ActivationUnavailable),
        "private transfers stay once they ran"
    );
}

#[test]
fn mainnet_starts_with_the_wide_committee() {
    let network = Network::Mainnet;
    let base = ConsensusProfile::for_network(network, identity()).unwrap();
    assert!(network.upgrades().is_empty());
    let schedule = RuleSchedule::genesis_only(base);
    assert_eq!(schedule.private_transfers_from(), Some(0));
    for height in [0, 1, 34_560] {
        let profile = schedule.at(height);
        assert_eq!(profile.committee_limits().max_active_validators, 256);
        assert_eq!(profile.committee_limits().required_coverage_bps, 8_000);
        assert_eq!(profile.rule_set_parameters().attendance_rules_version(), 2);
    }
    assert!(
        ConsensusProfile::rule_set(
            network,
            identity(),
            network.params(),
            RuleSetParameters::v1(),
            GENESIS_PROTOCOL_VERSION,
            base.committee_limits(),
        )
        .is_err()
    );
    let old = ConsensusParams {
        max_active_validators: 64,
        ..network.params()
    };
    assert_eq!(
        ConsensusProfile::upgrade_for(
            network,
            identity(),
            old,
            RuleSetParameters::v1(),
            GENESIS_PROTOCOL_VERSION,
        )
        .err(),
        Some(ConsensusProfileError::PublicCommitteeSize)
    );
    for other in [Network::Testnet, Network::Testnet100, Network::Development] {
        assert_eq!(other.params().max_active_validators, 64);
        assert_eq!(other.rule_set_parameters().attendance_rules_version(), 1);
    }
}

#[test]
fn committee_upgrade_keeps_the_genesis_profile_and_all_weight_rules() {
    use tenrai_primitives::params::consensus::ScheduledUpgrade;
    let network = Network::Development;
    let base = ConsensusProfile::for_network(network, identity()).unwrap();
    let wide = ConsensusParams {
        max_active_validators: 256,
        ..DEVELOPMENT
    };
    let upgrade = ScheduledUpgrade::v1(42, GENESIS_PROTOCOL_VERSION + 1, wide);
    let next = ConsensusProfile::upgrade_for(
        network,
        identity(),
        upgrade.params(),
        upgrade.rule_set(),
        upgrade.protocol_version(),
    )
    .unwrap();
    let schedule = RuleSchedule::new(base, [(upgrade.height(), next)]).unwrap();
    assert_eq!(schedule.at(41).params_hash(), base.params_hash());
    assert_eq!(schedule.at(41).committee_limits().max_active_validators, 64);
    assert_eq!(
        schedule.at(42).committee_limits().max_active_validators,
        256
    );
    assert_eq!(
        schedule.at(42).committee_limits().required_coverage_bps,
        8_000
    );
    assert_eq!(
        schedule
            .at(42)
            .rule_set_parameters()
            .attendance_rules_version(),
        2
    );
    assert_eq!(schedule.at(42).operating_work(), base.operating_work());
    assert_ne!(schedule.at(42).params_hash(), base.params_hash());
    assert!(
        ConsensusProfile::upgrade_for(
            network,
            identity(),
            upgrade.params(),
            RuleSetParameters::v1(),
            upgrade.protocol_version()
        )
        .is_err()
    );
    let unchanged_version = ConsensusProfile::upgrade_for(
        network,
        identity(),
        upgrade.params(),
        upgrade.rule_set(),
        GENESIS_PROTOCOL_VERSION,
    )
    .unwrap();
    assert_eq!(
        RuleSchedule::new(base, [(upgrade.height(), unchanged_version)]).err(),
        Some(RuleScheduleError::ProtocolVersion)
    );
}
