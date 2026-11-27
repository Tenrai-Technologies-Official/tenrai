use super::*;
use crate::consensus_profile::canonical::NetworkIdentity;
use crate::genesis::allocation::GenesisAllocation;
use crate::{
    Network, Target, ValidatorOverlayEndpoint, ValidatorOverlayHost, ValidatorOverlayRoute,
};
use tenrai_auth::MlDsa65KeygenSeed;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn target(value: u8) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[31] = value;
    Target::from_be_bytes(bytes).unwrap()
}

fn profile() -> ConsensusProfile {
    ConsensusProfile::for_network(
        Network::Development,
        NetworkIdentity {
            chain_id: hash(1),
            work_profile_id: hash(2),
            registration_profile_id: hash(3),
            controller_segment_id: hash(4),
            initial_target: target(1),
            pow_limit: target(2),
        },
    )
    .unwrap()
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn consensus_key(marker: u8) -> [u8; ML_DSA65_PUBLIC_KEY_BYTES] {
    MlDsa65KeygenSeed::from_bytes([marker; 32])
        .public_key()
        .to_bytes()
}

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker.wrapping_add(1); 32]);
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
                4_000 + u16::from(marker),
            )
            .unwrap(),
        ],
    )
    .unwrap()
}

fn minimum_bond(profile: ConsensusProfile) -> u128 {
    profile.stake_admission_policy().minimum_self_bond_atoms()
}

/// One bonded allocation plus one spendable allocation.
fn manifest(profile: ConsensusProfile, bond: u128) -> GenesisAllocationManifest {
    let total = profile.emission().developer_allocation_atoms();
    GenesisAllocationManifest::new(
        profile.emission(),
        vec![
            GenesisAllocation::new(lock(5), bond).unwrap(),
            GenesisAllocation::new(lock(6), total - bond).unwrap(),
        ],
    )
    .unwrap()
}

fn bonded_index(allocations: &GenesisAllocationManifest, bond: u128) -> usize {
    allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.amount == bond)
        .unwrap()
}

fn validators(allocations: &GenesisAllocationManifest, bond: u128) -> Vec<GenesisValidator> {
    vec![GenesisValidator {
        validator_id: hash(8),
        owner_lock: lock(5),
        reward_lock: lock(7),
        consensus_public_key: consensus_key(9),
        endpoint: endpoint(8),
        self_bond_allocation: bonded_index(allocations, bond),
        commission_bps: 100,
    }]
}

#[test]
fn genesis_validator_roles_reject_native_locks() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let allocations = manifest(profile, bond);
    for owner in [true, false] {
        let mut validators = validators(&allocations, bond);
        if owner {
            validators[0].owner_lock = SpendLock::native_v1([7; 40]);
        } else {
            validators[0].reward_lock = SpendLock::native_v1([7; 40]);
        }
        assert_eq!(
            build_genesis_state(profile, &allocations, &validators),
            Err(GenesisBuildError::NativeValidatorLock)
        );
    }
}

#[test]
fn a_built_genesis_state_matches_its_descriptor_and_bundle() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let allocations = manifest(profile, bond);
    let genesis =
        build_genesis_state(profile, &allocations, &validators(&allocations, bond)).unwrap();

    let descriptor = genesis.descriptor();
    assert_eq!(descriptor.network(), Network::Development);
    assert_eq!(descriptor.chain_id(), hash(1));
    assert_eq!(descriptor.params_hash(), profile.params_hash());
    assert_eq!(descriptor.finalized_head().height(), 0);
    assert_eq!(
        descriptor.finalized_head().state_root(),
        genesis.bundle().state().root()
    );
    assert!(!genesis.nodes().is_empty());
}

#[test]
fn the_bonded_allocation_leaves_the_utxo_set_and_becomes_stake() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let allocations = manifest(profile, bond);
    let genesis =
        build_genesis_state(profile, &allocations, &validators(&allocations, bond)).unwrap();

    let developer = profile.emission().developer_allocation_atoms();
    assert_eq!(
        genesis.bundle().state().utxo().subtotal(),
        developer - bond,
        "the self-bond is staked, not spendable"
    );
    assert_eq!(
        genesis.bundle().epoch_snapshot().committee().member_count(),
        1
    );
}

#[test]
fn the_same_manifest_always_reaches_the_same_state_root() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let allocations = manifest(profile, bond);
    let first =
        build_genesis_state(profile, &allocations, &validators(&allocations, bond)).unwrap();
    let second =
        build_genesis_state(profile, &allocations, &validators(&allocations, bond)).unwrap();

    assert_eq!(
        first.bundle().state().root(),
        second.bundle().state().root()
    );
    assert_eq!(
        first.descriptor().genesis_id(),
        second.descriptor().genesis_id()
    );
    assert_eq!(first.nodes(), second.nodes());
}

#[test]
fn genesis_without_a_validator_is_rejected() {
    let profile = profile();
    let allocations = manifest(profile, minimum_bond(profile));
    assert_eq!(
        build_genesis_state(profile, &allocations, &[]).unwrap_err(),
        GenesisBuildError::NoValidators
    );
}

#[test]
fn genesis_cannot_exceed_the_profiled_validator_capacity() {
    let profile = profile();
    let allocations = manifest(profile, minimum_bond(profile));
    let validators = (0..=profile.committee_limits().max_active_validators)
        .map(|index| GenesisValidator {
            validator_id: hash(u8::try_from(index).unwrap()),
            owner_lock: lock(u8::try_from(index + 64).unwrap()),
            reward_lock: lock(u8::try_from(index + 128).unwrap()),
            consensus_public_key: consensus_key(u8::try_from(index).unwrap()),
            endpoint: endpoint(u8::try_from(index).unwrap()),
            self_bond_allocation: 0,
            commission_bps: 100,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        build_genesis_state(profile, &allocations, &validators).unwrap_err(),
        GenesisBuildError::ValidatorCapacity
    );
}

#[test]
fn two_validators_cannot_bond_the_same_allocation() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let allocations = manifest(profile, bond);
    let index = bonded_index(&allocations, bond);
    let validators = vec![
        GenesisValidator {
            validator_id: hash(8),
            owner_lock: lock(5),
            reward_lock: lock(7),
            consensus_public_key: consensus_key(9),
            endpoint: endpoint(8),
            self_bond_allocation: index,
            commission_bps: 100,
        },
        GenesisValidator {
            validator_id: hash(12),
            owner_lock: lock(13),
            reward_lock: lock(14),
            consensus_public_key: consensus_key(15),
            endpoint: endpoint(12),
            self_bond_allocation: index,
            commission_bps: 100,
        },
    ];
    assert_eq!(
        build_genesis_state(profile, &allocations, &validators).unwrap_err(),
        GenesisBuildError::DuplicateBond
    );
}

#[test]
fn genesis_validators_require_distinct_consensus_keys() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let total = profile.emission().developer_allocation_atoms();
    let allocations = GenesisAllocationManifest::new(
        profile.emission(),
        vec![
            GenesisAllocation::new(lock(5), bond).unwrap(),
            GenesisAllocation::new(lock(6), bond).unwrap(),
            GenesisAllocation::new(lock(7), total - (bond * 2)).unwrap(),
        ],
    )
    .unwrap();
    let validators = vec![
        GenesisValidator {
            validator_id: hash(8),
            owner_lock: lock(5),
            reward_lock: lock(9),
            consensus_public_key: consensus_key(10),
            endpoint: endpoint(8),
            self_bond_allocation: 0,
            commission_bps: 100,
        },
        GenesisValidator {
            validator_id: hash(11),
            owner_lock: lock(6),
            reward_lock: lock(12),
            consensus_public_key: consensus_key(10),
            endpoint: endpoint(11),
            self_bond_allocation: 1,
            commission_bps: 100,
        },
    ];

    assert_eq!(
        build_genesis_state(profile, &allocations, &validators).unwrap_err(),
        GenesisBuildError::DuplicateConsensusKey
    );
}

#[test]
fn a_bond_outside_the_manifest_is_rejected() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let allocations = manifest(profile, bond);
    let mut validators = validators(&allocations, bond);
    validators[0].self_bond_allocation = 7;
    assert_eq!(
        build_genesis_state(profile, &allocations, &validators).unwrap_err(),
        GenesisBuildError::UnknownBond
    );
}

#[test]
fn a_genesis_self_bond_must_meet_the_profile_minimum() {
    let profile = profile();
    let bond = minimum_bond(profile) - 1;
    let allocations = manifest(profile, bond);

    assert_eq!(
        build_genesis_state(profile, &allocations, &validators(&allocations, bond)).unwrap_err(),
        GenesisBuildError::SelfBondMinimum
    );
}

/// Three validators bonded with `bonds`, each with a fee address of `fee` beside its self-bond,
/// and the rest of the genesis supply in one treasury allocation.
fn three_validators(
    profile: ConsensusProfile,
    bonds: [u128; 3],
    fee: u128,
) -> (GenesisState, u128) {
    let supply = profile.emission().developer_allocation_atoms();
    let treasury = supply - bonds.iter().sum::<u128>() - 3 * fee;
    let mut entries = vec![GenesisAllocation::new(lock(30), treasury).unwrap()];
    for (index, bond) in (0_u8..).zip(bonds) {
        entries.push(GenesisAllocation::new(lock(10 + index), bond).unwrap());
        entries.push(GenesisAllocation::new(lock(20 + index), fee).unwrap());
    }
    let allocations = GenesisAllocationManifest::new(profile.emission(), entries).unwrap();
    let validators = (0_u8..3)
        .map(|index| GenesisValidator {
            validator_id: hash(40 + index),
            owner_lock: lock(10 + index),
            reward_lock: lock(10 + index),
            consensus_public_key: consensus_key(50 + index),
            endpoint: endpoint(60 + index),
            self_bond_allocation: allocations
                .allocations()
                .iter()
                .position(|allocation| allocation.lock == lock(10 + index))
                .unwrap(),
            commission_bps: 100,
        })
        .collect::<Vec<_>>();
    (
        build_genesis_state(profile, &allocations, &validators).unwrap(),
        treasury,
    )
}

/// The launches the owner weighs: the fee addresses stay spendable and weigh nothing in the
/// committee, the allocations add up to the genesis supply to the atom, and the split of the
/// self-bonds alone decides which pairs of validators reach the quorum.
#[test]
fn three_validators_with_funded_fee_addresses_keep_their_weights_and_the_supply() {
    let profile = profile();
    let trai = 100_000_000_u128;
    let fee = 100 * trai;
    let equal = 33_333_333_333_333;
    for (bonds, pairs) in [
        // The anchor needs either other validator for quorum.
        (
            [400_000 * trai, 300_000 * trai, 300_000 * trai],
            [true, true, false],
        ),
        // One extra atom makes the first validator the anchor.
        ([equal + 1, equal, equal], [true, true, false]),
        // Equal stake requires all three signatures. The treasury keeps the extra atom.
        ([equal, equal, equal], [false, false, false]),
    ] {
        let (genesis, treasury) = three_validators(profile, bonds, fee);

        assert_eq!(
            genesis.bundle().state().utxo().subtotal(),
            3 * fee + treasury,
            "the fee addresses and the treasury are spendable, the self-bonds are not"
        );
        let committee = genesis.bundle().committee(profile).unwrap();
        let weight = |index: u8| {
            committee
                .active()
                .iter()
                .find(|member| member.validator_id == hash(40 + index))
                .unwrap()
                .weight
        };
        assert_eq!([weight(0), weight(1), weight(2)], bonds);
        assert_eq!(
            committee.total_eligible_weight(),
            bonds.iter().sum::<u128>()
        );
        let quorum = committee.quorum_weight();
        assert_eq!(
            [
                weight(0) + weight(1) >= quorum,
                weight(0) + weight(2) >= quorum,
                weight(1) + weight(2) >= quorum,
            ],
            pairs
        );
    }
}

#[test]
fn genesis_validator_commissions_follow_the_profile_range() {
    let profile = profile();
    let bond = minimum_bond(profile);
    let allocations = manifest(profile, bond);

    for commission_bps in [0, 10, 260, 1_000] {
        let mut records = validators(&allocations, bond);
        records[0].commission_bps = commission_bps;
        assert!(build_genesis_state(profile, &allocations, &records).is_ok());
    }
    for commission_bps in [1, 99, 1_001] {
        let mut records = validators(&allocations, bond);
        records[0].commission_bps = commission_bps;
        assert_eq!(
            build_genesis_state(profile, &allocations, &records).unwrap_err(),
            GenesisBuildError::CommissionBps
        );
    }
}
