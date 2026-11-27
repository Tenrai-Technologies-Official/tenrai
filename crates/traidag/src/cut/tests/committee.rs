use super::*;
use tenrai_wire::{ValidatorOverlayHost, ValidatorOverlayRoute};

fn peer_id(marker: u8) -> Vec<u8> {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    peer_id
}

fn endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id(marker.wrapping_add(1)),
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

fn validator(marker: u8, weight: u128) -> ActiveValidator {
    validator_with_key(marker, marker, weight)
}

fn validator_with_key(marker: u8, key_marker: u8, weight: u128) -> ActiveValidator {
    ActiveValidator {
        validator_id: Hash384([marker; 48]),
        consensus_public_key: [key_marker; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: endpoint(marker),
        weight,
    }
}

fn indexed_validator(index: u16, weight: u128) -> ActiveValidator {
    let mut validator_id = [0_u8; 48];
    validator_id[..2].copy_from_slice(&index.to_be_bytes());
    let mut consensus_public_key = [0_u8; MLDSA65_PUBLIC_KEY_BYTES];
    consensus_public_key[..2].copy_from_slice(&index.to_be_bytes());
    ActiveValidator {
        validator_id: Hash384(validator_id),
        consensus_public_key,
        endpoint: endpoint(index.to_be_bytes()[1]),
        weight,
    }
}

fn limits() -> CommitteeLimits {
    CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    }
}

#[test]
fn quorum_uses_the_eligible_weight_denominator() {
    let committee = ActiveCommittee::new(
        Hash384([9; 48]),
        1,
        100,
        vec![validator(1, 50), validator(2, 30)],
        limits(),
    )
    .unwrap();
    assert_eq!(committee.quorum_weight(), 67);
}

#[test]
fn committee_rejects_noncanonical_or_undercovered_active_sets() {
    assert_eq!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            100,
            vec![validator(2, 50), validator(1, 50)],
            limits(),
        ),
        Err(CommitteeError::InvalidOrder)
    );
    assert_eq!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            100,
            vec![validator(1, 50), validator(1, 30)],
            limits(),
        ),
        Err(CommitteeError::InvalidOrder)
    );
    assert_eq!(
        ActiveCommittee::new(Hash384([9; 48]), 1, 100, vec![validator(1, 79)], limits()),
        Err(CommitteeError::InsufficientCoverage)
    );
}

#[test]
fn a_flat_stake_pool_larger_than_eighty_cannot_form_a_committee_of_sixty_four() {
    let flat_committee = |eligible: u128| {
        let active = (1..=64_u8).map(|marker| validator(marker, 1)).collect();
        ActiveCommittee::new(Hash384([9; 48]), 1, eligible, active, limits())
    };

    assert!(flat_committee(80).is_ok());
    assert_eq!(
        flat_committee(81),
        Err(CommitteeError::InsufficientCoverage)
    );
    assert_eq!(
        flat_committee(256),
        Err(CommitteeError::InsufficientCoverage)
    );
}

#[test]
fn committee_must_have_enough_active_weight_for_a_quorum() {
    let limits = CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 6_000,
    };
    assert_eq!(
        ActiveCommittee::new(Hash384([9; 48]), 1, 100, vec![validator(1, 60)], limits),
        Err(CommitteeError::InsufficientQuorumCapacity)
    );
}

#[test]
fn active_committee_is_rechecked_against_the_profile_limits() {
    let committee =
        ActiveCommittee::new(Hash384([9; 48]), 1, 100, vec![validator(1, 80)], limits()).unwrap();

    assert_eq!(
        committee.validate_against(CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_001,
        }),
        Err(CommitteeError::InsufficientCoverage)
    );
    assert_eq!(
        committee.validate_against(CommitteeLimits {
            max_active_validators: 0,
            required_coverage_bps: 8_000,
        }),
        Err(CommitteeError::InvalidLimit)
    );
}

#[test]
fn committee_rejects_a_validator_id_reused_at_a_different_weight() {
    assert_eq!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            100,
            vec![validator(1, 50), validator(2, 30), validator(1, 20)],
            limits(),
        ),
        Err(CommitteeError::DuplicateValidatorId)
    );
}

#[test]
fn committee_rejects_duplicate_consensus_keys_without_reordering_members() {
    assert_eq!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            100,
            vec![validator_with_key(1, 7, 50), validator_with_key(2, 7, 30)],
            limits(),
        ),
        Err(CommitteeError::DuplicateConsensusKey)
    );
}

#[test]
fn committee_rejects_reused_endpoint_identities() {
    let mut duplicate_peer = vec![validator(1, 50), validator(2, 30)];
    duplicate_peer[1].endpoint = duplicate_peer[0].endpoint.clone();
    assert_eq!(
        ActiveCommittee::new(Hash384([9; 48]), 1, 100, duplicate_peer, limits()),
        Err(CommitteeError::DuplicateEndpointPeerId)
    );

    let mut duplicate_node_auth = vec![validator(1, 50), validator(2, 30)];
    duplicate_node_auth[1].endpoint = ValidatorOverlayEndpoint::new(
        duplicate_node_auth[0]
            .endpoint
            .node_auth_identity()
            .to_vec(),
        peer_id(99),
        vec![
            ValidatorOverlayRoute::tcp(ValidatorOverlayHost::ipv4([10, 0, 0, 99]), 4_099).unwrap(),
        ],
    )
    .unwrap();
    assert_eq!(
        ActiveCommittee::new(Hash384([9; 48]), 1, 100, duplicate_node_auth, limits()),
        Err(CommitteeError::DuplicateEndpointNodeAuthIdentity)
    );
}

#[test]
fn duplicate_errors_keep_the_first_conflicting_member_precedence() {
    assert_eq!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            120,
            vec![
                validator_with_key(1, 1, 50),
                validator_with_key(2, 2, 40),
                validator_with_key(1, 2, 30),
            ],
            limits(),
        ),
        Err(CommitteeError::DuplicateValidatorId)
    );
    assert_eq!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            140,
            vec![
                validator_with_key(1, 1, 50),
                validator_with_key(2, 2, 40),
                validator_with_key(3, 1, 30),
                validator_with_key(2, 4, 20),
            ],
            limits(),
        ),
        Err(CommitteeError::DuplicateConsensusKey)
    );
}

#[test]
fn duplicate_detection_stays_bounded_at_the_profile_validator_cap() {
    let limits = CommitteeLimits {
        max_active_validators: 256,
        required_coverage_bps: 10_000,
    };
    let active = (0_u16..256)
        .map(|index| indexed_validator(index, u128::from(256_u16 - index)))
        .collect::<Vec<_>>();
    let total_eligible_weight: u128 = active.iter().map(|validator| validator.weight).sum();

    assert!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            total_eligible_weight,
            active.clone(),
            limits,
        )
        .is_ok()
    );

    let mut duplicate = active;
    duplicate[255].consensus_public_key = duplicate[0].consensus_public_key;
    assert_eq!(
        ActiveCommittee::new(
            Hash384([9; 48]),
            1,
            total_eligible_weight,
            duplicate,
            limits,
        ),
        Err(CommitteeError::DuplicateConsensusKey)
    );
}

#[test]
fn descriptor_id_binds_the_consensus_membership() {
    let first = ActiveCommittee::new(
        Hash384([9; 48]),
        1,
        100,
        vec![validator(1, 50), validator(2, 30)],
        limits(),
    )
    .unwrap();
    let second = ActiveCommittee::new(
        Hash384([9; 48]),
        1,
        100,
        vec![validator(1, 50), validator(3, 30)],
        limits(),
    )
    .unwrap();
    assert_ne!(first.validator_set_id(), second.validator_set_id());
}
