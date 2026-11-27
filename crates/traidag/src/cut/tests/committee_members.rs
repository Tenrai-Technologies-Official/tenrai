use super::*;
use crate::{
    ActiveCommittee, CommitteeLimits, ValidatorOverlayEndpoint, ValidatorOverlayHost,
    ValidatorOverlayRoute,
};
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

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

fn member(marker: u8, weight: u128) -> ActiveValidator {
    ActiveValidator {
        validator_id: Hash384([marker; 48]),
        consensus_public_key: [marker.wrapping_add(1); MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: endpoint(marker),
        weight,
    }
}

fn members(count: u8) -> CommitteeMembers {
    CommitteeMembers::new(
        (1..=count)
            .map(|marker| member(marker, u128::from(marker)))
            .collect(),
    )
    .unwrap()
}

#[test]
fn signer_index_order_is_part_of_the_commitment() {
    let forward = members(4);
    let mut swapped = forward.as_slice().to_vec();
    swapped.swap(1, 2);
    let swapped = CommitteeMembers::new(swapped).unwrap();

    assert_ne!(forward.root().unwrap(), swapped.root().unwrap());
    assert_eq!(forward.get(1).unwrap().weight, 2);
    assert_eq!(swapped.get(1).unwrap().weight, 3);
}

#[test]
fn every_member_field_is_bound() {
    let base = members(3);

    let mut changed_key = base.as_slice().to_vec();
    changed_key[1].consensus_public_key[0] ^= 1;
    assert_ne!(
        base.root().unwrap(),
        CommitteeMembers::new(changed_key).unwrap().root().unwrap()
    );

    let mut changed_weight = base.as_slice().to_vec();
    changed_weight[2].weight += 1;
    assert_ne!(
        base.root().unwrap(),
        CommitteeMembers::new(changed_weight)
            .unwrap()
            .root()
            .unwrap()
    );

    let mut changed_id = base.as_slice().to_vec();
    changed_id[0].validator_id = Hash384([99; 48]);
    assert_ne!(
        base.root().unwrap(),
        CommitteeMembers::new(changed_id).unwrap().root().unwrap()
    );
}

#[test]
fn the_member_count_is_bound_and_odd_levels_do_not_collide() {
    for count in 1..=9_u8 {
        let set = members(count);
        assert_eq!(set.len(), usize::from(count));
        let root = set.root().unwrap();
        for other in 1..=9_u8 {
            if other != count {
                assert_ne!(root, members(other).root().unwrap(), "{count} vs {other}");
            }
        }
    }
}

#[test]
fn records_round_trip_and_reject_noncanonical_input() {
    let set = members(5);
    let bytes = set.encode();
    assert_eq!(
        bytes.len(),
        4 + 5 * (COMMITTEE_MEMBER_FIXED_BYTES + member(1, 1).endpoint.encoded_len())
    );
    let decoded = CommitteeMembers::decode(&bytes, 256).unwrap();
    assert_eq!(decoded, set);
    assert_eq!(decoded.root().unwrap(), set.root().unwrap());

    assert_eq!(
        CommitteeMembers::decode(&bytes, 4),
        Err(CommitteeError::TooManyValidators)
    );
    assert_eq!(
        CommitteeMembers::decode(&bytes[..bytes.len() - 1], 256),
        Err(CommitteeError::MembersEncoding)
    );

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        CommitteeMembers::decode(&trailing, 256),
        Err(CommitteeError::MembersEncoding)
    );

    let mut wrong_index = bytes.clone();
    wrong_index[4..8].copy_from_slice(&7_u32.to_be_bytes());
    assert_eq!(
        CommitteeMembers::decode(&wrong_index, 256),
        Err(CommitteeError::InvalidOrder)
    );

    assert_eq!(
        CommitteeMembers::decode(&0_u32.to_be_bytes(), 256),
        Err(CommitteeError::Empty)
    );
}

#[test]
fn total_weight_is_checked() {
    assert_eq!(members(4).total_weight().unwrap(), 1 + 2 + 3 + 4);
    let overflow = CommitteeMembers::new(vec![member(1, u128::MAX), member(2, 1)]).unwrap();
    assert_eq!(overflow.total_weight(), Err(CommitteeError::Arithmetic));
}

#[test]
fn a_full_committee_root_is_stable_under_reencoding() {
    let full = members(255);
    let bytes = full.encode();
    let decoded = CommitteeMembers::decode(&bytes, 256).unwrap();
    assert_eq!(decoded.root().unwrap(), full.root().unwrap());
    assert_eq!(decoded.encode(), bytes);
}

fn reference_hash(domain: &[u8], parts: &[&[u8]]) -> Hash384 {
    use sha2::{Digest, Sha384};
    let mut digest = Sha384::new();
    digest.update((domain.len() as u16).to_be_bytes());
    digest.update(domain);
    digest.update((parts.len() as u64).to_be_bytes());
    for part in parts {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    Hash384(digest.finalize().into())
}

fn reference_root(members: &[ActiveValidator]) -> Hash384 {
    let mut level: Vec<Hash384> = members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let endpoint = member.endpoint.canonical_bytes();
            reference_hash(
                COMMITTEE_MEMBER_DOMAIN,
                &[
                    &(index as u32).to_be_bytes(),
                    member.validator_id.as_bytes(),
                    &member.consensus_public_key,
                    &endpoint,
                    &member.weight.to_be_bytes(),
                ],
            )
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut index = 0;
        while index < level.len() {
            let left = level[index];
            let right = if index + 1 < level.len() {
                level[index + 1]
            } else {
                left
            };
            next.push(reference_hash(
                COMMITTEE_MEMBERS_NODE_DOMAIN,
                &[left.as_bytes(), right.as_bytes()],
            ));
            index += 2;
        }
        level = next;
    }
    reference_hash(
        COMMITTEE_MEMBERS_DOMAIN,
        &[&(members.len() as u32).to_be_bytes(), level[0].as_bytes()],
    )
}

#[test]
fn endpoint_changes_the_members_root_without_changing_validator_set_id() {
    let limits = CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    };
    let first =
        ActiveCommittee::new(Hash384([9; 48]), 1, 100, vec![member(1, 80)], limits).unwrap();
    let mut changed_members = first.active().to_vec();
    changed_members[0].endpoint = endpoint(2);
    let second = ActiveCommittee::new(Hash384([9; 48]), 1, 100, changed_members, limits).unwrap();

    assert_eq!(first.validator_set_id(), second.validator_set_id());
    assert_ne!(
        first.members_root().unwrap(),
        second.members_root().unwrap()
    );
}

#[test]
fn the_members_root_matches_an_independent_reference() {
    for count in [1_u8, 2, 3, 5, 8, 17, 64, 255] {
        let set = members(count);
        assert_eq!(
            set.root().unwrap(),
            reference_root(set.as_slice()),
            "{count} members"
        );
    }
}
