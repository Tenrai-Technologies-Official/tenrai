use super::{CommitteeMembersStoreError, TraiDagStore, schema};
use crate::rocks::test_support::{remove_test_directory, test_directory, validator_endpoint};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES};
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, CommitteeMembers, ConsensusProfile, EpochSnapshot,
    EpochSnapshotOrigin, GenesisDescriptor,
};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn committee(profile: ConsensusProfile, size: u8) -> ActiveCommittee {
    ActiveCommittee::new(
        profile.execution_rules().chain_id(),
        profile.execution_rules().protocol_version(),
        u128::from(size),
        (1..=size)
            .map(|marker| ActiveValidator {
                validator_id: hash(marker),
                consensus_public_key: [marker.wrapping_add(100); MLDSA65_PUBLIC_KEY_BYTES],
                endpoint: validator_endpoint(marker.wrapping_add(100)),
                weight: 1,
            })
            .collect(),
        profile.committee_limits(),
    )
    .unwrap()
}

fn stored_bytes(store: &TraiDagStore, root: Hash384) -> Option<Vec<u8>> {
    store
        .db
        .get_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            root.as_bytes(),
        )
        .unwrap()
}

fn stored_keys(store: &TraiDagStore) -> usize {
    store
        .db
        .iterator_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            rocksdb::IteratorMode::Start,
        )
        .count()
}

fn prepared(label: &str) -> (std::path::PathBuf, TraiDagStore, ConsensusProfile) {
    let path = test_directory(label);
    let (store, _, profile, _) = super::epoch_snapshot_tests::prepared_store(&path);
    (path, store, profile)
}

#[test]
fn membership_round_trips_under_its_own_root() {
    let (path, store, profile) = prepared("members-round-trip");
    let members = committee(profile, 3).members().unwrap();
    let root = store.put_committee_members(&members).unwrap();

    assert_eq!(root, members.root().unwrap());
    assert_eq!(stored_bytes(&store, root).unwrap(), members.encode());
    assert_eq!(
        store.committee_members(profile.into(), root).unwrap(),
        members
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_missing_root_is_not_a_silent_empty_committee() {
    let (path, store, profile) = prepared("members-missing");

    assert!(matches!(
        store.committee_members(profile.into(), hash(200)),
        Err(CommitteeMembersStoreError::Missing)
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_local_object_that_does_not_hash_to_its_key_is_rejected() {
    let (path, store, profile) = prepared("members-tampered");
    let members = committee(profile, 4).members().unwrap();
    let root = store.put_committee_members(&members).unwrap();

    let mut tampered = members.as_slice().to_vec();
    tampered[2].weight += 1;
    let tampered = CommitteeMembers::new(tampered).unwrap();
    assert_ne!(tampered.root().unwrap(), root);

    store
        .db
        .put_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            root.as_bytes(),
            tampered.encode(),
        )
        .unwrap();

    assert!(matches!(
        store.committee_members(profile.into(), root),
        Err(CommitteeMembersStoreError::RootMismatch)
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_oversized_membership_object_is_rejected_by_the_profile_bound() {
    let (path, store, profile) = prepared("members-oversized");
    let limit = profile.committee_limits().max_active_validators;
    let mut bytes = committee(profile, 2).members().unwrap().encode();
    bytes[..4].copy_from_slice(&(limit + 1).to_be_bytes());

    store
        .db
        .put_cf(
            &store.cf(schema::CF_COMMITTEE_MEMBERS).unwrap(),
            hash(210).as_bytes(),
            bytes,
        )
        .unwrap();

    assert!(matches!(
        store.committee_members(profile.into(), hash(210)),
        Err(CommitteeMembersStoreError::Committee(
            tenrai_traidag::CommitteeError::TooManyValidators
        ))
    ));

    drop(store);
    remove_test_directory(path);
}

#[test]
fn extending_an_epoch_leaves_the_stored_membership_byte_identical() {
    let (path, store, profile) = prepared("members-extension");
    let committee = committee(profile, 5);
    let members = committee.members().unwrap();
    let root = store.put_committee_members(&members).unwrap();
    let before = stored_bytes(&store, root).unwrap();
    let objects = stored_keys(&store);

    let seated = EpochSnapshot::from_committee(
        profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        hash(30),
        hash(31),
        &committee,
    )
    .unwrap();

    let mut extended = seated.clone();
    for index in 1..=4_u64 {
        extended = extended.extended().unwrap();
        assert_eq!(extended.extension_index(), index);
        assert_eq!(
            extended.committee_members_root(),
            seated.committee_members_root()
        );
        assert_eq!(extended.committee(), seated.committee());

        let staged = store
            .put_committee_members(
                &extended
                    .resolve_committee(profile.into(), &members)
                    .unwrap()
                    .members()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(staged, root);
        assert_eq!(stored_bytes(&store, root).unwrap(), before);
        assert_eq!(stored_keys(&store), objects);
    }

    assert_eq!(
        store
            .committee_members(profile.into(), extended.committee_members_root())
            .unwrap(),
        members
    );

    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_genesis_snapshot_without_its_committed_state_fails_closed() {
    let (path, store, profile) = prepared("members-genesis-origin");
    let genesis = GenesisDescriptor::new(profile, hash(5), hash(6), hash(7)).unwrap();
    let snapshot = EpochSnapshot::from_committee(
        profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        hash(40),
        hash(41),
        &committee(profile, 2),
    )
    .unwrap();

    assert!(
        store
            .resolve_committee_members(genesis, profile.into(), &snapshot)
            .is_err()
    );

    drop(store);
    remove_test_directory(path);
}
