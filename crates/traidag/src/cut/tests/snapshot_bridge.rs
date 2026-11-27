use super::*;
use crate::ConsensusProfile;
use crate::patricia::MemoryNodeStore;
use crate::pos::PendingExitQueue;
use crate::{
    ActiveValidator, CommitteeLimits, EpochSnapshotOrigin, ParentPrecommitReceipt, ValueRoot, Vote,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};

fn profile() -> ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 10_000,
    })
}

fn committee(profile: ConsensusProfile) -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([21; 32]);
    let rules = profile.execution_rules();
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        rules.protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([22; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(22),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    (committee, key)
}

fn state(
    profile: ConsensusProfile,
    height: u64,
    epoch_state_root: Hash384,
    marker: u8,
) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 1),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        Hash384([marker.wrapping_add(3); 48]),
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        PendingExitQueue::empty().root(),
        Hash384([marker.wrapping_add(6); 48]),
        epoch_state_root,
        Hash384([marker.wrapping_add(7); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(10); 48]),
        crate::disabled_compute_root(),
        profile.params_hash(),
    )
}

fn head(
    profile: ConsensusProfile,
    state: StateCommitment,
    cut_marker: u8,
    validator_set_id: Hash384,
) -> FinalizedHead {
    let mut encoded = [0_u8; super::super::FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(profile.execution_rules().chain_id().as_bytes());
    encoded[48..50].copy_from_slice(&profile.execution_rules().protocol_version().to_be_bytes());
    encoded[50..58].copy_from_slice(&state.height().to_be_bytes());
    encoded[58..66].copy_from_slice(&state.height().to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([cut_marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(state.root().as_bytes());
    encoded[162..210].copy_from_slice(validator_set_id.as_bytes());
    encoded[210..258].copy_from_slice(profile.params_hash().as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

fn candidate(
    profile: ConsensusProfile,
    committee: &ActiveCommittee,
    height: u64,
    marker: u8,
) -> CutCandidate {
    let state = state(
        profile,
        height,
        Hash384([marker.wrapping_add(20); 48]),
        marker,
    );
    CutCandidate::new(
        CutCommitment::new(
            profile.execution_rules().chain_id(),
            profile.execution_rules().protocol_version(),
            height,
            height,
            Hash384([marker.wrapping_add(1); 48]),
            Hash384([marker.wrapping_add(2); 48]),
            Hash384([marker.wrapping_add(3); 48]),
            state.root(),
            committee.validator_set_id(),
            profile.params_hash(),
            no_transition_id(),
            Hash384([marker.wrapping_add(4); 48]),
            Hash384([marker.wrapping_add(5); 48]),
            ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap()
}

fn target_certificate(candidate: CutCandidate, key: &MlDsa65KeygenSeed) -> Certificate {
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            7,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        key,
        [31; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    Certificate::from_votes(vec![vote]).unwrap()
}

fn bridge_for_target(
    target_height: u64,
) -> (
    ConsensusProfile,
    GenesisDescriptor,
    TrustedFinalizedCheckpoint,
    CertifiedSnapshotBridge,
    FinalizedHead,
) {
    let profile = profile();
    let (committee, key) = committee(profile);
    let snapshot = EpochSnapshot::from_committee(
        profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        Hash384([33; 48]),
        Hash384([34; 48]),
        &committee,
    )
    .unwrap();
    let epoch_state = EpochState::empty();
    let mut store = MemoryNodeStore::default();
    let mut overlay = epoch_state.overlay(profile.into(), &store);
    overlay.insert(snapshot.clone()).unwrap();
    let update = overlay.finish().unwrap();
    let epoch_state = epoch_state
        .apply_to_memory_store(&mut store, &update)
        .unwrap();
    let membership_proof = epoch_state
        .prove_snapshot(&store, snapshot.epoch())
        .unwrap();

    let source_state = state(profile, 1, epoch_state.root(), 35);
    let source_head = head(profile, source_state, 36, committee.validator_set_id());
    let checkpoint = TrustedFinalizedCheckpoint::for_test(
        GenesisDescriptor::new(
            profile,
            Hash384([37; 48]),
            Hash384([38; 48]),
            committee.validator_set_id(),
        )
        .unwrap()
        .genesis_id(),
        source_head,
    );
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([37; 48]),
        Hash384([38; 48]),
        committee.validator_set_id(),
    )
    .unwrap();
    let target = candidate(profile, &committee, target_height, 39);
    let target_head = FinalizedHead::from_candidate(target);
    let body = SnapshotBridgeBody::new(
        source_head,
        target_head,
        profile
            .epoch_rules()
            .epoch_at_finalized_height(target_height),
        committee.validator_set_id(),
    );
    let bridge_certificate = SnapshotBridgeCertificate::new(
        body,
        vec![
            SnapshotBridgeSignature::sign(body, 0, &key, [40; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
                .unwrap(),
        ],
    )
    .unwrap();
    let members = committee.members().unwrap();
    let link = CertifiedSnapshotBridgeLink::new(
        target,
        target_certificate(target, &key),
        bridge_certificate,
        SnapshotBridgeCommitteeWitness::new(&snapshot, &membership_proof, &members),
    );
    let bridge = CertifiedSnapshotBridge::new(
        source_state,
        vec![link],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    (profile, genesis, checkpoint, bridge, target_head)
}

#[test]
fn snapshot_bridge_schedule_uses_the_next_epoch_end() {
    let profile = profile();
    let epoch = profile.epoch_rules().cuts_per_epoch();

    assert_eq!(
        next_snapshot_bridge_anchor_height(profile.into(), 0),
        Ok(epoch - 1)
    );
    assert_eq!(
        next_snapshot_bridge_anchor_height(profile.into(), epoch - 2),
        Ok(epoch - 1)
    );
    assert_eq!(
        next_snapshot_bridge_anchor_height(profile.into(), epoch - 1),
        Ok(epoch.checked_mul(2).unwrap() - 1)
    );
    assert_eq!(
        next_snapshot_bridge_anchor_height(profile.into(), epoch),
        Ok(epoch.checked_mul(2).unwrap() - 1)
    );
}

#[test]
fn snapshot_bridge_schedule_rejects_height_overflow() {
    let profile = profile();

    assert_eq!(
        next_snapshot_bridge_anchor_height(profile.into(), u64::MAX),
        Err(CertifiedSnapshotBridgeError::Arithmetic)
    );
    assert_eq!(
        next_snapshot_bridge_anchor_height(profile.into(), u64::MAX - 1),
        Err(CertifiedSnapshotBridgeError::Arithmetic)
    );
}

#[test]
fn verified_anchor_binds_a_scheduled_target_and_round_trips_the_wire() {
    let profile = profile();
    let target_height = profile.epoch_rules().cuts_per_epoch() - 1;
    let (profile, genesis, checkpoint, bridge, target_head) = bridge_for_target(target_height);
    let encoded = bridge
        .encode(profile.into(), CertifiedSnapshotBridgeLimits::standard())
        .unwrap();
    let decoded = CertifiedSnapshotBridge::decode(
        profile.into(),
        &encoded,
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    assert_eq!(decoded, bridge);

    let anchor = decoded
        .verify_from_checkpoint(
            profile.into(),
            genesis,
            checkpoint,
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    assert_eq!(anchor.head(), target_head);
    assert_eq!(anchor.trusted_checkpoint().head(), target_head);
    assert_eq!(
        anchor.require_target(genesis.genesis_id(), target_head),
        Ok(())
    );
}

#[test]
fn arbitrary_far_target_is_rejected_even_with_valid_quorum_signatures() {
    let profile = profile();
    let epoch = profile.epoch_rules().cuts_per_epoch();
    let target_height = epoch
        .checked_mul(2)
        .and_then(|height| height.checked_sub(1))
        .unwrap();
    let (profile, genesis, checkpoint, bridge, _) = bridge_for_target(target_height);

    assert_eq!(
        bridge.verify_from_checkpoint(
            profile.into(),
            genesis,
            checkpoint,
            CertifiedSnapshotBridgeLimits::standard(),
        ),
        Err(CertifiedSnapshotBridgeError::TargetSchedule)
    );
}

#[test]
fn bridge_link_count_is_hard_bounded_before_verification() {
    let profile = profile();
    let target_height = profile.epoch_rules().cuts_per_epoch() - 1;
    let (_, _, _, bridge, _) = bridge_for_target(target_height);
    let link = bridge.links()[0].clone();
    let limits = CertifiedSnapshotBridgeLimits::new(1, 4 * 1024 * 1024).unwrap();

    assert_eq!(
        CertifiedSnapshotBridge::new(bridge.source_state(), vec![link.clone(), link], limits),
        Err(CertifiedSnapshotBridgeError::TooManyLinks)
    );
}
