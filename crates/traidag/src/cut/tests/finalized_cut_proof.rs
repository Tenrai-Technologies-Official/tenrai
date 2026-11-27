use super::*;
use crate::cut::profile_tests;
use crate::patricia::MemoryNodeStore;
use crate::pos::PendingExitQueue;
use crate::{
    ActiveCommittee, ActiveValidator, AvailabilityQueue, CertificateError, CommitteeLimits,
    ConsensusProfile, EpochSnapshot, EpochSnapshotOrigin, EpochState, ParentPrecommitReceipt,
    ValueRoot, Vote, VoteBody, VotePhase, no_transition_id,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;

fn profile() -> ConsensusProfile {
    profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 10_000,
    })
}

fn committee_of(profile: ConsensusProfile, seed: u8) -> (ActiveCommittee, MlDsa65KeygenSeed) {
    let key = MlDsa65KeygenSeed::from_bytes([seed; 32]);
    let rules = profile.execution_rules();
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        rules.protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([seed.wrapping_add(1); 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(seed),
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
        AvailabilityQueue::empty_root(),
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

fn candidate(
    profile: ConsensusProfile,
    validator_set: Hash384,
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
            validator_set,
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

fn precommit(target: CutCandidate, key: &MlDsa65KeygenSeed, phase: VotePhase) -> Certificate {
    let commitment = target.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            3,
            phase,
            target.id(),
        ),
        0,
        key,
        [41; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    Certificate::from_votes(vec![vote]).unwrap()
}

/// One validator, its record in the source state and a client anchored at that state.
struct Chain {
    profile: ConsensusProfile,
    committee: ActiveCommittee,
    key: MlDsa65KeygenSeed,
    witness: SnapshotBridgeCommitteeWitness,
    anchor: VerifiedSnapshotAnchor,
}

fn chain() -> Chain {
    let profile = profile();
    let (committee, key) = committee_of(profile, 21);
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
    let membership = epoch_state
        .prove_snapshot(&store, snapshot.epoch())
        .unwrap();
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([37; 48]),
        Hash384([38; 48]),
        committee.validator_set_id(),
    )
    .unwrap();
    let source_state = state(profile, 1, epoch_state.root(), 35);
    let source = candidate_head(profile, source_state, committee.validator_set_id());
    let anchor =
        VerifiedSnapshotAnchor::restored(profile.into(), genesis, source, source_state).unwrap();
    let witness =
        SnapshotBridgeCommitteeWitness::new(&snapshot, &membership, &committee.members().unwrap());
    Chain {
        profile,
        committee,
        key,
        witness,
        anchor,
    }
}

fn candidate_head(
    profile: ConsensusProfile,
    state: StateCommitment,
    validator_set: Hash384,
) -> FinalizedHead {
    let mut encoded = [0_u8; crate::FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(profile.execution_rules().chain_id().as_bytes());
    encoded[48..50].copy_from_slice(&profile.execution_rules().protocol_version().to_be_bytes());
    encoded[50..58].copy_from_slice(&state.height().to_be_bytes());
    encoded[58..66].copy_from_slice(&state.height().to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([36; 48]).as_bytes());
    encoded[114..162].copy_from_slice(state.root().as_bytes());
    encoded[162..210].copy_from_slice(validator_set.as_bytes());
    encoded[210..258].copy_from_slice(profile.params_hash().as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

impl Chain {
    fn rules(&self) -> RuleSchedule {
        self.profile.into()
    }

    fn cut(&self, height: u64) -> CutCandidate {
        candidate(self.profile, self.committee.validator_set_id(), height, 39)
    }

    fn proof(&self, height: u64) -> FinalizedCutProof {
        let target = self.cut(height);
        FinalizedCutProof::new(
            target,
            precommit(target, &self.key, VotePhase::Precommit),
            self.witness.clone(),
        )
    }

    fn verify(
        &self,
        proof: &FinalizedCutProof,
    ) -> Result<FinalizedHead, CertifiedSnapshotBridgeError> {
        proof
            .verify_from_anchor(self.rules(), self.anchor)
            .map(ResolvedFinalizedState::head)
    }

    /// The last height a proof from the anchor may name.
    fn epoch_end(&self) -> u64 {
        next_snapshot_bridge_anchor_height(self.rules(), self.anchor.head().height()).unwrap()
    }
}

#[test]
fn a_quorum_of_the_recorded_committee_authenticates_the_cut() {
    let chain = chain();
    let proof = chain.proof(5);
    let verified = proof
        .verify_from_anchor(chain.rules(), chain.anchor)
        .unwrap();
    assert_eq!(verified.head(), FinalizedHead::from_candidate(chain.cut(5)));
    assert_eq!(verified.state(), chain.cut(5).state());

    let last = chain.proof(chain.epoch_end());
    assert!(chain.verify(&last).is_ok());
}

#[test]
fn the_encoding_round_trips_and_refuses_anything_else() {
    let chain = chain();
    let proof = chain.proof(5);
    let bytes = proof.encode().unwrap();
    assert_eq!(
        FinalizedCutProof::decode(chain.rules(), &bytes).unwrap(),
        proof
    );

    let mut longer = bytes.clone();
    longer.push(0);
    assert!(FinalizedCutProof::decode(chain.rules(), &longer).is_err());
    assert!(FinalizedCutProof::decode(chain.rules(), &bytes[..bytes.len() - 1]).is_err());
    let mut version = bytes;
    version[1] ^= 1;
    assert!(FinalizedCutProof::decode(chain.rules(), &version).is_err());
}

#[test]
fn another_committee_cannot_finalize_a_cut() {
    let chain = chain();
    let (other, other_key) = committee_of(chain.profile, 77);

    // A cut naming the other validator set fails on the recorded committee.
    let target = candidate(chain.profile, other.validator_set_id(), 5, 39);
    let foreign = FinalizedCutProof::new(
        target,
        precommit(target, &other_key, VotePhase::Precommit),
        chain.witness.clone(),
    );
    assert!(matches!(
        chain.verify(&foreign),
        Err(CertifiedSnapshotBridgeError::TargetCommitteeMismatch)
    ));

    // The right cut, signed by a key outside the committee.
    let target = chain.cut(5);
    let forged = FinalizedCutProof::new(
        target,
        precommit(target, &other_key, VotePhase::Precommit),
        chain.witness.clone(),
    );
    assert!(matches!(
        chain.verify(&forged),
        Err(CertifiedSnapshotBridgeError::TargetCertificate(_))
    ));

    // The other committee's own witness is not what the source state records.
    let snapshot = EpochSnapshot::from_committee(
        chain.profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        Hash384([33; 48]),
        Hash384([34; 48]),
        &other,
    )
    .unwrap();
    let epoch_state = EpochState::empty();
    let mut store = MemoryNodeStore::default();
    let mut overlay = epoch_state.overlay(chain.profile.into(), &store);
    overlay.insert(snapshot.clone()).unwrap();
    let update = overlay.finish().unwrap();
    let epoch_state = epoch_state
        .apply_to_memory_store(&mut store, &update)
        .unwrap();
    let membership = epoch_state
        .prove_snapshot(&store, snapshot.epoch())
        .unwrap();
    let witness =
        SnapshotBridgeCommitteeWitness::new(&snapshot, &membership, &other.members().unwrap());
    let target = candidate(chain.profile, other.validator_set_id(), 5, 39);
    let lied = FinalizedCutProof::new(
        target,
        precommit(target, &other_key, VotePhase::Precommit),
        witness,
    );
    assert!(chain.verify(&lied).is_err());
}

#[test]
fn a_tampered_certificate_or_another_cut_is_refused() {
    let chain = chain();
    let target = chain.cut(5);

    let proof = chain.proof(5);
    let mut bytes = proof.encode().unwrap();
    let last = bytes.len()
        - proof.witness.members().len()
        - 4
        - proof.witness.membership_proof().len()
        - 4
        - proof.witness.snapshot_record().len()
        - 4
        - 8
        - 1;
    bytes[last] ^= 1;
    let flipped = FinalizedCutProof::decode(chain.rules(), &bytes).unwrap();
    assert!(matches!(
        chain.verify(&flipped),
        Err(CertifiedSnapshotBridgeError::TargetCertificate(_))
    ));

    let prevote = FinalizedCutProof::new(
        target,
        precommit(target, &chain.key, VotePhase::Prevote),
        chain.witness.clone(),
    );
    assert!(matches!(
        chain.verify(&prevote),
        Err(CertifiedSnapshotBridgeError::TargetCertificate(
            CertificateError::UnexpectedVoteBody
        ))
    ));

    let other = candidate(chain.profile, chain.committee.validator_set_id(), 5, 90);
    let swapped = FinalizedCutProof::new(
        other,
        precommit(target, &chain.key, VotePhase::Precommit),
        chain.witness.clone(),
    );
    assert!(matches!(
        chain.verify(&swapped),
        Err(CertifiedSnapshotBridgeError::TargetCertificate(
            CertificateError::UnexpectedVoteBody
        ))
    ));
}

#[test]
fn a_cut_outside_the_next_epoch_is_refused() {
    let chain = chain();
    assert!(matches!(
        chain.verify(&chain.proof(1)),
        Err(CertifiedSnapshotBridgeError::TargetSchedule)
    ));
    let too_far = chain.epoch_end() + 1;
    assert!(matches!(
        chain.verify(&chain.proof(too_far)),
        Err(CertifiedSnapshotBridgeError::TargetSchedule)
    ));
}

/// Changes the snapshot record, the membership proof, the members or the epoch of a witness.
type WitnessEdit = dyn Fn(&mut Vec<u8>, &mut Vec<u8>, &mut Vec<u8>, &mut u64);

#[test]
fn a_damaged_witness_is_refused() {
    let chain = chain();
    let damaged = |edit: &WitnessEdit| {
        let mut record = chain.witness.snapshot_record().to_vec();
        let mut membership = chain.witness.membership_proof().to_vec();
        let mut members = chain.witness.members().to_vec();
        let mut epoch = chain.witness.snapshot_epoch();
        edit(&mut record, &mut membership, &mut members, &mut epoch);
        let target = chain.cut(5);
        FinalizedCutProof::new(
            target,
            precommit(target, &chain.key, VotePhase::Precommit),
            SnapshotBridgeCommitteeWitness::from_wire(epoch, record, membership, members),
        )
    };
    let record = damaged(&|record, _, _, _| record[20] ^= 1);
    assert!(chain.verify(&record).is_err());
    let membership = damaged(&|_, membership, _, _| {
        let last = membership.len() - 1;
        membership[last] ^= 1;
    });
    assert!(chain.verify(&membership).is_err());
    let members = damaged(&|_, _, members, _| {
        let last = members.len() - 1;
        members[last] ^= 1;
    });
    assert!(chain.verify(&members).is_err());
    let epoch = damaged(&|_, _, _, epoch| *epoch += 1);
    assert!(chain.verify(&epoch).is_err());
}

#[test]
fn the_tracker_verifies_only_from_its_own_anchor() {
    let chain = chain();
    let mut tracker = FinalityTracker {
        rules: chain.rules(),
        genesis: GenesisDescriptor::new(
            chain.profile,
            Hash384([37; 48]),
            Hash384([38; 48]),
            chain.committee.validator_set_id(),
        )
        .unwrap(),
        anchor: chain.anchor,
    };
    let proof = chain.proof(5).encode().unwrap();
    let verified = tracker.verify_cut(&proof).unwrap();
    assert_eq!(verified.head().height(), 5);
    assert!(!tracker.needs_bridge_for(5).unwrap());
    let next_epoch = chain.epoch_end() + 1;
    assert!(tracker.needs_bridge_for(next_epoch).unwrap());

    let later = chain.proof(next_epoch).encode().unwrap();
    assert!(matches!(
        tracker.verify_cut(&later),
        Err(FinalityTrackerError::NeedsBridge(height)) if height == chain.epoch_end()
    ));
    let same = chain.proof(1).encode().unwrap();
    assert!(matches!(
        tracker.verify_cut(&same),
        Err(FinalityTrackerError::Behind)
    ));

    assert!(tracker.advance(&[0; 4]).is_err());
    assert_eq!(tracker.anchor().head().height(), 1);
}

#[test]
fn only_a_test_network_takes_its_trust_root_from_a_manifest() {
    let mainnet = include_bytes!("../../../../../config/mainnet.traidag.json");
    assert!(matches!(
        TrustedGenesisFinalityBundle::from_test_network_manifest(mainnet),
        Err(TrustedGenesisFinalityBundleError::Network)
    ));
    let development = include_bytes!("../../../../../config/development.traidag.json");
    let bundle = TrustedGenesisFinalityBundle::from_test_network_manifest(development).unwrap();
    let tracker = FinalityTracker::from_trust_root(bundle).unwrap();
    assert_eq!(tracker.anchor().head().height(), 0);
}
