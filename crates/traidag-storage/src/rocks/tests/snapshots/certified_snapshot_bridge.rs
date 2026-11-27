use super::*;
use crate::rocks::test_support::{remove_test_directory, test_directory, validator_endpoint};
use std::collections::BTreeMap;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, Certificate, CertifiedSnapshotBridge,
    CertifiedSnapshotBridgeLimits, CertifiedSnapshotBridgeLink, CommitteeLimits, ConsensusProfile,
    CutCandidate, CutCommitment, EpochSnapshot, EpochSnapshotOrigin, EpochState, FinalizedHead,
    GenesisDescriptor, Network, ParentPrecommitReceipt, SnapshotBridgeBody,
    SnapshotBridgeCertificate, SnapshotBridgeCommitteeWitness, SnapshotBridgeSignature,
    StateCommitment, Target, TrustedFinalizedCheckpoint, ValueRoot, Vote, VoteBody, VotePhase,
    consensus_profile::canonical::NetworkIdentity,
    disabled_compute_root, next_snapshot_bridge_anchor_height, no_transition_id,
    patricia::{MapError, NodeReader},
    pos::PendingExitQueue,
};

#[path = "certified_snapshot_bridge/projection.rs"]
mod projection;
#[path = "certified_snapshot_bridge/provenance.rs"]
mod provenance;
use provenance::*;

#[derive(Default)]
struct EpochNodes(BTreeMap<Hash384, Vec<u8>>);

impl NodeReader for EpochNodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}

fn profile() -> ConsensusProfile {
    let target = |marker| Target::from_be_bytes([marker; 32]).unwrap();
    ConsensusProfile::with_committee(
        Network::Development,
        NetworkIdentity {
            chain_id: Hash384([1; 48]),
            work_profile_id: Hash384([2; 48]),
            registration_profile_id: Hash384([3; 48]),
            controller_segment_id: Hash384([4; 48]),
            initial_target: target(1),
            pow_limit: target(2),
        },
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

fn bridge_fixture() -> (
    ConsensusProfile,
    GenesisDescriptor,
    TrustedFinalizedCheckpoint,
    CertifiedSnapshotBridge,
) {
    let profile = profile();
    let key = MlDsa65KeygenSeed::from_bytes([21; 32]);
    let rules = profile.execution_rules();
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        rules.protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([22; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: validator_endpoint(22),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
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
    let (epoch_state, epoch_nodes) = epoch_state(profile, snapshot.clone());
    let source_state = state(profile, 1, epoch_state.root(), 35);
    let source_head = head(profile, source_state, 36, committee.validator_set_id());
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([37; 48]),
        Hash384([38; 48]),
        committee.validator_set_id(),
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), source_head);
    let target_height = profile.epoch_rules().cuts_per_epoch() - 1;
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
    let membership_proof = epoch_state
        .prove_snapshot(&epoch_nodes, snapshot.epoch())
        .unwrap();
    let members = committee.members().unwrap();
    let bridge = CertifiedSnapshotBridge::new(
        source_state,
        vec![CertifiedSnapshotBridgeLink::new(
            target,
            target_certificate(target, &key),
            bridge_certificate,
            SnapshotBridgeCommitteeWitness::new(&snapshot, &membership_proof, &members),
        )],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    (profile, genesis, checkpoint, bridge)
}

fn quorum_bridge_variants_fixture() -> (
    ConsensusProfile,
    GenesisDescriptor,
    TrustedFinalizedCheckpoint,
    CertifiedSnapshotBridge,
    CertifiedSnapshotBridge,
    CertifiedSnapshotBridge,
) {
    let profile = profile();
    let keys = vec![
        MlDsa65KeygenSeed::from_bytes([71; 32]),
        MlDsa65KeygenSeed::from_bytes([72; 32]),
        MlDsa65KeygenSeed::from_bytes([73; 32]),
        MlDsa65KeygenSeed::from_bytes([74; 32]),
    ];
    let rules = profile.execution_rules();
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        rules.protocol_version(),
        4,
        vec![
            ActiveValidator {
                validator_id: Hash384([75; 48]),
                consensus_public_key: keys[0].public_key().to_bytes(),
                endpoint: validator_endpoint(75),
                weight: 1,
            },
            ActiveValidator {
                validator_id: Hash384([76; 48]),
                consensus_public_key: keys[1].public_key().to_bytes(),
                endpoint: validator_endpoint(76),
                weight: 1,
            },
            ActiveValidator {
                validator_id: Hash384([77; 48]),
                consensus_public_key: keys[2].public_key().to_bytes(),
                endpoint: validator_endpoint(77),
                weight: 1,
            },
            ActiveValidator {
                validator_id: Hash384([78; 48]),
                consensus_public_key: keys[3].public_key().to_bytes(),
                endpoint: validator_endpoint(78),
                weight: 1,
            },
        ],
        profile.committee_limits(),
    )
    .unwrap();
    let snapshot = EpochSnapshot::from_committee(
        profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        Hash384([79; 48]),
        Hash384([80; 48]),
        &committee,
    )
    .unwrap();
    let (epoch_state, epoch_nodes) = epoch_state(profile, snapshot.clone());
    let source_state = state(profile, 1, epoch_state.root(), 81);
    let source_head = head(profile, source_state, 82, committee.validator_set_id());
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([83; 48]),
        Hash384([84; 48]),
        committee.validator_set_id(),
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), source_head);
    let target_height = profile.epoch_rules().cuts_per_epoch() - 1;
    let first_target = candidate(profile, &committee, target_height, 85);
    let conflicting_target = candidate(profile, &committee, target_height, 86);
    let target_epoch = profile
        .epoch_rules()
        .epoch_at_finalized_height(target_height);
    let first_body = SnapshotBridgeBody::new(
        source_head,
        FinalizedHead::from_candidate(first_target),
        target_epoch,
        committee.validator_set_id(),
    );
    let conflicting_body = SnapshotBridgeBody::new(
        source_head,
        FinalizedHead::from_candidate(conflicting_target),
        target_epoch,
        committee.validator_set_id(),
    );
    let proof = epoch_state
        .prove_snapshot(&epoch_nodes, snapshot.epoch())
        .unwrap();
    let members = committee.members().unwrap();
    let first_target_certificate =
        target_certificate_with_signers(first_target, &keys, &[0, 1, 2], 87);
    let conflicting_target_certificate =
        target_certificate_with_signers(conflicting_target, &keys, &[0, 1, 2], 88);
    let first_bridge = CertifiedSnapshotBridge::new(
        source_state,
        vec![CertifiedSnapshotBridgeLink::new(
            first_target,
            first_target_certificate.clone(),
            snapshot_bridge_certificate_with_signers(first_body, &keys, &[0, 1, 2], 89),
            SnapshotBridgeCommitteeWitness::new(&snapshot, &proof, &members),
        )],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    let alternate_quorum_bridge = CertifiedSnapshotBridge::new(
        source_state,
        vec![CertifiedSnapshotBridgeLink::new(
            first_target,
            first_target_certificate,
            snapshot_bridge_certificate_with_signers(first_body, &keys, &[0, 1, 3], 90),
            SnapshotBridgeCommitteeWitness::new(&snapshot, &proof, &members),
        )],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();
    let conflicting_bridge = CertifiedSnapshotBridge::new(
        source_state,
        vec![CertifiedSnapshotBridgeLink::new(
            conflicting_target,
            conflicting_target_certificate,
            snapshot_bridge_certificate_with_signers(conflicting_body, &keys, &[0, 1, 2], 91),
            SnapshotBridgeCommitteeWitness::new(&snapshot, &proof, &members),
        )],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();

    (
        profile,
        genesis,
        checkpoint,
        first_bridge,
        alternate_quorum_bridge,
        conflicting_bridge,
    )
}

fn target_certificate_with_signers(
    candidate: CutCandidate,
    keys: &[MlDsa65KeygenSeed],
    signers: &[usize],
    marker: u8,
) -> Certificate {
    let commitment = candidate.commitment();
    let body = VoteBody::new(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.validator_set_id(),
        commitment.height(),
        7,
        VotePhase::Precommit,
        candidate.id(),
    );
    let votes = signers
        .iter()
        .enumerate()
        .map(|(offset, signer)| {
            Vote::sign(
                body,
                u32::try_from(*signer).unwrap(),
                &keys[*signer],
                [marker.wrapping_add(u8::try_from(offset).unwrap());
                    ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect();
    Certificate::from_votes(votes).unwrap()
}

fn snapshot_bridge_certificate_with_signers(
    body: SnapshotBridgeBody,
    keys: &[MlDsa65KeygenSeed],
    signers: &[usize],
    marker: u8,
) -> SnapshotBridgeCertificate {
    let signatures = signers
        .iter()
        .enumerate()
        .map(|(offset, signer)| {
            SnapshotBridgeSignature::sign(
                body,
                u32::try_from(*signer).unwrap(),
                &keys[*signer],
                [marker.wrapping_add(u8::try_from(offset).unwrap());
                    ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect();
    SnapshotBridgeCertificate::new(body, signatures).unwrap()
}

fn sequential_bridge_fixture() -> (
    ConsensusProfile,
    GenesisDescriptor,
    TrustedFinalizedCheckpoint,
    CertifiedSnapshotBridge,
    CertifiedSnapshotBridge,
) {
    let profile = profile();
    let key = MlDsa65KeygenSeed::from_bytes([51; 32]);
    let rules = profile.execution_rules();
    let committee = ActiveCommittee::new(
        rules.chain_id(),
        rules.protocol_version(),
        1,
        vec![ActiveValidator {
            validator_id: Hash384([52; 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: validator_endpoint(52),
            weight: 1,
        }],
        profile.committee_limits(),
    )
    .unwrap();
    let initial_snapshot = EpochSnapshot::from_committee(
        profile.into(),
        0,
        0,
        EpochSnapshotOrigin::Genesis,
        Hash384([53; 48]),
        Hash384([54; 48]),
        &committee,
    )
    .unwrap();
    let (initial_epoch_state, initial_nodes) = epoch_state(profile, initial_snapshot.clone());
    let extended_snapshot = initial_snapshot.extended().unwrap();
    let (middle_epoch_state, middle_nodes) = epoch_state(profile, extended_snapshot.clone());
    let source_state = state(profile, 1, initial_epoch_state.root(), 55);
    let source_head = head(profile, source_state, 56, committee.validator_set_id());
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([57; 48]),
        Hash384([58; 48]),
        committee.validator_set_id(),
    )
    .unwrap();
    let checkpoint = TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), source_head);

    let first_height =
        next_snapshot_bridge_anchor_height(profile.into(), source_head.height()).unwrap();
    let first_target = candidate_with_epoch_state(
        profile,
        &committee,
        first_height,
        59,
        middle_epoch_state.root(),
    );
    let first_target_head = FinalizedHead::from_candidate(first_target);
    let first_body = SnapshotBridgeBody::new(
        source_head,
        first_target_head,
        profile
            .epoch_rules()
            .epoch_at_finalized_height(first_height),
        committee.validator_set_id(),
    );
    let first_certificate = SnapshotBridgeCertificate::new(
        first_body,
        vec![
            SnapshotBridgeSignature::sign(
                first_body,
                0,
                &key,
                [60; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let first_proof = initial_epoch_state
        .prove_snapshot(&initial_nodes, initial_snapshot.epoch())
        .unwrap();
    let first_bridge = CertifiedSnapshotBridge::new(
        source_state,
        vec![CertifiedSnapshotBridgeLink::new(
            first_target,
            target_certificate(first_target, &key),
            first_certificate,
            SnapshotBridgeCommitteeWitness::new(
                &initial_snapshot,
                &first_proof,
                &committee.members().unwrap(),
            ),
        )],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();

    let second_height =
        next_snapshot_bridge_anchor_height(profile.into(), first_target_head.height()).unwrap();
    let second_target =
        candidate_with_epoch_state(profile, &committee, second_height, 61, Hash384([62; 48]));
    let second_target_head = FinalizedHead::from_candidate(second_target);
    let second_body = SnapshotBridgeBody::new(
        first_target_head,
        second_target_head,
        profile
            .epoch_rules()
            .epoch_at_finalized_height(second_height),
        committee.validator_set_id(),
    );
    let second_certificate = SnapshotBridgeCertificate::new(
        second_body,
        vec![
            SnapshotBridgeSignature::sign(
                second_body,
                0,
                &key,
                [63; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let second_proof = middle_epoch_state
        .prove_snapshot(&middle_nodes, extended_snapshot.epoch())
        .unwrap();
    let second_bridge = CertifiedSnapshotBridge::new(
        first_target.state(),
        vec![CertifiedSnapshotBridgeLink::new(
            second_target,
            target_certificate(second_target, &key),
            second_certificate,
            SnapshotBridgeCommitteeWitness::new(
                &extended_snapshot,
                &second_proof,
                &committee.members().unwrap(),
            ),
        )],
        CertifiedSnapshotBridgeLimits::standard(),
    )
    .unwrap();

    (profile, genesis, checkpoint, first_bridge, second_bridge)
}
