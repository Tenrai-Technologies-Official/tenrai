use super::*;
use crate::certified_record::test_availability_receipt;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use crate::{CertifiedCutInstallError, FinalizedStateStoreError, RawCertifiedCutRecord};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::pos::CutTransitionProof;
use tenrai_traidag::{
    Certificate, CertificateSignature, CutCandidate, CutCommitment, ParentPrecommitReceipt,
    RegistrationQueue, Vote, VoteBody, VotePhase,
};

#[test]
fn historical_conflict_requires_a_verified_certificate_before_halting() {
    let (profile, bundle, nodes) = bundle_and_nodes(RegistrationQueue::default().root());
    let genesis = bundle.descriptor();
    let path = test_directory("historical-conflict-verification");
    let store =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    let canonical = validated_install_tests::validated_height_one_request(&store, profile, &bundle);
    let expected_head = canonical.certified().head();
    store
        .install_validated_cut(
            genesis,
            profile.into(),
            &canonical,
            validated_install_tests::validated_install_limits(),
        )
        .unwrap();

    let candidate = conflicting_candidate(canonical.certified().candidate());
    let invalid = unsigned_record(candidate);
    let invalid_result = store.record_verified_finality_conflict(
        genesis,
        profile.into(),
        &invalid,
        validated_install_tests::validated_install_limits(),
    );
    assert!(
        matches!(
            invalid_result,
            Err(CertifiedCutInstallError::FinalityConflictCertificate(_))
        ),
        "unexpected invalid conflict result: {invalid_result:?}"
    );
    assert_eq!(
        store.finalized_head(genesis, profile.into()).unwrap(),
        expected_head
    );

    let wrong_predecessor = signed_record(wrong_predecessor_candidate(
        canonical.certified().candidate(),
    ));
    assert!(matches!(
        store.record_verified_finality_conflict(
            genesis,
            profile.into(),
            &wrong_predecessor,
            validated_install_tests::validated_install_limits(),
        ),
        Err(CertifiedCutInstallError::FinalityConflictCertificate(_))
    ));
    assert_eq!(
        store.finalized_head(genesis, profile.into()).unwrap(),
        expected_head
    );

    let verified = signed_record(candidate);
    assert!(matches!(
        store.record_verified_finality_conflict(
            genesis,
            profile.into(),
            &verified,
            validated_install_tests::validated_install_limits(),
        ),
        Err(CertifiedCutInstallError::FinalityConflict { height: 1 })
    ));
    assert!(matches!(
        store.finalized_head(genesis, profile.into()),
        Err(FinalizedStateStoreError::FinalityHalted)
    ));

    drop(store);
    let reopened =
        TraiDagStore::open_with_genesis_state(&path, profile.into(), &bundle, &nodes).unwrap();
    assert!(matches!(
        reopened.finalized_head(genesis, profile.into()),
        Err(FinalizedStateStoreError::FinalityHalted)
    ));
    drop(reopened);
    remove_test_directory(path);
}

fn conflicting_candidate(canonical: CutCandidate) -> CutCandidate {
    let commitment = canonical.commitment();
    let availability_receipt = availability_receipt(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.params_hash(),
        commitment.height(),
        commitment.previous_cut_id(),
        commitment.validator_set_id(),
    );
    CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            commitment.previous_cut_id(),
            commitment.execution_id(),
            Hash384([0xa7; 48]),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            ParentPrecommitReceipt::not_sampled().id(),
        ),
        canonical.state(),
    )
    .unwrap()
}

fn wrong_predecessor_candidate(canonical: CutCandidate) -> CutCandidate {
    let commitment = canonical.commitment();
    let previous_cut_id = Hash384([0x5c; 48]);
    let availability_receipt = availability_receipt(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.params_hash(),
        commitment.height(),
        previous_cut_id,
        commitment.validator_set_id(),
    );
    CutCandidate::new(
        CutCommitment::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.height(),
            commitment.pacing_slot(),
            previous_cut_id,
            commitment.execution_id(),
            commitment.registration_root(),
            commitment.post_state_root(),
            commitment.validator_set_id(),
            commitment.params_hash(),
            commitment.transition_id(),
            availability_receipt.outcome().id(),
            availability_receipt.certificate_id(),
            ParentPrecommitReceipt::not_sampled().id(),
        ),
        canonical.state(),
    )
    .unwrap()
}

fn vote_body(candidate: CutCandidate) -> VoteBody {
    let commitment = candidate.commitment();
    VoteBody::new(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.validator_set_id(),
        commitment.height(),
        1,
        VotePhase::Precommit,
        candidate.id(),
    )
}

fn unsigned_record(candidate: CutCandidate) -> RawCertifiedCutRecord {
    let certificate = Certificate::new(
        vote_body(candidate),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [0; 3_309],
        }],
    )
    .unwrap();
    let commitment = candidate.commitment();
    let availability_receipt = availability_receipt(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.params_hash(),
        commitment.height(),
        commitment.previous_cut_id(),
        commitment.validator_set_id(),
    );
    RawCertifiedCutRecord::new(
        candidate,
        certificate,
        availability_receipt,
        CutTransitionProof::ordinary(),
        ParentPrecommitReceipt::not_sampled(),
    )
    .unwrap()
}

fn signed_record(candidate: CutCandidate) -> RawCertifiedCutRecord {
    let signer = MlDsa65KeygenSeed::from_bytes([9; 32]);
    let vote = Vote::sign(
        vote_body(candidate),
        0,
        &signer,
        [91; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let commitment = candidate.commitment();
    let availability_receipt = availability_receipt(
        commitment.chain_id(),
        commitment.protocol_version(),
        commitment.params_hash(),
        commitment.height(),
        commitment.previous_cut_id(),
        commitment.validator_set_id(),
    );
    RawCertifiedCutRecord::new(
        candidate,
        Certificate::from_votes(vec![vote]).unwrap(),
        availability_receipt,
        CutTransitionProof::ordinary(),
        ParentPrecommitReceipt::not_sampled(),
    )
    .unwrap()
}

fn availability_receipt(
    chain_id: Hash384,
    protocol_version: u16,
    params_hash: Hash384,
    target_height: u64,
    predecessor_cut_id: Hash384,
    validator_set_id: Hash384,
) -> tenrai_traidag::AvailabilityReceipt {
    test_availability_receipt(
        chain_id,
        protocol_version,
        params_hash,
        target_height.checked_sub(1).unwrap(),
        predecessor_cut_id,
        validator_set_id,
        target_height,
    )
}
