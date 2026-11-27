use super::*;
use crate::{
    ActiveCommittee, ActiveValidator, Certificate, CommitteeLimits, CutCandidate, CutCommitment,
    ExecutionIdentity, ExecutionRules, ExecutionRulesError, FeeRules, FinalizedHead, LedgerRules,
    StateCommitment, TenQProfile, TransactionLimits, TransactionMassRules, ValueRoot, Vote,
    VoteBody, VotePhase, WORK_HEADER_VERSION, WorkBodyLimits, WorkMassRules,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};

const VERSION: u16 = WORK_HEADER_VERSION;

fn target(marker: u8) -> Target {
    Target::from_be_bytes([marker; 32]).unwrap()
}

fn descriptor(
    cut_id: Hash384,
    height: u64,
    window: u64,
    target_marker: u8,
) -> FinalizedAnchorDescriptor {
    FinalizedAnchorDescriptor::new(
        cut_id,
        height,
        cut_id,
        target(target_marker),
        1,
        window,
        Hash384([target_marker.wrapping_add(1); 48]),
        Hash384([target_marker.wrapping_add(2); 48]),
        Hash384([target_marker.wrapping_add(3); 48]),
    )
    .unwrap()
}

fn certified_cut(chain_marker: u8, marker: u8) -> CertifiedCut {
    let key = MlDsa65KeygenSeed::from_bytes([marker; 32]);
    let chain_id = Hash384([chain_marker; 48]);
    let committee = ActiveCommittee::new(
        chain_id,
        VERSION,
        1,
        vec![ActiveValidator {
            validator_id: Hash384([marker.wrapping_add(2); 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(marker),
            weight: 1,
        }],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let previous = FinalizedHead::test_head(
        chain_id,
        VERSION,
        0,
        Hash384([marker.wrapping_add(3); 48]),
        Hash384([marker.wrapping_add(4); 48]),
        committee.validator_set_id(),
        Hash384([marker.wrapping_add(5); 48]),
    );
    let state = StateCommitment::new(
        VERSION,
        1,
        ValueRoot::new(Hash384([marker.wrapping_add(6); 48]), 7),
        Hash384([marker.wrapping_add(7); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(8); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(17); 48]),
        Hash384([marker.wrapping_add(10); 48]),
        PendingExitQueue::empty().root(),
        Hash384([marker.wrapping_add(11); 48]),
        Hash384([marker.wrapping_add(12); 48]),
        Hash384([marker.wrapping_add(13); 48]),
        Hash384([marker.wrapping_add(18); 48]),
        Hash384([marker.wrapping_add(14); 48]),
        Hash384([marker.wrapping_add(15); 48]),
        Hash384([marker.wrapping_add(16); 48]),
        previous.params_hash(),
    );
    let candidate = CutCandidate::new(
        CutCommitment::new(
            chain_id,
            VERSION,
            1,
            previous.pacing_slot() + 1,
            previous.cut_id(),
            Hash384([marker.wrapping_add(17); 48]),
            Hash384([marker.wrapping_add(18); 48]),
            state.root(),
            committee.validator_set_id(),
            previous.params_hash(),
            Hash384([marker.wrapping_add(19); 48]),
            Hash384([marker.wrapping_add(20); 48]),
            Hash384([marker.wrapping_add(21); 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap();
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        &key,
        [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    CertifiedCut::verify(
        candidate,
        Certificate::from_votes(vec![vote]).unwrap(),
        previous,
        previous.rules(),
        &committee,
    )
    .unwrap()
}

fn rules(chain_id: Hash384, work_profile_id: Hash384) -> ExecutionRules {
    let ledger = LedgerRules::new(
        TransactionLimits {
            max_wire_bytes: 20_000,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    ExecutionRules::new(
        ExecutionIdentity::new(
            crate::Network::Development,
            chain_id,
            VERSION,
            TenQProfile::Test,
            work_profile_id,
        ),
        ledger,
        WorkBodyLimits {
            max_body_bytes: 40_000,
            max_transactions: 8,
            max_authorizations: 80,
            max_transparent_payload_bytes: 8_192,
            transaction_limits: ledger.transaction_limits(),
        },
        WorkMassRules {
            base_body_mass: 1,
            parent_mass: 2,
            max_payload_mass: 100_000,
            transaction: ledger.mass_rules(),
        },
    )
    .unwrap()
}

#[test]
fn installation_binds_the_certified_head_and_is_exactly_idempotent() {
    let certified = certified_cut(1, 1);
    let head = certified.head();
    let original = descriptor(head.cut_id(), head.height(), 96, 2);
    let mut index = FinalizedAnchorIndex::new(head.chain_id()).unwrap();

    assert_eq!(
        index.install(&certified, original),
        Ok(AnchorInstall::Installed)
    );
    assert_eq!(
        index.install(&certified, original),
        Ok(AnchorInstall::AlreadyInstalled)
    );
    assert_eq!(index.len(), 1);

    let changed_target = descriptor(head.cut_id(), head.height(), 96, 3);
    assert_eq!(
        index.install(&certified, changed_target),
        Err(AnchorIndexError::ConflictingDescriptor)
    );

    let other_certified = certified_cut(1, 20);
    let other_head = other_certified.head();
    let same_height_other_cut = descriptor(other_head.cut_id(), other_head.height(), 96, 2);
    assert_eq!(
        index.install(&other_certified, same_height_other_cut),
        Err(AnchorIndexError::ConflictingDescriptor)
    );

    let other_chain = certified_cut(2, 20);
    let other_chain_head = other_chain.head();
    let other_chain_descriptor =
        descriptor(other_chain_head.cut_id(), other_chain_head.height(), 96, 2);
    assert_eq!(
        index.install(&other_chain, other_chain_descriptor),
        Err(AnchorIndexError::ChainIdMismatch)
    );

    let wrong_id = descriptor(Hash384([9; 48]), head.height(), 96, 2);
    assert_eq!(
        index.install(&certified, wrong_id),
        Err(AnchorIndexError::CutIdMismatch)
    );
    let wrong_height = descriptor(head.cut_id(), head.height() + 1, 96, 2);
    assert_eq!(
        index.install(&certified, wrong_height),
        Err(AnchorIndexError::HeightMismatch)
    );
}

#[test]
fn resolution_accepts_only_the_closed_registration_window() {
    let certified = certified_cut(1, 1);
    let head = certified.head();
    let original = descriptor(head.cut_id(), head.height(), 3, 2);
    let mut index = FinalizedAnchorIndex::new(head.chain_id()).unwrap();
    index.install(&certified, original).unwrap();

    assert_eq!(
        index.resolve(original.work_ref(), head.height()),
        Err(AnchorIndexError::RegistrationOutsideWindow)
    );
    let first = index
        .resolve(original.work_ref(), head.height() + 1)
        .unwrap();
    assert_eq!(first.work_ref(), original.work_ref());
    assert_eq!(first.chain_id(), head.chain_id());
    assert_eq!(first.finalized_height(), head.height());
    assert_eq!(first.daa_target(), original.daa_target());
    assert_eq!(
        first.registration_profile_id(),
        original.registration_profile_id()
    );
    assert_eq!(
        index.resolve(original.work_ref(), head.height() + 3),
        Ok(ResolvedWorkAnchor {
            chain_id: head.chain_id(),
            descriptor: original
        })
    );
    assert_eq!(
        index.resolve(original.work_ref(), head.height() + 4),
        Err(AnchorIndexError::RegistrationOutsideWindow)
    );
    assert_eq!(
        index.resolve(Hash384([99; 48]), head.height() + 1),
        Err(AnchorIndexError::UnknownWorkReference)
    );
}

#[test]
fn execution_rules_accept_only_a_matching_resolved_anchor() {
    let certified = certified_cut(1, 1);
    let head = certified.head();
    let descriptor = descriptor(head.cut_id(), head.height(), 3, 2);
    let mut index = FinalizedAnchorIndex::new(head.chain_id()).unwrap();
    index.install(&certified, descriptor).unwrap();
    let resolved = index
        .resolve(descriptor.work_ref(), head.height() + 1)
        .unwrap();

    let matching = rules(head.chain_id(), descriptor.work_profile_id());
    assert_eq!(
        matching.tenq_anchor(resolved).unwrap().target(),
        descriptor.daa_target()
    );
    assert_eq!(
        rules(Hash384([99; 48]), descriptor.work_profile_id()).tenq_anchor(resolved),
        Err(ExecutionRulesError::WorkAnchorChain)
    );
    assert_eq!(
        rules(head.chain_id(), Hash384([98; 48])).tenq_anchor(resolved),
        Err(ExecutionRulesError::WorkAnchorProfile)
    );
}

#[test]
fn resolution_rejects_an_unrepresentable_registration_window() {
    let overflow = descriptor(Hash384([1; 48]), u64::MAX - 1, 2, 2);
    let index = FinalizedAnchorIndex::new(Hash384([2; 48])).unwrap();
    assert_eq!(
        index.resolve_descriptor(overflow, u64::MAX),
        Err(AnchorIndexError::RegistrationWindowOverflow)
    );
}

#[test]
fn index_requires_a_chain_identity() {
    assert_eq!(
        FinalizedAnchorIndex::new(Hash384::ZERO),
        Err(AnchorIndexError::ZeroChainId)
    );
}

#[test]
fn pruning_keeps_the_inclusive_window_end_and_removes_the_next_successor() {
    let chain_id = Hash384([1; 48]);
    let first = descriptor(Hash384([2; 48]), 10, 3, 2);
    let later = descriptor(Hash384([3; 48]), 20, 3, 3);
    let mut index = FinalizedAnchorIndex::new(chain_id).unwrap();
    index
        .install_descriptor(first.cut_id(), first.finalized_height(), first)
        .unwrap();
    index
        .install_descriptor(later.cut_id(), later.finalized_height(), later)
        .unwrap();

    assert_eq!(index.prune_closed_windows(13), 0);
    assert!(index.resolve(first.work_ref(), 13).is_ok());
    assert_eq!(index.len(), 2);

    assert_eq!(index.prune_closed_windows(14), 1);
    assert_eq!(
        index.resolve(first.work_ref(), 14),
        Err(AnchorIndexError::UnknownWorkReference)
    );
    assert!(index.resolve(later.work_ref(), 21).is_ok());
    assert_eq!(index.prune_closed_windows(14), 0);
}

#[test]
fn pruning_scans_each_descriptor_when_windows_have_different_lengths() {
    let chain_id = Hash384([1; 48]);
    let long_window = descriptor(Hash384([2; 48]), 10, 100, 2);
    let short_window = descriptor(Hash384([3; 48]), 20, 1, 3);
    let mut index = FinalizedAnchorIndex::new(chain_id).unwrap();
    index
        .install_descriptor(
            long_window.cut_id(),
            long_window.finalized_height(),
            long_window,
        )
        .unwrap();
    index
        .install_descriptor(
            short_window.cut_id(),
            short_window.finalized_height(),
            short_window,
        )
        .unwrap();

    assert_eq!(index.prune_closed_windows(22), 1);
    assert!(index.resolve(long_window.work_ref(), 22).is_ok());
    assert_eq!(
        index.resolve(short_window.work_ref(), 22),
        Err(AnchorIndexError::UnknownWorkReference)
    );
}

#[test]
fn pruning_keeps_a_closed_anchor_referenced_by_queued_work() {
    let chain_id = Hash384([1; 48]);
    let descriptor = descriptor(Hash384([2; 48]), 10, 1, 2);
    let mut index = FinalizedAnchorIndex::new(chain_id).unwrap();
    index
        .install_descriptor(
            descriptor.cut_id(),
            descriptor.finalized_height(),
            descriptor,
        )
        .unwrap();

    let protected = BTreeSet::from([descriptor.work_ref()]);
    assert_eq!(index.prune_closed_windows_except(12, &protected), 0);
    assert!(index.resolve(descriptor.work_ref(), 11).is_ok());

    assert_eq!(index.prune_closed_windows_except(12, &BTreeSet::new()), 1);
}

#[test]
fn pruning_retains_an_anchor_with_an_unrepresentable_window_end() {
    let chain_id = Hash384([1; 48]);
    let overflowing = descriptor(Hash384([2; 48]), u64::MAX - 1, 2, 2);
    let mut index = FinalizedAnchorIndex::new(chain_id).unwrap();
    index
        .install_descriptor(
            overflowing.cut_id(),
            overflowing.finalized_height(),
            overflowing,
        )
        .unwrap();

    assert_eq!(index.prune_closed_windows(u64::MAX), 0);
    assert_eq!(index.len(), 1);
}
