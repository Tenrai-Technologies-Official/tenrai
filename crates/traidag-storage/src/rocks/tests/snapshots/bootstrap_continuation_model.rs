use super::{
    BootstrapContinuationClosure, BootstrapContinuationModel, BootstrapContinuationModelError,
    BootstrapRetainedWork,
    epoch_snapshot_tests::{hash, profile, record_with_state_and_parent_precommit_receipt, state},
};
use crate::{AvailableWorkRecord, RetainedWork};
use std::collections::BTreeMap;
use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::{
    AVAILABILITY_QUEUE_ENTRY_BYTES, AvailabilityQueueEntry, BootstrapContinuation,
    BootstrapContinuationLimits, BootstrapContinuationRecord, BootstrapContinuationRecordKind,
    Certificate, CertificateSignature, GenesisDescriptor, ParentPrecommitReceipt, ParentSet,
    QUEUE_ENTRY_BYTES, QueueEntry, SettlementLimits, SettlementState, SnapshotStateNodeLimits,
    VoteBody, VotePhase, WorkBody, WorkHeader,
};

const ML_DSA65_SIGNATURE_BYTES: usize = 3_309;

fn limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(8, 48, 128, 1_024).unwrap()
}

fn state_node(key: Vec<u8>, value: Vec<u8>) -> BootstrapContinuation {
    BootstrapContinuation::new(
        vec![BootstrapContinuationRecord::new(
            BootstrapContinuationRecordKind::StateNode,
            key,
            value,
        )],
        limits(),
    )
    .unwrap()
}

fn raw_work() -> (tenrai_traidag::ConsensusProfile, WorkHeader, WorkBody) {
    let profile = profile();
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        rules.chain_id(),
        Hash384([88; 48]),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([77; 40]).unwrap(),
        [76; 32],
        [75; 32],
    )
    .unwrap();
    (profile, header, body)
}

fn registration_entry(
    profile: tenrai_traidag::ConsensusProfile,
    header: &WorkHeader,
    anchor_height: u64,
    registration_height: u64,
) -> QueueEntry {
    let mut bytes = [0; QUEUE_ENTRY_BYTES];
    bytes[0..48].copy_from_slice(header.block_id().as_bytes());
    bytes[48..96].copy_from_slice(header.work_ref().as_bytes());
    bytes[96..104].copy_from_slice(&anchor_height.to_be_bytes());
    bytes[104..152].copy_from_slice(profile.admission().profile_id().as_bytes());
    bytes[152..160].copy_from_slice(&u64::from(header.payload_length()).to_be_bytes());
    bytes[160..168].copy_from_slice(&header.payload_mass().to_be_bytes());
    bytes[168..172].copy_from_slice(&0_u32.to_be_bytes());
    bytes[172..180].copy_from_slice(&registration_height.to_be_bytes());
    QueueEntry::from_bytes(&bytes).unwrap()
}

fn availability_entry(
    profile: tenrai_traidag::ConsensusProfile,
    header: &WorkHeader,
    anchor_height: u64,
    available_at_height: u64,
) -> AvailabilityQueueEntry {
    let mut bytes = [0; AVAILABILITY_QUEUE_ENTRY_BYTES];
    bytes[0..48].copy_from_slice(header.block_id().as_bytes());
    bytes[48..96].copy_from_slice(header.work_ref().as_bytes());
    bytes[96..104].copy_from_slice(&anchor_height.to_be_bytes());
    bytes[104..152].copy_from_slice(profile.admission().profile_id().as_bytes());
    bytes[152..160].copy_from_slice(&0_u64.to_be_bytes());
    bytes[160..168].copy_from_slice(&u64::from(header.payload_length()).to_be_bytes());
    bytes[168..176].copy_from_slice(&header.payload_mass().to_be_bytes());
    bytes[176..180].copy_from_slice(&0_u32.to_be_bytes());
    bytes[180..188].copy_from_slice(&available_at_height.to_be_bytes());
    AvailabilityQueueEntry::from_bytes(&bytes).unwrap()
}

#[test]
fn typed_continuation_requires_fixed_keys_and_exact_closure() {
    let node = Hash384([7; 48]);
    let continuation = state_node(node.as_bytes().to_vec(), vec![1, 2, 3]);
    let model = BootstrapContinuationModel::parse(
        &continuation,
        profile().into(),
        SnapshotStateNodeLimits::new(1, 3).unwrap(),
    )
    .unwrap();

    let mut closure = BootstrapContinuationClosure::default();
    closure.include_state_node(node);
    assert!(model.require_exact_closure(&closure).is_ok());

    closure.include_state_node(Hash384([8; 48]));
    assert!(matches!(
        model.require_exact_closure(&closure),
        Err(BootstrapContinuationModelError::ClosureMismatch {
            kind: BootstrapContinuationRecordKind::StateNode,
        })
    ));
}

/// A stake checkpoint's settlement record is kept only under its own commitment, and only when
/// the derived closure names it.
#[test]
fn a_settlement_record_is_kept_under_its_own_commitment() {
    let profile = profile();
    let record = SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 0)
        .unwrap()
        .record();
    let continuation = |key: Hash384| {
        BootstrapContinuation::new(
            vec![BootstrapContinuationRecord::new(
                BootstrapContinuationRecordKind::SettlementState,
                key.as_bytes().to_vec(),
                record.to_bytes().to_vec(),
            )],
            BootstrapContinuationLimits::new(8, 48, 512, 4_096).unwrap(),
        )
        .unwrap()
    };
    let nodes = SnapshotStateNodeLimits::new(1, 3).unwrap();
    let model = BootstrapContinuationModel::parse(
        &continuation(record.commitment()),
        profile.into(),
        nodes,
    )
    .unwrap();
    assert_eq!(
        model.settlement_states().get(&record.commitment()),
        Some(&record)
    );

    let mut closure = BootstrapContinuationClosure::default();
    assert!(matches!(
        model.require_exact_closure(&closure),
        Err(BootstrapContinuationModelError::ClosureMismatch {
            kind: BootstrapContinuationRecordKind::SettlementState,
        })
    ));
    closure.include_settlement_state(record.commitment());
    assert!(model.require_exact_closure(&closure).is_ok());

    assert!(matches!(
        BootstrapContinuationModel::parse(&continuation(Hash384([3; 48])), profile.into(), nodes),
        Err(BootstrapContinuationModelError::SettlementKeyMismatch)
    ));
}

#[test]
fn typed_continuation_rejects_invalid_node_keys_and_local_overflow() {
    let invalid_key = state_node(vec![1; 47], vec![1]);
    assert!(matches!(
        BootstrapContinuationModel::parse(
            &invalid_key,
            profile().into(),
            SnapshotStateNodeLimits::new(1, 1).unwrap(),
        ),
        Err(BootstrapContinuationModelError::KeyLength {
            kind: BootstrapContinuationRecordKind::StateNode,
            actual: 47,
        })
    ));

    let oversized = state_node(vec![2; 48], vec![1, 2]);
    assert!(matches!(
        BootstrapContinuationModel::parse(
            &oversized,
            profile().into(),
            SnapshotStateNodeLimits::new(1, 1).unwrap(),
        ),
        Err(BootstrapContinuationModelError::StateNodeBytes)
    ));
}

#[test]
fn typed_continuation_keeps_the_parent_precommits_of_a_cut() {
    let profile = profile();
    let state = state(profile, 1, 31);
    let genesis = GenesisDescriptor::new(profile, hash(32), state.root(), hash(33)).unwrap();
    let receipt = ParentPrecommitReceipt::sampled(
        Certificate::new(
            VoteBody::new(hash(34), 1, hash(35), 0, 0, VotePhase::Precommit, hash(36)),
            vec![CertificateSignature {
                signer_index: 0,
                signature: [37; ML_DSA65_SIGNATURE_BYTES],
            }],
        )
        .unwrap(),
        1,
    )
    .unwrap();
    let record = record_with_state_and_parent_precommit_receipt(
        genesis,
        state,
        38,
        hash(39),
        receipt.clone(),
    );
    let scratch = std::sync::Arc::new(
        crate::bootstrap_package::spool::Scratch::new(&std::env::temp_dir()).unwrap(),
    );
    let offset = scratch.append(&record.encode()).unwrap();
    let cut = BootstrapContinuationRecord::new(
        BootstrapContinuationRecordKind::CertifiedCut,
        record.cut_id().as_bytes().to_vec(),
        record.encode(),
    );
    for entry in [cut.clone(), cut.store_cut(scratch, offset).unwrap()] {
        let continuation = BootstrapContinuation::new(
            vec![entry],
            BootstrapContinuationLimits::new(1, 48, 64 * 1024, 128 * 1024).unwrap(),
        )
        .unwrap();

        let model = BootstrapContinuationModel::parse(
            &continuation,
            profile.into(),
            SnapshotStateNodeLimits::new(1, 1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            model.certified_cuts()[&record.cut_id()]
                .decode(profile.into())
                .unwrap()
                .parent_precommit_receipt(),
            &receipt
        );
    }
}

#[test]
fn live_registration_requires_the_exact_retained_payload() {
    let (profile, header, body) = raw_work();
    let entry = registration_entry(profile, &header, 7, 9);
    let retained = RetainedWork::new(&header, &body, 9, profile.into()).unwrap();
    let retained = BootstrapRetainedWork::from_retained_work(&retained, profile.into()).unwrap();
    let block_id = header.block_id();
    let model = BootstrapContinuationModel::test_with_live_work(
        BTreeMap::from([(block_id, retained.clone())]),
        BTreeMap::new(),
    );
    assert!(model.require_live_work_artifacts(&[entry], &[]).is_ok());

    let missing = BootstrapContinuationModel::test_with_live_work(BTreeMap::new(), BTreeMap::new());
    assert!(matches!(
        missing.require_live_work_artifacts(&[entry], &[]),
        Err(BootstrapContinuationModelError::LiveRetainedWorkMissing { block_id: actual })
            if actual == block_id
    ));

    let mut encoded = entry.encode();
    encoded[167] ^= 1;
    let mismatched = QueueEntry::from_bytes(&encoded).unwrap();
    assert!(matches!(
        model.require_live_work_artifacts(&[mismatched], &[]),
        Err(BootstrapContinuationModelError::LiveRetainedWorkMismatch { block_id: actual })
            if actual == block_id
    ));
}

#[test]
fn live_availability_requires_its_payload_and_never_overlaps_registration() {
    let (profile, header, body) = raw_work();
    let entry = availability_entry(profile, &header, 7, 9);
    let block_id = header.block_id();
    let work =
        AvailableWorkRecord::new(entry, header.clone(), body.clone(), profile.into()).unwrap();
    let model = BootstrapContinuationModel::test_with_live_work(
        BTreeMap::new(),
        BTreeMap::from([(block_id, work)]),
    );
    assert!(model.require_live_work_artifacts(&[], &[entry]).is_ok());

    let missing = BootstrapContinuationModel::test_with_live_work(BTreeMap::new(), BTreeMap::new());
    assert!(matches!(
        missing.require_live_work_artifacts(&[], &[entry]),
        Err(BootstrapContinuationModelError::LiveAvailableWorkMissing { block_id: actual })
            if actual == block_id
    ));

    let mut encoded = entry.encode();
    encoded[159] = 1;
    let mismatched = AvailabilityQueueEntry::from_bytes(&encoded).unwrap();
    assert!(matches!(
        model.require_live_work_artifacts(&[], &[mismatched]),
        Err(BootstrapContinuationModelError::LiveAvailableWorkMismatch { block_id: actual })
            if actual == block_id
    ));

    let retained = RetainedWork::new(&header, &body, 9, profile.into()).unwrap();
    let retained = BootstrapRetainedWork::from_retained_work(&retained, profile.into()).unwrap();
    let overlap = BootstrapContinuationModel::test_with_live_work(
        BTreeMap::from([(block_id, retained)]),
        model.available_work().clone(),
    );
    let registration = registration_entry(profile, &header, 7, 9);
    assert!(matches!(
        overlap.require_live_work_artifacts(&[registration], &[entry]),
        Err(BootstrapContinuationModelError::LiveWorkQueueOverlap { block_id: actual })
            if actual == block_id
    ));
}
