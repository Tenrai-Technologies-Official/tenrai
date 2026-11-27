use super::*;
use crate::{
    AvailabilityQueue, FinalizedHead, StateCommitment, ValueRoot,
    pos::PendingExitQueue,
    tsp2::{
        Tsp2NoteNullifier, Tsp2NullifierSet, Tsp2PrivateNoteLogState, Tsp2StateExtension,
        Tsp2SuiteDescriptor,
        extension::TSP2_STATE_EXTENSION_FORMAT_VERSION,
        resource::{TSP2_RESOURCE_SCHEDULE_VERSION, Tsp2MassRules, Tsp2ResourceUsage},
        statement::{Tsp2PublicTransferAnchor, Tsp2PublicTransferOutput},
        suite_binding::{Tsp2BoundSuiteContext, Tsp2SuiteBinding},
        transfer_identity::Tsp2TransferIntentNonce,
    },
};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn schedule() -> Tsp2ResourceSchedule {
    let limits = Tsp2ResourceUsage::new(1, 1, 1, 1, 1, 1, 1, 1);
    Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        limits,
        limits,
        2,
        Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).unwrap(),
        1,
    )
    .unwrap()
}

fn fixture(
    marker: u8,
) -> (
    Tsp2TransferRelationContext,
    Tsp2StateRecord,
    Tsp2ResourceSchedule,
) {
    let private_note_log_state = Tsp2PrivateNoteLogState::empty();
    let extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        private_note_log_state.state_commitment(),
        Tsp2NullifierSet::empty().root(),
        crate::tsp2::lane::Tsp2LaneState::empty().root(),
        crate::tsp2::Tsp2RecipientRegistryBundle::empty().root(),
        hash(marker.wrapping_add(1)),
    )
    .unwrap();
    let height = 41;
    let state = StateCommitment::new(
        7,
        height,
        ValueRoot::new(hash(marker.wrapping_add(2)), 42),
        hash(marker.wrapping_add(3)),
        AvailabilityQueue::empty_root(),
        hash(marker.wrapping_add(4)),
        hash(marker.wrapping_add(5)),
        hash(marker.wrapping_add(6)),
        hash(marker.wrapping_add(7)),
        PendingExitQueue::empty().root(),
        hash(marker.wrapping_add(8)),
        hash(marker.wrapping_add(9)),
        hash(marker.wrapping_add(10)),
        hash(marker.wrapping_add(11)),
        hash(marker.wrapping_add(12)),
        hash(marker.wrapping_add(13)),
        extension.root(),
        hash(marker.wrapping_add(14)),
    );
    let head = FinalizedHead::test_head(
        hash(marker.wrapping_add(15)),
        state.protocol_version(),
        state.height(),
        hash(marker.wrapping_add(16)),
        state.root(),
        hash(marker.wrapping_add(17)),
        state.params_hash(),
    );
    let admission =
        super::super::admission_anchor::Tsp2AdmissionAnchorContext::from_finalized_state(
            head, state, extension,
        )
        .unwrap();
    let predecessor =
        Tsp2StateRecord::for_finalized_state(head, &state, extension, private_note_log_state)
            .unwrap();
    let suite = Tsp2SuiteDescriptor::new(
        1,
        4,
        0x0101,
        0x0102,
        0x0103,
        hash(marker.wrapping_add(18)),
        hash(marker.wrapping_add(19)),
        hash(marker.wrapping_add(20)),
        hash(marker.wrapping_add(21)),
        hash(marker.wrapping_add(22)),
        hash(marker.wrapping_add(23)),
    )
    .unwrap();
    let binding = Tsp2SuiteBinding::new(suite).unwrap();
    let schedule = schedule();
    let statement = super::super::statement::Tsp2PublicTransferStatement::new(
        admission.chain_id(),
        admission.rules_hash(),
        binding,
        schedule.digest(),
        admission.protocol_version(),
        height - 1,
        height + 1,
        9_000,
        Tsp2TransferIntentNonce::from_bytes([marker.wrapping_add(24); 32]).unwrap(),
        Tsp2PublicTransferAnchor::from_admission_context(admission),
        [
            Tsp2NoteNullifier::from_hash384(hash(marker.wrapping_add(25))).unwrap(),
            Tsp2NoteNullifier::from_hash384(hash(marker.wrapping_add(26))).unwrap(),
        ],
        [
            Tsp2PublicTransferOutput::new(
                hash(marker.wrapping_add(27)),
                hash(marker.wrapping_add(28)),
            )
            .unwrap(),
            Tsp2PublicTransferOutput::new(
                hash(marker.wrapping_add(29)),
                hash(marker.wrapping_add(30)),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let relation = Tsp2TransferRelationContext::new(
        statement,
        Tsp2BoundSuiteContext::new(binding, suite).unwrap(),
        admission,
    )
    .unwrap();
    (relation, predecessor, schedule)
}

#[test]
fn instance_binds_the_exact_authenticated_relation_schedule_and_predecessor() {
    let (relation, predecessor, schedule) = fixture(0x11);
    let expected_statement_digest = relation.statement_digest();
    let instance = Tsp2VerifierInstance::new(relation, predecessor, schedule).unwrap();

    assert_eq!(instance.statement_digest(), expected_statement_digest);
    assert_eq!(instance.schedule.digest(), schedule.digest());
    assert_eq!(
        instance.relation.statement().resource_schedule_digest(),
        schedule.digest()
    );
}

#[test]
fn instance_rejects_a_schedule_or_predecessor_from_another_relation() {
    let (relation, _predecessor, schedule) = fixture(0x11);
    let (_other_relation, other_predecessor, _other_schedule) = fixture(0x51);
    assert!(matches!(
        Tsp2VerifierInstance::new(relation, other_predecessor, schedule),
        Err(Tsp2VerifierInstanceError::Relation(_))
    ));

    let (relation, predecessor, _schedule) = fixture(0x11);
    let mismatched_schedule = Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        Tsp2ResourceUsage::new(1, 1, 1, 1, 1, 1, 1, 1),
        Tsp2ResourceUsage::new(1, 1, 1, 1, 1, 1, 1, 1),
        3,
        Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).unwrap(),
        1,
    )
    .unwrap();
    assert!(matches!(
        Tsp2VerifierInstance::new(relation, predecessor, mismatched_schedule),
        Err(Tsp2VerifierInstanceError::ResourceScheduleBindingMismatch)
    ));
}
