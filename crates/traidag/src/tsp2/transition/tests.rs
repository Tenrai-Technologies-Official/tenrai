use super::*;
use crate::tsp2::note_opening::{Tsp2NoteBlinding, Tsp2NoteOpening};
use crate::tsp2::private_note_log::Tsp2PrivateNoteLogEntry;
use crate::tsp2::resource::{TSP2_RESOURCE_SCHEDULE_VERSION, Tsp2MassRules};
use crate::{
    AvailabilityQueue, FinalizedHead, StateCommitment, ValueRoot,
    pos::PendingExitQueue,
    tsp2::{
        TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2AdmissionAnchorContext, Tsp2BoundSuiteContext,
        Tsp2NoteNullifier, Tsp2OwnerAuthorizationSecret, Tsp2PrivateNoteLogState,
        Tsp2PublicTransferAnchor, Tsp2PublicTransferOutput, Tsp2PublicTransferStatement,
        Tsp2RecipientRecord, Tsp2StateExtension, Tsp2SuiteBinding, Tsp2SuiteDescriptor,
        Tsp2TransferIntentNonce, tsp2_test_creation_lineage,
    },
};
use rand_core::OsRng;
use tenrai_auth::MlKem768KeyPair;
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

mod historical;
mod resources;
use resources::*;

struct Fixture {
    context: Tsp2AdmissionAnchorContext,
    record: Tsp2StateRecord,
    suite_binding: Tsp2SuiteBinding,
    statement: Tsp2PublicTransferStatement,
    capsules: [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    store: super::super::nullifier_set::Tsp2NullifierSetMemoryNodeStore,
}

impl Fixture {
    fn relation(&self) -> Tsp2TransferRelationContext {
        relation_context(self.statement, self.suite_binding, self.context)
            .expect("fixture statement must bind to its fixture suite and anchor")
    }
}

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn suite() -> Tsp2SuiteDescriptor {
    Tsp2SuiteDescriptor::new(
        1,
        4,
        0x0101,
        0x0102,
        0x0103,
        hash(0x11),
        hash(0x12),
        hash(0x13),
        hash(0x14),
        hash(0x15),
        hash(0x16),
    )
    .unwrap()
}

fn bound_suite(binding: Tsp2SuiteBinding) -> Tsp2BoundSuiteContext {
    binding.bind_descriptor(suite()).unwrap()
}

fn relation_context(
    statement: Tsp2PublicTransferStatement,
    binding: Tsp2SuiteBinding,
    admission_context: Tsp2AdmissionAnchorContext,
) -> Result<Tsp2TransferRelationContext, Tsp2RelationContextError> {
    Tsp2TransferRelationContext::new(statement, bound_suite(binding), admission_context)
}

fn nullifier(marker: u8) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(hash(marker)).unwrap()
}

fn output(note_marker: u8, capsule_marker: u8) -> Tsp2PublicTransferOutput {
    Tsp2PublicTransferOutput::new(hash(note_marker), hash(capsule_marker)).unwrap()
}

fn owner(marker: u8) -> SpendLock {
    SpendLock::for_mldsa65(&[marker; MLDSA65_PUBLIC_KEY_BYTES])
}

fn sealed_output(
    creation_context: super::super::note_opening::Tsp2NoteCommitmentContext,
    note_id: Hash384,
    value_atoms: u128,
    recipient_owner: SpendLock,
    recipient_record: &Tsp2RecipientRecord,
    blinding_marker: u8,
) -> (Tsp2PublicTransferOutput, Tsp2Capsule) {
    let opening = Tsp2NoteOpening::new(
        creation_context,
        note_id,
        value_atoms,
        recipient_record.digest_for_owner(recipient_owner).unwrap(),
        recipient_record.owner_auth_commitment(),
        Tsp2NoteBlinding::for_test([blinding_marker; 32]).unwrap(),
    )
    .unwrap();
    let note_commitment = opening.commitment().unwrap().as_hash384();
    let capsule_context = Tsp2CapsuleContext::new(creation_context, note_commitment).unwrap();
    let capsule = Tsp2Capsule::seal(
        capsule_context,
        &opening,
        recipient_owner,
        recipient_record,
        &mut OsRng,
    )
    .unwrap();
    let output =
        Tsp2PublicTransferOutput::new(note_commitment, capsule.digest(capsule_context).unwrap())
            .unwrap();
    (output, capsule)
}

/// Builds test-only public outputs with real fixed-width capsules.
fn relation_with_capsules(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT],
    output_values: [u128; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
) -> (
    Tsp2TransferRelationContext,
    [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
) {
    let anchor = context.anchor();
    relation_with_capsules_with_window(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        output_values,
        anchor.height().saturating_sub(1),
        anchor.height().saturating_add(1),
    )
}

fn relation_with_capsules_with_window(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT],
    output_values: [u128; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    valid_from_height: u64,
    valid_until_height: u64,
) -> (
    Tsp2TransferRelationContext,
    [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
) {
    relation_with_capsules_with_window_for_schedule(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        output_values,
        valid_from_height,
        valid_until_height,
        schedule_for_transfer_count(1).digest(),
    )
}

#[allow(clippy::too_many_arguments)]
fn relation_with_capsules_with_window_for_schedule(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT],
    output_values: [u128; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    valid_from_height: u64,
    valid_until_height: u64,
    resource_schedule_digest: Hash384,
) -> (
    Tsp2TransferRelationContext,
    [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
) {
    relation_with_capsules_with_window_for_schedule_and_fee(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        output_values,
        valid_from_height,
        valid_until_height,
        resource_schedule_digest,
        100_000,
    )
}

#[allow(clippy::too_many_arguments)]
fn relation_with_capsules_with_window_for_schedule_and_fee(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT],
    output_values: [u128; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
    valid_from_height: u64,
    valid_until_height: u64,
    resource_schedule_digest: Hash384,
    public_fee_atoms: u128,
) -> (
    Tsp2TransferRelationContext,
    [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
) {
    let provisional_statement = statement_for_with_window_for_schedule_and_fee(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        [output(0x70, 0x71), output(0x72, 0x73)],
        valid_from_height,
        valid_until_height,
        resource_schedule_digest,
        public_fee_atoms,
    );
    let provisional_relation =
        relation_context(provisional_statement, suite_binding, context).unwrap();
    let recipient_owner = owner(nonce_marker.wrapping_add(1));
    let recipient_key_pair = MlKem768KeyPair::generate(&mut OsRng);
    let owner_secret =
        Tsp2OwnerAuthorizationSecret::from_bytes([nonce_marker.wrapping_add(2); 32]).unwrap();
    let recipient_record = Tsp2RecipientRecord::new(
        recipient_key_pair.public_key().to_bytes(),
        owner_secret
            .commitment(recipient_owner, recipient_key_pair.public_key().as_bytes())
            .unwrap(),
    )
    .unwrap();
    let creation_context = provisional_relation.note_commitment_context().unwrap();
    let output_contexts = provisional_relation.outputs();
    let (first_output, first_capsule) = sealed_output(
        creation_context,
        output_contexts[0].note_id(),
        output_values[0],
        recipient_owner,
        &recipient_record,
        nonce_marker.wrapping_add(3),
    );
    let (second_output, second_capsule) = sealed_output(
        creation_context,
        output_contexts[1].note_id(),
        output_values[1],
        recipient_owner,
        &recipient_record,
        nonce_marker.wrapping_add(4),
    );
    let statement = statement_for_with_window_for_schedule_and_fee(
        context,
        suite_binding,
        nonce_marker,
        nullifiers,
        [first_output, second_output],
        valid_from_height,
        valid_until_height,
        resource_schedule_digest,
        public_fee_atoms,
    );
    let relation = relation_context(statement, suite_binding, context).unwrap();
    assert_eq!(
        relation.outputs()[0].note_id(),
        output_contexts[0].note_id(),
        "output note IDs must bind the immutable transfer intent, not output bytes"
    );
    assert_eq!(
        relation.outputs()[1].note_id(),
        output_contexts[1].note_id()
    );
    (relation, [first_capsule, second_capsule])
}

fn state(height: u64, rules_hash: Hash384, extension: Tsp2StateExtension) -> StateCommitment {
    StateCommitment::new(
        7,
        height,
        ValueRoot::new(hash(0x21), 22),
        hash(0x23),
        AvailabilityQueue::empty_root(),
        hash(0x24),
        hash(0x25),
        hash(0x26),
        hash(0x27),
        PendingExitQueue::empty().root(),
        hash(0x28),
        hash(0x29),
        hash(0x2a),
        hash(0x2b),
        hash(0x2c),
        hash(0x2d),
        extension.root(),
        rules_hash,
    )
}

fn context_and_record(
    chain_id: Hash384,
    rules_hash: Hash384,
    height: u64,
    cut_id: Hash384,
    extension: Tsp2StateExtension,
    private_note_log_state: Tsp2PrivateNoteLogState,
) -> (Tsp2AdmissionAnchorContext, Tsp2StateRecord) {
    let state = state(height, rules_hash, extension);
    let head = FinalizedHead::test_head(
        chain_id,
        state.protocol_version(),
        state.height(),
        cut_id,
        state.root(),
        hash(0x31),
        state.params_hash(),
    );
    let context = Tsp2AdmissionAnchorContext::from_finalized_state(head, state, extension).unwrap();
    let record =
        Tsp2StateRecord::for_finalized_state(head, &state, extension, private_note_log_state)
            .unwrap();
    (context, record)
}

#[allow(clippy::too_many_arguments)]
fn statement_for_with_window_for_schedule_and_fee(
    context: Tsp2AdmissionAnchorContext,
    suite_binding: Tsp2SuiteBinding,
    nonce_marker: u8,
    nullifiers: [Tsp2NoteNullifier; 2],
    outputs: [Tsp2PublicTransferOutput; 2],
    valid_from_height: u64,
    valid_until_height: u64,
    resource_schedule_digest: Hash384,
    public_fee_atoms: u128,
) -> Tsp2PublicTransferStatement {
    let anchor = Tsp2PublicTransferAnchor::from_admission_context(context);
    Tsp2PublicTransferStatement::new(
        context.chain_id(),
        context.rules_hash(),
        suite_binding,
        resource_schedule_digest,
        context.protocol_version(),
        valid_from_height,
        valid_until_height,
        public_fee_atoms,
        Tsp2TransferIntentNonce::from_bytes([nonce_marker; 32]).unwrap(),
        anchor,
        nullifiers,
        outputs,
    )
    .unwrap()
}

fn fixture() -> Fixture {
    let private_note_log_state = Tsp2PrivateNoteLogState::empty();
    let extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        private_note_log_state.state_commitment(),
        Tsp2NullifierSet::empty().root(),
        crate::tsp2::lane::Tsp2LaneState::empty().root(),
        crate::tsp2::Tsp2RecipientRegistryBundle::empty().root(),
        hash(0x41),
    )
    .unwrap();
    let (context, record) = context_and_record(
        hash(0x42),
        hash(0x43),
        42,
        hash(0x44),
        extension,
        private_note_log_state,
    );
    let suite_binding = Tsp2SuiteBinding::new(suite()).unwrap();
    let (relation, capsules) = relation_with_capsules(
        context,
        suite_binding,
        0x45,
        [nullifier(0x46), nullifier(0x47)],
        [40_000, 51_274],
    );
    Fixture {
        context,
        record,
        suite_binding,
        statement: relation.statement(),
        capsules,
        store: Default::default(),
    }
}

fn batch_limits(max_transfers: u16) -> Tsp2PreparedBatchLimits {
    let retained_capsule_bytes = u64::from(max_transfers)
        * u64::try_from(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT).unwrap()
        * u64::try_from(super::super::capsule::TSP2_CAPSULE_BYTES).unwrap();
    Tsp2PreparedBatchLimits::new(
        max_transfers,
        Tsp2NullifierSetOverlayLimits {
            max_nodes: 8_192,
            max_changes: usize::from(max_transfers) * 2,
        },
        retained_capsule_bytes,
    )
    .unwrap()
}

fn verified_transfer<'a>(
    relation: &'a Tsp2TransferRelationContext,
    capsules: [Tsp2Capsule; TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT],
) -> Tsp2VerifiedTransferWithOutputCapsules<'a> {
    Tsp2VerifiedTransfer::new(VerifiedTsp2Proof::for_tests(relation), relation)
        .unwrap()
        .bind_output_capsules(capsules)
        .unwrap()
}

fn scheduled_usage() -> Tsp2ResourceUsage {
    Tsp2ResourceUsage::new(
        100,
        80,
        40,
        200,
        100,
        u64::try_from(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT).unwrap(),
        u64::try_from(TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT).unwrap(),
        u64::try_from(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT).unwrap()
            * TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE,
    )
}

fn scaled_usage(usage: Tsp2ResourceUsage, factor: u64) -> Tsp2ResourceUsage {
    Tsp2ResourceUsage::new(
        usage.wire_bytes() * factor,
        usage.proof_bytes() * factor,
        usage.verifier_work() * factor,
        usage.scratch_bytes() * factor,
        usage.queue_bytes() * factor,
        usage.note_appends() * factor,
        usage.nullifiers() * factor,
        usage.recovery_bytes() * factor,
    )
}

fn schedule_for_transfer_count(max_transfers: u64) -> Tsp2ResourceSchedule {
    let transfer = scheduled_usage();
    Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        transfer,
        scaled_usage(transfer, max_transfers),
        1,
        Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).unwrap(),
        1,
    )
    .unwrap()
}

mod pool;
mod verification;
