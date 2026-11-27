use super::*;
use crate::tsp2::{
    Tsp2NoteNullifier, Tsp2PrivateNoteLogEntryBytes, Tsp2RecipientRecord,
    Tsp2RecipientRegistryBundleState,
    capsule::{Tsp2Capsule, Tsp2CapsuleConstructionWitness, Tsp2CapsuleContext},
    lane::Tsp2LaneState,
    note_opening::Tsp2NoteOpening,
    note_opening::{Tsp2NoteBlinding, Tsp2NoteCommitmentContext},
    note_tree::Tsp2NoteTree,
    private_note_log::Tsp2PrivateNoteLogEntry,
    recipient_record_log::Tsp2RecipientRecordLogMembershipWitness,
    resource::{
        TSP2_RESOURCE_SCHEDULE_VERSION, Tsp2MassRules, Tsp2ResourceSchedule, Tsp2ResourceUsage,
    },
};
use crate::{
    AvailabilityQueue, FinalizedHead, StateCommitment, ValueRoot,
    pos::PendingExitQueue,
    tsp2::{
        TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2AdmissionAnchorContext, Tsp2BoundSuiteContext,
        Tsp2NullifierSet, Tsp2OwnerAuthorizationCommitment, Tsp2OwnerAuthorizationSecret,
        Tsp2PrivateNoteLogState, Tsp2PublicTransferAnchor, Tsp2PublicTransferOutput,
        Tsp2RecipientRegistryBundle, Tsp2RecipientRegistryMemoryNodeStore, Tsp2StateExtension,
        Tsp2SuiteBinding, Tsp2SuiteDescriptor, Tsp2TransferIntentNonce, tsp2_note_id,
    },
};
use rand_core::{CryptoRng, OsRng, RngCore};
use tenrai_auth::{ML_KEM768_PUBLIC_KEY_BYTES, MlKem768KeyPair};
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

mod recovery;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn resource_schedule() -> Tsp2ResourceSchedule {
    resource_schedule_with_minimum_note_value(2)
}

fn resource_schedule_with_minimum_note_value(
    minimum_note_value_atoms: u128,
) -> Tsp2ResourceSchedule {
    let limits = Tsp2ResourceUsage::new(1, 1, 1, 1, 1, 1, 1, 1);
    Tsp2ResourceSchedule::new(
        TSP2_RESOURCE_SCHEDULE_VERSION,
        limits,
        limits,
        minimum_note_value_atoms,
        Tsp2MassRules::new(1, 1, 1, 1, 1, 1, 1, 1).unwrap(),
        1,
    )
    .unwrap()
}

fn resource_schedule_digest() -> Hash384 {
    resource_schedule().digest()
}

fn owner(marker: u8) -> SpendLock {
    SpendLock::for_mldsa65(&[marker; MLDSA65_PUBLIC_KEY_BYTES])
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

fn context() -> Tsp2AdmissionAnchorContext {
    context_with_registry_bundle_root(Tsp2RecipientRegistryBundleState::empty().root(), 41)
}

fn context_with_registry_bundle_root(
    registry_bundle_root: Hash384,
    height: u64,
) -> Tsp2AdmissionAnchorContext {
    let private_note_log_state = Tsp2PrivateNoteLogState::empty();
    let extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        private_note_log_state.state_commitment(),
        Tsp2NullifierSet::empty().root(),
        crate::tsp2::lane::Tsp2LaneState::empty().root(),
        registry_bundle_root,
        hash(0x22),
    )
    .unwrap();
    let state = StateCommitment::new(
        7,
        height,
        ValueRoot::new(hash(0x23), 42),
        hash(0x24),
        AvailabilityQueue::empty_root(),
        hash(0x25),
        hash(0x26),
        hash(0x27),
        hash(0x28),
        PendingExitQueue::empty().root(),
        hash(0x29),
        hash(0x2a),
        hash(0x2b),
        hash(0x2c),
        hash(0x2d),
        hash(0x2e),
        extension.root(),
        hash(0x30),
    );
    let head = FinalizedHead::test_head(
        hash(0x31),
        state.protocol_version(),
        state.height(),
        hash(0x32),
        state.root(),
        hash(0x33),
        state.params_hash(),
    );
    Tsp2AdmissionAnchorContext::from_finalized_state(head, state, extension).unwrap()
}

fn statement(
    context: Tsp2AdmissionAnchorContext,
    outputs: [Tsp2PublicTransferOutput; 2],
    nonce_marker: u8,
) -> Tsp2PublicTransferStatement {
    let binding = suite_binding();
    Tsp2PublicTransferStatement::new(
        context.chain_id(),
        context.rules_hash(),
        binding,
        resource_schedule_digest(),
        context.protocol_version(),
        40,
        42,
        9_000,
        Tsp2TransferIntentNonce::from_bytes([nonce_marker; 32]).unwrap(),
        Tsp2PublicTransferAnchor::from_admission_context(context),
        [
            crate::tsp2::Tsp2NoteNullifier::from_hash384(hash(0x42)).unwrap(),
            crate::tsp2::Tsp2NoteNullifier::from_hash384(hash(0x43)).unwrap(),
        ],
        outputs,
    )
    .unwrap()
}

fn suite_binding() -> Tsp2SuiteBinding {
    Tsp2SuiteBinding::new(suite()).unwrap()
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

fn output(note: u8, capsule: u8) -> Tsp2PublicTransferOutput {
    Tsp2PublicTransferOutput::new(hash(note), hash(capsule)).unwrap()
}

struct SourceMaterial {
    leaf_index: u64,
    entry: Tsp2PrivateNoteLogEntryBytes,
    capsule: Tsp2Capsule,
    nullifier: Tsp2NoteNullifier,
    /// The capsule's plaintext, as the owner's wallet decrypts it.
    opening: [u8; crate::tsp2::note_opening::TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES],
}

struct SourceFixture {
    relation: Tsp2TransferRelationContext,
    predecessor: Tsp2StateRecord,
    history: Tsp2NoteTree,
    recipient_owner: SpendLock,
    recipient_record: Tsp2RecipientRecord,
    recipient_key_pair: MlKem768KeyPair,
    recipient_registry_state: Tsp2RecipientRegistryBundleState,
    recipient_memberships: [Tsp2RecipientRecordLogMembershipWitness; 2],
    sources: [SourceMaterial; 2],
    head: FinalizedHead,
    state: StateCommitment,
    owner_secret_bytes: [u8; 32],
    lane: Tsp2LaneState,
    registry_store: Tsp2RecipientRegistryMemoryNodeStore,
}

/// The account that owns the source notes: its registry lock, ML-KEM key and owner secret.
struct SenderMaterial {
    owner: SpendLock,
    key_pair: MlKem768KeyPair,
    owner_secret: [u8; 32],
}

impl SourceFixture {}

fn source_fixture_with_rng(rng: &mut (impl CryptoRng + RngCore)) -> SourceFixture {
    source_fixture_with_optional_recipient(rng, None).0
}

fn source_fixture() -> SourceFixture {
    source_fixture_with_rng(&mut OsRng)
}

/// Test-only construction: if supplied, the second record is committed
/// before the source paths and anchor are derived. Both memberships thus
/// refer to the same registry root instead of a patched fixture.
fn source_fixture_with_optional_recipient(
    rng: &mut (impl CryptoRng + RngCore),
    extra_recipient: Option<(SpendLock, Tsp2RecipientRecord)>,
) -> (
    SourceFixture,
    Option<Tsp2RecipientRecordLogMembershipWitness>,
) {
    source_fixture_with_values(rng, extra_recipient, [50_000 + 0x81, 50_000 + 0x91])
}

/// [`source_fixture_with_optional_recipient`] with the values of the two
/// source notes, by leaf.
fn source_fixture_with_values(
    rng: &mut (impl CryptoRng + RngCore),
    extra_recipient: Option<(SpendLock, Tsp2RecipientRecord)>,
    values: [u128; 2],
) -> (
    SourceFixture,
    Option<Tsp2RecipientRecordLogMembershipWitness>,
) {
    let sender = SenderMaterial {
        owner: owner(0x71),
        key_pair: MlKem768KeyPair::generate(&mut *rng),
        owner_secret: [0x72; 32],
    };
    source_fixture_for_sender(rng, sender, extra_recipient, values)
}

/// [`source_fixture_with_values`] for a given sender account; `rng` seals the source capsules.
fn source_fixture_for_sender(
    rng: &mut (impl CryptoRng + RngCore),
    sender: SenderMaterial,
    extra_recipient: Option<(SpendLock, Tsp2RecipientRecord)>,
    values: [u128; 2],
) -> (
    SourceFixture,
    Option<Tsp2RecipientRecordLogMembershipWitness>,
) {
    let recipient_owner = sender.owner;
    let recipient_key_pair = sender.key_pair;
    let owner_secret_bytes = sender.owner_secret;
    let owner_secret = Tsp2OwnerAuthorizationSecret::from_bytes(owner_secret_bytes).unwrap();
    let recipient_record = Tsp2RecipientRecord::new(
        recipient_key_pair.public_key().to_bytes(),
        owner_secret
            .commitment(recipient_owner, recipient_key_pair.public_key().as_bytes())
            .unwrap(),
    )
    .unwrap();

    let initial_registry = Tsp2RecipientRegistryBundle::empty();
    let mut registry_store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let registry_update = initial_registry
        .stage_registration(&registry_store, recipient_owner, recipient_record.clone())
        .unwrap();
    let mut registry = initial_registry
        .apply_to_memory_store(&mut registry_store, &registry_update)
        .unwrap();
    let extra_membership = if let Some((owner, record)) = extra_recipient {
        let update = registry
            .stage_registration(&registry_store, owner, record)
            .unwrap();
        registry = registry
            .apply_to_memory_store(&mut registry_store, &update)
            .unwrap();
        Some(registry.membership_witness(1).unwrap())
    } else {
        None
    };
    let recipient_registry_state = registry.state();
    let recipient_memberships = [
        registry.membership_witness(0).unwrap(),
        registry.membership_witness(0).unwrap(),
    ];

    let binding = suite_binding();
    let source_admission_context = context_with_registry_bundle_root(registry.root(), 40);
    let source_creation_lineage =
        Tsp2CreationLineage::from_admission_context(source_admission_context, binding);
    let creation_context =
        Tsp2NoteCommitmentContext::for_test(hash(0x31), binding.digest()).unwrap();
    let mut history = Tsp2NoteTree::empty();
    let mut private_note_log_state = Tsp2PrivateNoteLogState::empty();
    let mut source_material = Vec::new();
    for (leaf_index, marker) in [(0_u64, 0x81_u8), (1_u64, 0x91_u8)] {
        let opening = Tsp2NoteOpening::new(
            creation_context,
            hash(marker),
            values[usize::try_from(leaf_index).unwrap()],
            recipient_record.digest_for_owner(recipient_owner).unwrap(),
            recipient_record.owner_auth_commitment(),
            Tsp2NoteBlinding::for_test([marker; 32]).unwrap(),
        )
        .unwrap();
        let note_commitment = opening.commitment().unwrap().as_hash384();
        let capsule_context = Tsp2CapsuleContext::new(creation_context, note_commitment).unwrap();
        let capsule = Tsp2Capsule::seal(
            capsule_context,
            &opening,
            recipient_owner,
            &recipient_record,
            &mut *rng,
        )
        .unwrap();
        let capsule_digest = capsule.digest(capsule_context).unwrap();
        history
            .append(
                note_commitment,
                capsule_digest,
                source_creation_lineage.commitment(),
            )
            .unwrap();
        let entry =
            Tsp2PrivateNoteLogEntry::new(note_commitment, capsule_digest, source_creation_lineage)
                .unwrap();
        private_note_log_state.append(entry).unwrap();
        let nullifier = opening
            .nullifier_context()
            .unwrap()
            .derive(
                &owner_secret,
                history
                    .membership_witness(leaf_index)
                    .unwrap()
                    .nullifier_binding(&opening)
                    .unwrap(),
            )
            .unwrap();
        let mut plaintext = [0; crate::tsp2::note_opening::TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES];
        opening.write_capsule_plaintext(&mut plaintext);
        source_material.push(SourceMaterial {
            leaf_index,
            entry: Tsp2PrivateNoteLogEntryBytes::from_entry(entry),
            capsule,
            nullifier,
            opening: plaintext,
        });
    }
    source_material.sort_unstable_by_key(|source| source.nullifier);
    let mut source_material = source_material.into_iter();
    let sources = [
        source_material.next().unwrap(),
        source_material.next().unwrap(),
    ];
    assert!(source_material.next().is_none());

    let lane = Tsp2LaneState::empty()
        .advance(values[0] + values[1], 0)
        .unwrap();
    let extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        private_note_log_state.state_commitment(),
        Tsp2NullifierSet::empty().root(),
        lane.root(),
        registry.root(),
        hash(0x73),
    )
    .unwrap();
    let state = StateCommitment::new(
        7,
        41,
        ValueRoot::new(hash(0x23), 42),
        hash(0x24),
        AvailabilityQueue::empty_root(),
        hash(0x25),
        hash(0x26),
        hash(0x27),
        hash(0x28),
        PendingExitQueue::empty().root(),
        hash(0x29),
        hash(0x2a),
        hash(0x2b),
        hash(0x2c),
        hash(0x2d),
        hash(0x2e),
        extension.root(),
        hash(0x30),
    );
    let head = FinalizedHead::test_head(
        hash(0x31),
        state.protocol_version(),
        state.height(),
        hash(0x32),
        state.root(),
        hash(0x33),
        state.params_hash(),
    );
    let predecessor =
        Tsp2StateRecord::for_finalized_state(head, &state, extension, private_note_log_state)
            .unwrap();
    let admission_context =
        Tsp2AdmissionAnchorContext::from_finalized_state(head, state, extension).unwrap();
    let transfer_statement = Tsp2PublicTransferStatement::new(
        admission_context.chain_id(),
        admission_context.rules_hash(),
        binding,
        resource_schedule_digest(),
        admission_context.protocol_version(),
        40,
        42,
        9_000,
        Tsp2TransferIntentNonce::from_bytes([0x74; 32]).unwrap(),
        Tsp2PublicTransferAnchor::from_admission_context(admission_context),
        [sources[0].nullifier, sources[1].nullifier],
        [output(0x75, 0x76), output(0x77, 0x78)],
    )
    .unwrap();
    let relation = relation_context(transfer_statement, binding, admission_context).unwrap();

    (
        SourceFixture {
            relation,
            predecessor,
            history,
            recipient_owner,
            recipient_record,
            recipient_key_pair,
            recipient_registry_state,
            recipient_memberships,
            sources,
            head,
            state,
            owner_secret_bytes,
            lane,
            registry_store,
        },
        extra_membership,
    )
}

mod transfer_vector;
