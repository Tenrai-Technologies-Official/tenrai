use super::*;

const VECTOR_PATH: &str = "../../protocol/test-vectors/tsp2-node-transfer.json";

/// The checked-in vector, built into the test so it runs wherever the test binary does.
const CHECKED_IN: &str =
    include_str!("../../../../../../../protocol/test-vectors/tsp2-node-transfer.json");

/// Large enough for the fee of a Q1 artifact.
pub(super) const SOURCE_VALUES: [u128; 2] = [300_000_000, 100_000_000];

pub(super) const RECEIVER_VALUE: u128 = 20_000_000;

/// The proof limit of the schedule.
pub(super) const PROOF_LIMIT: u64 = crate::tsp2::profile::TSP2_MAX_PROOF_BYTES;

/// The encapsulation seed and nonce of the two source capsules.
const SOURCE_CAPSULE_STEPS: &[(usize, u8)] = &[(32, 0x49), (24, 0x29), (32, 0x4a), (24, 0x2a)];

/// Wallet entropy of the two accounts; the network is the fixture's chain id.
pub(super) const SENDER_ENTROPY: [u8; 32] = [0x21; 32];

pub(super) const RECEIVER_ENTROPY: [u8; 32] = [0x22; 32];

pub(super) const CHAIN_ID: [u8; 48] = [0x31; 48];

/// Account 0 of a wallet with `entropy` and no passphrase, derived as a wallet derives it.
fn derived_account(entropy: [u8; 32]) -> SenderMaterial {
    let root = tenrai_auth::WalletRoot::new(&entropy, "").unwrap();
    let keys = tenrai_auth::derive_tsp2_account_keys(&root, &CHAIN_ID, 0).unwrap();
    let (key_pair, owner_secret, registration) = keys.into_parts();
    SenderMaterial {
        owner: SpendLock::for_mldsa65(registration.expand().public_key().as_bytes()),
        key_pair,
        owner_secret: *owner_secret,
    }
}

/// Encapsulation seed and nonce of each output capsule.
const OUTPUT_STEPS: [&[(usize, u8)]; 2] = [&[(32, 0x4b), (24, 0x2b)], &[(32, 0x4c), (24, 0x2c)]];

pub(super) fn q1_schedule() -> Tsp2ResourceSchedule {
    crate::tsp2::profile::Tsp2Profile::release().schedule()
}

pub(super) struct Receiver {
    pub(super) owner: SpendLock,
    pub(super) record: Tsp2RecipientRecord,
    pub(super) key_pair: MlKem768KeyPair,
    pub(super) owner_secret: [u8; 32],
    pub(super) membership: Tsp2RecipientRecordLogMembershipWitness,
}

pub(super) struct SealedOutput {
    pub(super) value_atoms: u128,
    pub(super) note_blinding: [u8; 32],
    pub(super) opening: Tsp2NoteOpening,
    pub(super) capsule: Tsp2Capsule,
    pub(super) construction: Tsp2CapsuleConstructionWitness,
}

pub(super) struct TransferFixture {
    pub(super) source: SourceFixture,
    pub(super) receiver: Receiver,
    pub(super) schedule: Tsp2ResourceSchedule,
    pub(super) relation: Tsp2TransferRelationContext,
    pub(super) outputs: [SealedOutput; 2],
}

/// The fee a schedule charges for its largest transfer, so that it covers the
/// artifact of any proof within the proof limit.
pub(super) fn covering_fee(schedule: Tsp2ResourceSchedule) -> u128 {
    schedule
        .quote_transfer_fee(schedule.transfer_limits())
        .unwrap()
        .private_fee_atoms()
}

pub(super) fn transfer_fixture() -> TransferFixture {
    let receiver_account = derived_account(RECEIVER_ENTROPY);
    let receiver_secret =
        Tsp2OwnerAuthorizationSecret::from_bytes(receiver_account.owner_secret).unwrap();
    let receiver_record = Tsp2RecipientRecord::new(
        receiver_account.key_pair.public_key().to_bytes(),
        receiver_secret
            .commitment(
                receiver_account.owner,
                receiver_account.key_pair.public_key().as_bytes(),
            )
            .unwrap(),
    )
    .unwrap();
    let (source, receiver_membership) = source_fixture_for_sender(
        &mut MarkerRng::new(SOURCE_CAPSULE_STEPS),
        derived_account(SENDER_ENTROPY),
        Some((receiver_account.owner, receiver_record.clone())),
        SOURCE_VALUES,
    );
    let receiver = Receiver {
        owner: receiver_account.owner,
        record: receiver_record,
        key_pair: receiver_account.key_pair,
        owner_secret: receiver_account.owner_secret,
        membership: receiver_membership.unwrap(),
    };
    let schedule = q1_schedule();
    let fee = covering_fee(schedule);
    let provisional = source.relation.statement();
    let statement_with = |outputs| {
        Tsp2PublicTransferStatement::new(
            provisional.chain_id(),
            provisional.rules_hash(),
            source.relation.suite_binding(),
            schedule.digest(),
            provisional.protocol_version(),
            provisional.valid_from_height(),
            provisional.valid_until_height(),
            fee,
            provisional.intent_nonce(),
            provisional.anchor(),
            provisional.nullifiers(),
            outputs,
        )
        .unwrap()
    };
    let relation_with = |statement| {
        relation_context(
            statement,
            source.relation.suite_binding(),
            source.relation.admission_context(),
        )
        .unwrap()
    };
    // Note IDs exclude outputs, so placeholders suffice to derive them.
    let placeholder = relation_with(statement_with([output(0x75, 0x76), output(0x77, 0x78)]));
    let creation_context = placeholder.note_commitment_context().unwrap();
    let total: u128 = SOURCE_VALUES.iter().sum();
    let values = [RECEIVER_VALUE, total - fee - RECEIVER_VALUE];
    let recipients = [
        (receiver.owner, &receiver.record),
        (source.recipient_owner, &source.recipient_record),
    ];
    let outputs: [SealedOutput; 2] = std::array::from_fn(|index| {
        let (recipient_owner, recipient_record) = recipients[index];
        let opening = Tsp2NoteOpening::new(
            creation_context,
            placeholder.outputs()[index].note_id(),
            values[index],
            recipient_record.digest_for_owner(recipient_owner).unwrap(),
            recipient_record.owner_auth_commitment(),
            Tsp2NoteBlinding::for_test([0xb1 + u8::try_from(index).unwrap(); 32]).unwrap(),
        )
        .unwrap();
        let commitment = opening.commitment().unwrap().as_hash384();
        let context = Tsp2CapsuleContext::new(creation_context, commitment).unwrap();
        let (capsule, construction) = Tsp2Capsule::seal_for_proving(
            context,
            &opening,
            recipient_owner,
            recipient_record,
            &mut MarkerRng::new(OUTPUT_STEPS[index]),
        )
        .unwrap();
        SealedOutput {
            value_atoms: values[index],
            note_blinding: [0xb1 + u8::try_from(index).unwrap(); 32],
            opening,
            capsule,
            construction,
        }
    });
    let public_outputs = std::array::from_fn(|index| {
        let commitment = outputs[index].opening.commitment().unwrap().as_hash384();
        let context = Tsp2CapsuleContext::new(creation_context, commitment).unwrap();
        Tsp2PublicTransferOutput::new(commitment, outputs[index].capsule.digest(context).unwrap())
            .unwrap()
    });
    let relation = relation_with(statement_with(public_outputs));
    for index in 0..2 {
        assert_eq!(
            relation.outputs()[index].note_id(),
            placeholder.outputs()[index].note_id()
        );
    }
    TransferFixture {
        source,
        receiver,
        schedule,
        relation,
        outputs,
    }
}

/// The prover input of the transfer, written by the production module a wallet uses.
pub(super) fn transfer_vector_json(fixture: &TransferFixture) -> serde_json::Value {
    let source = &fixture.source;
    let (sender_index, sender_siblings) = source.recipient_memberships[0].fixture_path();
    let (receiver_index, receiver_siblings) = fixture.receiver.membership.fixture_path();
    let entries = source
        .sources
        .each_ref()
        .map(|material| material.entry.entry());
    let paths = source.sources.each_ref().map(|material| {
        source
            .history
            .membership_witness(material.leaf_index)
            .unwrap()
            .fixture_path()
            .1
    });
    let sources = std::array::from_fn(|index| Tsp2ProverSource {
        leaf_index: source.sources[index].leaf_index,
        entry: &entries[index],
        siblings: &paths[index],
        capsule: &source.sources[index].capsule,
        opening: &source.sources[index].opening,
        nullifier: source.sources[index].nullifier,
    });
    let sender = || Tsp2ProverRecipient {
        record_index: sender_index,
        owner: source.recipient_owner,
        record: &source.recipient_record,
        siblings: &sender_siblings,
    };
    let recipients = [
        Tsp2ProverRecipient {
            record_index: receiver_index,
            owner: fixture.receiver.owner,
            record: &fixture.receiver.record,
            siblings: &receiver_siblings,
        },
        sender(),
    ];
    let mut recipients = recipients.into_iter();
    let outputs = std::array::from_fn(|index| Tsp2ProverOutput {
        value_atoms: fixture.outputs[index].value_atoms,
        note_blinding: fixture.outputs[index].note_blinding,
        recipient: recipients.next().unwrap(),
        capsule: &fixture.outputs[index].capsule,
        construction: &fixture.outputs[index].construction,
    });
    let input = tsp2_prover_input(
        &source.predecessor,
        &source.recipient_registry_state,
        &source.owner_secret_bytes,
        &sender(),
        sources,
        &fixture.relation,
        fixture.schedule,
        outputs,
    );
    serde_json::from_str(&input).unwrap()
}

/// Writes the vector with `TSP2_WRITE_VECTORS=1`; otherwise the checked-in
/// vector must be exactly what the node builds now.
#[test]
fn tsp2_export_node_transfer_vector() {
    let fixture = transfer_fixture();
    let vector = transfer_vector_json(&fixture);
    if std::env::var_os("TSP2_WRITE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&vector).unwrap() + "\n";
        std::fs::write(VECTOR_PATH, text).unwrap();
        return;
    }
    let expected: serde_json::Value = serde_json::from_str(CHECKED_IN).unwrap();
    assert_eq!(
        vector, expected,
        "the node transfer vector must stay reproducible"
    );
}

pub(super) const NODE_PROOF: &[u8] =
    include_bytes!("../../../../../../tsp2/verifier/tests/vectors/q1/node-transfer-proof.bin");

const NODE_STATEMENT: &[u8] =
    include_bytes!("../../../../../../tsp2/verifier/tests/vectors/q1/node-transfer-statement.bin");

const NODE_CAPSULES: &[u8] =
    include_bytes!("../../../../../../tsp2/verifier/tests/vectors/q1/node-transfer-capsules.bin");

/// The chain state of the source fixture at `height`, with `extension`.
pub(super) fn chain_state(height: u64, extension: &Tsp2StateExtension) -> StateCommitment {
    StateCommitment::new(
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
    )
}

/// The finalized head after `predecessor` for `state`, one pacing slot later.
pub(super) fn successor_head(predecessor: FinalizedHead, state: &StateCommitment) -> FinalizedHead {
    let mut bytes = FinalizedHead::test_head(
        predecessor.chain_id(),
        state.protocol_version(),
        state.height(),
        hash(0x9a),
        state.root(),
        hash(0x91),
        state.params_hash(),
    )
    .encode();
    bytes[58..66].copy_from_slice(&(predecessor.pacing_slot() + 1).to_be_bytes());
    FinalizedHead::decode_record(&bytes).unwrap().into_head()
}

pub(super) fn staging_limits() -> crate::tsp2::transition::Tsp2PreparedBatchLimits {
    crate::tsp2::transition::Tsp2PreparedBatchLimits::new(
        4,
        crate::tsp2::Tsp2NullifierSetOverlayLimits {
            max_nodes: 8_192,
            max_changes: 8,
        },
        8 * u64::try_from(TSP2_CAPSULE_BYTES).unwrap(),
    )
    .unwrap()
}

/// The frame and the instance of the node's transfer, from its own chain state.
pub(super) fn node_artifact(
    fixture: &TransferFixture,
    proof: &[u8],
) -> (
    crate::tsp2::verifier_input::Tsp2VerifierInstance,
    crate::tsp2::envelope::Tsp2ArtifactFrame,
) {
    let statement = fixture.relation.statement();
    let frame = crate::tsp2::envelope::Tsp2ArtifactFrame::new(
        statement,
        fixture.capsules(),
        proof.to_vec(),
        PROOF_LIMIT,
    )
    .unwrap();
    let relation = relation_context(
        statement,
        fixture.source.relation.suite_binding(),
        fixture.source.relation.admission_context(),
    )
    .unwrap();
    let instance = crate::tsp2::verifier_input::Tsp2VerifierInstance::new(
        relation,
        fixture.source.predecessor.clone(),
        fixture.schedule,
    )
    .unwrap();
    (instance, frame)
}

#[test]
fn a_transfer_the_node_built_is_proved_verified_pooled_and_installed() {
    use crate::tsp2::{
        nullifier_set::Tsp2NullifierSetMemoryNodeStore,
        private_pool::{Tsp2PoolError, Tsp2PoolLimits, Tsp2PrivatePool},
        transition::{PreparedTsp2PrivateBatch, VerifiedTsp2Proof},
    };

    let fixture = transfer_fixture();
    let statement = fixture.relation.statement();
    assert_eq!(
        NODE_STATEMENT,
        statement.canonical_bytes(),
        "the laboratory proved this statement"
    );
    let capsules: Vec<u8> = fixture
        .capsules()
        .iter()
        .flat_map(|capsule| capsule.canonical_bytes().to_vec())
        .collect();
    assert_eq!(NODE_CAPSULES, capsules.as_slice());

    // Each recipient finds its note with its own key, and only its own.
    let creation_context = fixture.relation.note_commitment_context().unwrap();
    let context = |index: usize| {
        Tsp2CapsuleContext::new(
            creation_context,
            statement.outputs()[index].note_commitment(),
        )
        .unwrap()
    };
    let receiver_secret =
        Tsp2OwnerAuthorizationSecret::from_bytes(fixture.receiver.owner_secret).unwrap();
    let sender_secret =
        Tsp2OwnerAuthorizationSecret::from_bytes(fixture.source.owner_secret_bytes).unwrap();
    let receiver = &fixture.receiver;
    let source = &fixture.source;
    let received = fixture.outputs[0]
        .capsule
        .open(
            context(0),
            receiver.owner,
            &receiver.record,
            &receiver.key_pair,
            &receiver_secret,
        )
        .expect("the receiver opens its note");
    assert_eq!(
        received.commitment().unwrap(),
        fixture.outputs[0].opening.commitment().unwrap()
    );
    let change = fixture.outputs[1]
        .capsule
        .open(
            context(1),
            source.recipient_owner,
            &source.recipient_record,
            &source.recipient_key_pair,
            &sender_secret,
        )
        .expect("the sender opens its change");
    assert_eq!(
        change.commitment().unwrap(),
        fixture.outputs[1].opening.commitment().unwrap()
    );
    assert!(
        fixture.outputs[0]
            .capsule
            .open(
                context(0),
                source.recipient_owner,
                &source.recipient_record,
                &source.recipient_key_pair,
                &sender_secret,
            )
            .is_err(),
        "the sender cannot open the receiver's note"
    );

    let verifier =
        tenrai_tsp2_verifier::Tsp2Verifier::pinned(tenrai_tsp2_verifier::Tsp2Circuit::Transfer)
            .unwrap();
    let (instance, frame) = node_artifact(&fixture, NODE_PROOF);
    VerifiedTsp2Proof::verify(&verifier, &instance, &frame)
        .expect("the production verifier accepts the proof of the node's statement");

    let empty = Tsp2NullifierSet::empty();
    let store = Tsp2NullifierSetMemoryNodeStore::default();
    let mut pool = Tsp2PrivatePool::new(
        Tsp2PoolLimits {
            max_statements: 8,
            max_bytes: 16 << 20,
            max_registrations: 8,
        },
        16,
    );
    let digest = pool
        .admit(&verifier, instance, frame, &empty, &store)
        .expect("the verified transfer enters the pool");
    assert_eq!(digest, statement.digest());
    let (again, again_frame) = node_artifact(&fixture, NODE_PROOF);
    assert_eq!(
        pool.admit(&verifier, again, again_frame, &empty, &store),
        Err(Tsp2PoolError::Known)
    );

    // The cut takes the pooled transfer through the one private transition.
    let predecessor = &fixture.source.predecessor;
    let bound: Vec<_> = pool
        .verified_transfers()
        .unwrap()
        .into_iter()
        .map(|transfer| transfer.bind_scheduled_resources().unwrap())
        .collect();
    let transition = crate::tsp2::cut_transition::Tsp2CutTransition::apply(
        crate::tsp2::cut_transition::Tsp2CutInput {
            predecessor,
            registry: &fixture.source.recipient_registry_state,
            lane: fixture.source.lane,
            reader: &fixture.source.registry_store,
            schedule: fixture.schedule,
            registrations: &[],
            transfers: &bound,
            enters: &[],
            exits: &[],
        },
    )
    .expect("the pooled transfer stages for the cut");
    let successor_extension = transition.extension;
    let mut successor_store = Tsp2NullifierSetMemoryNodeStore::default();
    let spent = empty
        .apply_to_memory_store(
            &mut successor_store,
            transition.nullifier_update.as_ref().unwrap(),
        )
        .unwrap();
    assert_eq!(spent.root(), successor_extension.permanent_nullifier_root());
    for nullifier in statement.nullifiers() {
        assert!(spent.contains(&successor_store, nullifier).unwrap());
    }
    assert_eq!(
        transition.note_log.cursor(),
        predecessor.private_note_log_state().cursor() + 2
    );
    assert_eq!(
        transition.note_log.state_commitment(),
        successor_extension.private_note_log_state_root()
    );
    let committed: Vec<Hash384> = transition
        .notes
        .iter()
        .map(|note| note.entry.note_commitment())
        .collect();
    let expected: Vec<Hash384> = statement
        .outputs()
        .iter()
        .map(|output| output.note_commitment())
        .collect();
    assert_eq!(committed, expected);
    assert_eq!(
        successor_extension.recipient_registry_bundle_root(),
        predecessor.extension().recipient_registry_bundle_root(),
        "a transfer registers no recipient"
    );

    assert_eq!(
        chain_state(41, &predecessor.extension()),
        fixture.source.state
    );
    let successor_state = chain_state(42, &successor_extension);
    let successor = successor_head(fixture.source.head, &successor_state);
    let successor_record = Tsp2StateRecord::for_finalized_state(
        successor,
        &successor_state,
        successor_extension,
        transition.note_log.clone(),
    )
    .unwrap();
    assert!(
        PreparedTsp2PrivateBatch::prepare_schedule_bound(
            &bound,
            &successor_record,
            &successor_store,
            staging_limits(),
            fixture.schedule,
        )
        .is_err(),
        "a cut cannot spend the same notes again"
    );
    let relation = relation_context(
        statement,
        fixture.source.relation.suite_binding(),
        fixture.source.relation.admission_context(),
    )
    .unwrap();
    assert!(
        crate::tsp2::verifier_input::Tsp2VerifierInstance::new(
            relation,
            successor_record.clone(),
            fixture.schedule,
        )
        .is_err(),
        "the statement's anchor is the predecessor, not another state"
    );
    assert_eq!(pool.remove_spent(statement.nullifiers()), 1);
    let (late, late_frame) = node_artifact(&fixture, NODE_PROOF);
    assert_eq!(
        pool.admit(&verifier, late, late_frame, &spent, &successor_store),
        Err(Tsp2PoolError::SpentFinal),
        "a second spend of the same notes is refused once they are final"
    );
}
