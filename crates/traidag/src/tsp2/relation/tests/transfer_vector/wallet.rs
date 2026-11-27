use super::*;

#[test]
fn every_change_to_the_node_transfer_fails_closed() {
    use crate::tsp2::transition::{VerifiedTsp2Proof, verification::Tsp2ProofVerificationError};
    use tenrai_tsp2_verifier::Tsp2VerifyError;

    let fixture = transfer_fixture();
    let verifier =
        tenrai_tsp2_verifier::Tsp2Verifier::pinned(tenrai_tsp2_verifier::Tsp2Circuit::Transfer)
            .unwrap();

    let mut proof = NODE_PROOF.to_vec();
    proof[NODE_PROOF.len() / 3] ^= 1;
    let (instance, frame) = node_artifact(&fixture, &proof);
    assert!(matches!(
        VerifiedTsp2Proof::verify(&verifier, &instance, &frame),
        Err(Tsp2ProofVerificationError::Proof(_))
    ));

    // Changing the fee changes the statement and invalidates its proof.
    let statement = fixture.relation.statement();
    let changed = Tsp2PublicTransferStatement::new(
        statement.chain_id(),
        statement.rules_hash(),
        fixture.source.relation.suite_binding(),
        statement.resource_schedule_digest(),
        statement.protocol_version(),
        statement.valid_from_height(),
        statement.valid_until_height(),
        statement.public_fee_atoms() + 1,
        statement.intent_nonce(),
        statement.anchor(),
        statement.nullifiers(),
        statement.outputs(),
    )
    .unwrap();
    let relation = relation_context(
        changed,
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
    let frame = crate::tsp2::envelope::Tsp2ArtifactFrame::new(
        changed,
        fixture.capsules(),
        NODE_PROOF.to_vec(),
        PROOF_LIMIT,
    )
    .expect("the capsules bind to the outputs, not to the fee");
    assert!(matches!(
        VerifiedTsp2Proof::verify(&verifier, &instance, &frame),
        Err(Tsp2ProofVerificationError::Proof(
            Tsp2VerifyError::Rejected(_)
        ))
    ));

    // A different schedule cannot construct this instance.
    let relation = relation_context(
        statement,
        fixture.source.relation.suite_binding(),
        fixture.source.relation.admission_context(),
    )
    .unwrap();
    assert!(
        crate::tsp2::verifier_input::Tsp2VerifierInstance::new(
            relation,
            fixture.source.predecessor.clone(),
            resource_schedule(),
        )
        .is_err()
    );

    // Check schedule limits before reading the proof.
    let (instance, _) = node_artifact(&fixture, NODE_PROOF);
    let oversized = crate::tsp2::envelope::Tsp2ArtifactFrame::new(
        statement,
        fixture.capsules(),
        vec![0; usize::try_from(PROOF_LIMIT).unwrap() + 1],
        PROOF_LIMIT + 1,
    )
    .unwrap();
    assert!(matches!(
        VerifiedTsp2Proof::verify(&verifier, &instance, &oversized),
        Err(Tsp2ProofVerificationError::Resources(_))
    ));
}

/// The randomness the wallet draws for the node's transfer: the intent nonce, then per output its
/// note blinding, encapsulation seed and nonce, the values the fixture fixed.
const WALLET_STEPS: &[(usize, u8)] = &[
    (32, 0x74),
    (32, 0xb1),
    (32, 0x4b),
    (24, 0x2b),
    (32, 0xb2),
    (32, 0x4c),
    (24, 0x2c),
];

pub(super) fn wallet_account(entropy: [u8; 32]) -> crate::tsp2::wallet::Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&entropy, "").unwrap();
    let keys = tenrai_auth::derive_tsp2_account_keys(&root, &CHAIN_ID, 0).unwrap();
    crate::tsp2::wallet::Tsp2WalletAccount::new(keys).unwrap()
}

pub(super) fn recipient_path(
    membership: &Tsp2RecipientRecordLogMembershipWitness,
) -> crate::tsp2::wallet::Tsp2RecipientPath {
    let (index, siblings) = membership.fixture_path();
    crate::tsp2::wallet::Tsp2RecipientPath::new(
        index,
        membership.owner(),
        membership.record().clone(),
        siblings,
    )
}

#[test]
fn the_wallet_builds_the_node_transfer() {
    use crate::tsp2::{
        Tsp2PrivateNoteLogEntryBytes,
        envelope::Tsp2ArtifactFrame,
        transition::VerifiedTsp2Proof,
        wallet::{Tsp2TransferPlan, Tsp2WalletAnchor, Tsp2WalletNotes},
    };

    let fixture = transfer_fixture();
    let source = &fixture.source;
    let sender = wallet_account(SENDER_ENTROPY);
    let receiver = wallet_account(RECEIVER_ENTROPY);
    assert_eq!(sender.owner(), source.recipient_owner);
    assert_eq!(sender.recipient_record(), &source.recipient_record);
    assert_eq!(receiver.recipient_record(), &fixture.receiver.record);

    let mut sender_notes = Tsp2WalletNotes::empty();
    let mut receiver_notes = Tsp2WalletNotes::empty();
    let mut log: Vec<_> = source
        .sources
        .iter()
        .map(|material| {
            (
                material.leaf_index,
                material.entry.clone(),
                material.capsule.clone(),
            )
        })
        .collect();
    log.sort_unstable_by_key(|(leaf_index, _, _)| *leaf_index);
    for (_, entry, capsule) in &log {
        assert!(
            sender_notes
                .scan(&[&sender], entry, capsule.canonical_bytes())
                .unwrap()
                .is_some()
        );
        assert!(
            receiver_notes
                .scan(&[&receiver], entry, capsule.canonical_bytes())
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        sender_notes.balance_atoms(0),
        SOURCE_VALUES.iter().sum::<u128>()
    );
    assert_eq!(receiver_notes.balance_atoms(0), 0);

    let anchor = Tsp2WalletAnchor::new(
        source.head,
        source.state,
        &source.predecessor.canonical_bytes(),
        &source.recipient_registry_state.canonical_bytes(),
    )
    .unwrap();
    let sender_path = recipient_path(&source.recipient_memberships[0]);
    let receiver_path = recipient_path(&fixture.receiver.membership);
    let plan = Tsp2TransferPlan {
        sources: [0, 1],
        sender: &sender_path,
        receiver: &receiver_path,
        amount_atoms: RECEIVER_VALUE,
        valid_from_height: 40,
        valid_until_height: 42,
    };
    let prepared = sender_notes
        .prepare_transfer_in_order(
            &sender,
            &anchor,
            suite(),
            &fixture.schedule.canonical_bytes(),
            &plan,
            true,
            &mut MarkerRng::new(WALLET_STEPS),
        )
        .unwrap();
    assert_eq!(
        prepared.statement_digest(),
        fixture.relation.statement_digest()
    );
    let input: serde_json::Value = serde_json::from_str(prepared.prover_input()).unwrap();
    assert_eq!(input, transfer_vector_json(&fixture));

    let artifact = prepared.artifact(NODE_PROOF.to_vec()).unwrap();
    let (instance, frame) = node_artifact(&fixture, NODE_PROOF);
    assert_eq!(artifact, frame.canonical_bytes());
    let decoded = Tsp2ArtifactFrame::from_canonical_bytes(&artifact, PROOF_LIMIT).unwrap();
    let verifier =
        tenrai_tsp2_verifier::Tsp2Verifier::pinned(tenrai_tsp2_verifier::Tsp2Circuit::Transfer)
            .unwrap();
    VerifiedTsp2Proof::verify(&verifier, &instance, &decoded)
        .expect("the proof verifies for the artifact the wallet wrote");

    let lineage = fixture.relation.creation_lineage();
    for output in fixture.relation.statement().outputs() {
        let entry = Tsp2PrivateNoteLogEntryBytes::from_entry(
            Tsp2PrivateNoteLogEntry::new(
                output.note_commitment(),
                output.capsule_digest(),
                lineage,
            )
            .unwrap(),
        );
        let capsule_index = usize::from(
            output.note_commitment() != fixture.relation.statement().outputs()[0].note_commitment(),
        );
        let capsule = fixture.capsules()[capsule_index].clone();
        sender_notes
            .scan(&[&sender], &entry, capsule.canonical_bytes())
            .unwrap();
        receiver_notes
            .scan(&[&receiver], &entry, capsule.canonical_bytes())
            .unwrap();
    }
    assert_eq!(sender_notes.spend(&prepared.nullifiers()), 2);
    assert_eq!(receiver_notes.balance_atoms(0), RECEIVER_VALUE);
    assert_eq!(sender_notes.balance_atoms(0), prepared.change_atoms());
    assert_eq!(
        prepared.change_atoms() + RECEIVER_VALUE + prepared.fee_atoms(),
        SOURCE_VALUES.iter().sum::<u128>()
    );
    assert_eq!(sender_notes.notes().count(), 1);
}

#[test]
fn own_output_commitments_match_decrypted_ownership_in_both_orders_with_equal_values() {
    use crate::tsp2::{
        Tsp2PrivateNoteLogEntryBytes,
        envelope::Tsp2ArtifactFrame,
        wallet::{Tsp2TransferPlan, Tsp2WalletAnchor, Tsp2WalletNotes},
    };
    let fixture = transfer_fixture();
    let source = &fixture.source;
    let sender = wallet_account(SENDER_ENTROPY);
    let mut notes = Tsp2WalletNotes::empty();
    let mut log: Vec<_> = source.sources.iter().collect();
    log.sort_unstable_by_key(|note| note.leaf_index);
    for material in log {
        notes
            .scan(
                &[&sender],
                &material.entry,
                material.capsule.canonical_bytes(),
            )
            .unwrap();
    }
    let anchor = Tsp2WalletAnchor::new(
        source.head,
        source.state,
        &source.predecessor.canonical_bytes(),
        &source.recipient_registry_state.canonical_bytes(),
    )
    .unwrap();
    let sender_path = recipient_path(&source.recipient_memberships[0]);
    let receiver_path = recipient_path(&fixture.receiver.membership);
    let available =
        SOURCE_VALUES.iter().sum::<u128>() - fixture.relation.statement().public_fee_atoms();
    assert_eq!(
        available % 2,
        0,
        "the fixture must exercise indistinguishable amounts"
    );
    for to_self in [false, true] {
        for receiver_first in [false, true] {
            let plan = Tsp2TransferPlan {
                sources: [0, 1],
                sender: &sender_path,
                receiver: if to_self {
                    &sender_path
                } else {
                    &receiver_path
                },
                amount_atoms: available / 2,
                valid_from_height: 40,
                valid_until_height: 42,
            };
            let prepared = notes
                .prepare_transfer_in_order(
                    &sender,
                    &anchor,
                    suite(),
                    &fixture.schedule.canonical_bytes(),
                    &plan,
                    receiver_first,
                    &mut rand_core::OsRng,
                )
                .unwrap();
            assert_eq!(prepared.change_atoms(), plan.amount_atoms);
            let bytes = prepared.artifact(vec![1]).unwrap();
            let frame = Tsp2ArtifactFrame::from_canonical_bytes(&bytes, PROOF_LIMIT).unwrap();
            let statement = frame.statement();
            let relation = relation_context(
                statement,
                source.relation.suite_binding(),
                source.relation.admission_context(),
            )
            .unwrap();
            let mut decrypted = Vec::new();
            for (index, output) in statement.outputs().iter().enumerate() {
                let entry = Tsp2PrivateNoteLogEntryBytes::from_entry(
                    Tsp2PrivateNoteLogEntry::new(
                        output.note_commitment(),
                        output.capsule_digest(),
                        relation.creation_lineage(),
                    )
                    .unwrap(),
                );
                if let Some(owned) = sender
                    .open_note(
                        index as u64,
                        &entry,
                        frame.capsules()[index].canonical_bytes(),
                    )
                    .unwrap()
                {
                    assert_eq!(owned.value_atoms(), plan.amount_atoms);
                    decrypted.push(output.note_commitment());
                }
            }
            assert_eq!(prepared.own_note_commitments(), decrypted.as_slice());
            assert_eq!(decrypted.len(), if to_self { 2 } else { 1 });
        }
    }
}
