//! One cut over the chain state of the node's transfer: registrations and the real proof through
//! the one private transition every node runs.

use super::*;
use crate::tsp2::registration_funding_tests::funded_authorization;
use crate::tsp2::{
    Tsp2PrivateNoteLogEntryBytes, Tsp2RecipientRegistry,
    class_admission::Tsp2AdmittedRegistration,
    cut_transition::{Tsp2CutInput, Tsp2CutTransition, Tsp2CutTransitionError},
    transition::{Tsp2VerifiedTransfer, VerifiedTsp2Proof},
    wallet::{Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletNotes},
};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;

const NEWCOMER_ENTROPY: [u8; 32] = [0x23; 32];

/// The registration of `account` signed for the chain and rules of `predecessor`.
fn admitted(
    account: &Tsp2WalletAccount,
    predecessor: &Tsp2StateRecord,
) -> Tsp2AdmittedRegistration {
    let authorization = account
        .registration(
            predecessor.rules_hash(),
            [0x5a; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    funded_authorization(
        authorization,
        predecessor.protocol_version(),
        predecessor.height() + 1,
    )
    .unwrap()
}

fn cut_input<'a>(
    source: &'a SourceFixture,
    schedule: Tsp2ResourceSchedule,
    registrations: &'a [&'a Tsp2AdmittedRegistration],
    transfers: &'a [crate::tsp2::transition::Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<
        'a,
    >],
) -> Tsp2CutInput<'a, Tsp2RecipientRegistryMemoryNodeStore> {
    Tsp2CutInput {
        predecessor: &source.predecessor,
        registry: &source.recipient_registry_state,
        lane: source.lane,
        reader: &source.registry_store,
        schedule,
        registrations,
        transfers,
        enters: &[],
        exits: &[],
    }
}

/// The notes the wallet of `account` holds after reading the two source notes.
fn wallet_with_sources(source: &SourceFixture, account: &Tsp2WalletAccount) -> Tsp2WalletNotes {
    let mut notes = Tsp2WalletNotes::empty();
    let mut log: Vec<_> = source.sources.iter().collect();
    log.sort_unstable_by_key(|material| material.leaf_index);
    for material in log {
        notes
            .scan(
                &[account],
                &material.entry,
                material.capsule.canonical_bytes(),
            )
            .unwrap();
    }
    notes
}

#[test]
fn a_cut_applies_registrations_and_a_verified_transfer() {
    let fixture = transfer_fixture();
    let source = &fixture.source;
    let sender = wallet_account(SENDER_ENTROPY);
    let receiver = wallet_account(RECEIVER_ENTROPY);
    let newcomer = wallet_account(NEWCOMER_ENTROPY);

    let verifier =
        tenrai_tsp2_verifier::Tsp2Verifier::pinned(tenrai_tsp2_verifier::Tsp2Circuit::Transfer)
            .unwrap();
    let (instance, frame) = node_artifact(&fixture, NODE_PROOF);
    let proof = VerifiedTsp2Proof::verify(&verifier, &instance, &frame).unwrap();
    let bound = [Tsp2VerifiedTransfer::new(proof, instance.relation())
        .unwrap()
        .bind_output_capsules(frame.capsules().clone())
        .unwrap()
        .bind_scheduled_resources()
        .unwrap()];

    let registration = admitted(&newcomer, &source.predecessor);
    let registrations = [&registration];
    let transition =
        Tsp2CutTransition::apply(cut_input(source, fixture.schedule, &registrations, &bound))
            .expect("the cut applies");

    let statement = fixture.relation.statement();
    assert_eq!(transition.executed, [registration.id(), statement.digest()]);
    assert_eq!(transition.nullifiers, statement.nullifiers());
    assert_eq!(
        transition
            .notes
            .iter()
            .map(|note| note.leaf_index)
            .collect::<Vec<_>>(),
        [2, 3]
    );
    assert_eq!(transition.records.len(), 1);
    assert_eq!(transition.records[0].record_index, 2);
    let fee = statement.public_fee_atoms();
    assert_eq!(
        transition.burned_fee_atoms + transition.distributable_fee_atoms,
        fee + registration.fee_atoms()
    );
    assert_eq!(
        transition.lane.confidential_atoms(),
        SOURCE_VALUES.iter().sum::<u128>() - fee
    );
    assert_eq!(transition.extension.inbox_root(), transition.lane.root());
    assert_eq!(
        transition.extension.private_note_log_state_root(),
        transition.note_log.state_commitment()
    );
    assert_eq!(
        transition.extension.recipient_registry_bundle_root(),
        transition.registry.root()
    );
    assert_eq!(
        transition.extension.permanent_nullifier_root(),
        transition.nullifier_update.as_ref().unwrap().root()
    );
    let index = Tsp2RecipientRegistry::from_root(source.recipient_registry_state.index_root())
        .apply(transition.registry_update.as_ref().unwrap())
        .unwrap();
    assert_eq!(index.root(), transition.registry.index_root());

    let mut sender_notes = wallet_with_sources(source, &sender);
    let mut receiver_notes = wallet_with_sources(source, &receiver);
    for note in &transition.notes {
        let entry = Tsp2PrivateNoteLogEntryBytes::from_entry(note.entry);
        let capsule = note.capsule.canonical_bytes();
        sender_notes.scan(&[&sender], &entry, capsule).unwrap();
        receiver_notes.scan(&[&receiver], &entry, capsule).unwrap();
    }
    assert_eq!(sender_notes.spend(&statement.nullifiers()), 2);
    let change = SOURCE_VALUES.iter().sum::<u128>() - fee - RECEIVER_VALUE;
    assert_eq!(sender_notes.balance_atoms(0), change);
    assert_eq!(receiver_notes.balance_atoms(0), RECEIVER_VALUE);

    let successor_state = chain_state(42, &transition.extension);
    let successor = successor_head(source.head, &successor_state);
    let record = Tsp2StateRecord::for_finalized_state(
        successor,
        &successor_state,
        transition.extension,
        transition.note_log.clone(),
    )
    .unwrap();
    let anchor = Tsp2WalletAnchor::new(
        successor,
        successor_state,
        &record.canonical_bytes(),
        &transition.registry.canonical_bytes(),
    )
    .unwrap();
    assert_eq!(anchor.note_count(), 4);
    assert_eq!(sender_notes.next_leaf_index(), 4);
}

#[test]
fn a_repeated_registration_fails_the_transition() {
    let fixture = transfer_fixture();
    let source = &fixture.source;
    let sender = wallet_account(SENDER_ENTROPY);
    assert_eq!(sender.owner(), source.recipient_owner);
    let registration = admitted(&sender, &source.predecessor);
    assert!(
        Tsp2CutTransition::apply(cut_input(source, fixture.schedule, &[&registration], &[]))
            .is_err(),
        "an owner registers once"
    );
}

#[test]
fn a_cut_without_private_items_changes_nothing() {
    let fixture = transfer_fixture();
    let source = &fixture.source;
    let transition =
        Tsp2CutTransition::apply(cut_input(source, fixture.schedule, &[], &[])).unwrap();
    assert_eq!(transition.extension, source.predecessor.extension());
    assert_eq!(
        &transition.note_log,
        source.predecessor.private_note_log_state()
    );
    assert!(transition.notes.is_empty() && transition.nullifiers.is_empty());
}

#[test]
fn activation_installs_the_empty_state_and_the_next_cut_takes_registrations() {
    let activation = Tsp2CutTransition::activation().unwrap();
    assert!(activation.records.is_empty() && activation.notes.is_empty());
    assert!(activation.registry_update.is_none() && activation.nullifier_update.is_none());
    assert_eq!(activation.lane.confidential_atoms(), 0);
    assert_eq!(
        Tsp2CutTransition::activation().unwrap().extension,
        activation.extension,
        "every node installs the same state"
    );

    let state = chain_state(100, &activation.extension);
    let head = FinalizedHead::test_head(
        hash(0x31),
        state.protocol_version(),
        state.height(),
        hash(0x32),
        state.root(),
        hash(0x33),
        state.params_hash(),
    );
    let record = Tsp2StateRecord::for_finalized_state(
        head,
        &state,
        activation.extension,
        activation.note_log.clone(),
    )
    .unwrap();

    let account = wallet_account(SENDER_ENTROPY);
    let registration = admitted(&account, &record);
    let registrations = [&registration];
    let store = Tsp2RecipientRegistryMemoryNodeStore::default();
    let next = Tsp2CutTransition::apply(Tsp2CutInput {
        predecessor: &record,
        registry: &activation.registry,
        lane: activation.lane,
        reader: &store,
        schedule: q1_schedule(),
        registrations: &registrations,
        transfers: &[],
        enters: &[],
        exits: &[],
    })
    .unwrap();
    assert_eq!(next.records.len(), 1);
    assert_eq!(next.records[0].record_index, 0);
    assert!(next.notes.is_empty());
    assert_eq!(next.lane.confidential_atoms(), 0);

    // A valid registration for a different rule set stays out of this cut.
    let other_rules = hash(0x77);
    let elsewhere = funded_authorization(
        account
            .registration(other_rules, [0x5b; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
            .unwrap(),
        record.protocol_version(),
        record.height() + 1,
    )
    .unwrap();
    let refused = Tsp2CutTransition::apply(Tsp2CutInput {
        predecessor: &record,
        registry: &activation.registry,
        lane: activation.lane,
        reader: &store,
        schedule: q1_schedule(),
        registrations: &[&elsewhere],
        transfers: &[],
        enters: &[],
        exits: &[],
    });
    assert!(matches!(refused, Err(Tsp2CutTransitionError::Registry(_))));
}

/// A registration enters a cut only through its verified signature for one chain and ruleset.
#[test]
fn only_a_valid_signature_for_this_chain_and_rules_admits_a_registration() {
    let account = wallet_account(SENDER_ENTROPY);
    let rules = hash(0x30);
    let chain = Hash384(CHAIN_ID);
    let signed = account
        .registration(rules, [0x5c; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
        .unwrap();
    let admitted = funded_authorization(signed.clone(), 2, 2).unwrap();
    assert_eq!(admitted.owner(), account.owner());
    assert_eq!(admitted.authorization_id(), signed.id());
    assert_ne!(admitted.id(), signed.id());
    assert!(signed.verify_for(chain, rules).is_ok());

    assert!(signed.verify_for(hash(0x41), rules).is_err());
    assert!(signed.verify_for(chain, hash(0x42)).is_err());
    let mut bytes = signed.encode();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let forged = crate::tsp2::Tsp2RecipientRegistryAuthorization::from_bytes(&bytes).unwrap();
    assert_ne!(
        forged.id(),
        signed.id(),
        "the identifier covers the signature"
    );
    assert!(funded_authorization(forged, 2, 2).is_err());
}
