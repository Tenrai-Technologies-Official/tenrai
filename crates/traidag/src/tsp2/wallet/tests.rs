use rand_core::OsRng;

use super::*;
use crate::tsp2::{
    note_opening::{Tsp2NoteBlinding, Tsp2NoteOpening},
    private_note_log::Tsp2PrivateNoteLogEntry,
    tsp2_test_creation_lineage,
};

const CHAIN_ID: [u8; 48] = [0x31; 48];

fn account(entropy: u8, index: u32) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[entropy; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &CHAIN_ID, index).unwrap())
        .unwrap()
}

/// A note of `value` sealed to `to`, as its log entry and capsule bytes.
fn note_for(
    to: &Tsp2WalletAccount,
    value: u128,
    marker: u8,
) -> (Tsp2PrivateNoteLogEntryBytes, Vec<u8>) {
    let creation =
        Tsp2NoteCommitmentContext::for_test(Hash384(CHAIN_ID), Hash384([0x44; 48])).unwrap();
    let record = to.recipient_record();
    let opening = Tsp2NoteOpening::new(
        creation,
        Hash384([marker; 48]),
        value,
        record.digest_for_owner(to.owner()).unwrap(),
        record.owner_auth_commitment(),
        Tsp2NoteBlinding::from_rng(&mut OsRng),
    )
    .unwrap();
    let commitment = opening.commitment().unwrap().as_hash384();
    let context = Tsp2CapsuleContext::new(creation, commitment).unwrap();
    let capsule = Tsp2Capsule::seal(context, &opening, to.owner(), record, &mut OsRng).unwrap();
    let entry = Tsp2PrivateNoteLogEntry::new(
        commitment,
        capsule.digest(context).unwrap(),
        tsp2_test_creation_lineage(marker),
    )
    .unwrap();
    (
        Tsp2PrivateNoteLogEntryBytes::from_entry(entry),
        capsule.canonical_bytes().to_vec(),
    )
}

#[test]
fn an_account_is_named_by_its_registration_key_and_signs_its_record() {
    let first = account(0x11, 0);
    let again = account(0x11, 0);
    let other = account(0x11, 1);
    assert_eq!(first.owner(), again.owner());
    assert_eq!(first.recipient_record(), again.recipient_record());
    assert_ne!(first.owner(), other.owner());
    assert_ne!(first.recipient_record(), other.recipient_record());
    let registration = first.registration(Hash384([0x52; 48]), [7; 32]).unwrap();
    registration.verify().unwrap();
    assert_eq!(registration.owner(), first.owner());
    assert_eq!(registration.record(), first.recipient_record());
}

#[test]
fn only_the_owner_opens_a_note_and_derives_its_nullifier() {
    let owner = account(0x11, 0);
    let other = account(0x11, 1);
    let (entry, capsule) = note_for(&owner, 5_000, 0x61);
    let note = owner.open_note(7, &entry, &capsule).unwrap().unwrap();
    assert_eq!(note.value_atoms(), 5_000);
    assert_eq!(note.leaf_index(), 7);
    assert!(other.open_note(7, &entry, &capsule).unwrap().is_none());
    let elsewhere = owner.open_note(8, &entry, &capsule).unwrap().unwrap();
    assert_ne!(
        elsewhere.nullifier(),
        note.nullifier(),
        "the nullifier binds the leaf"
    );
}

#[test]
fn a_log_entry_for_another_capsule_is_refused() {
    let owner = account(0x11, 0);
    let (entry, _) = note_for(&owner, 5_000, 0x61);
    let (_, other_capsule) = note_for(&owner, 5_000, 0x62);
    assert_eq!(
        owner.open_note(0, &entry, &other_capsule).unwrap_err(),
        Tsp2WalletError::CapsuleMismatch
    );
    assert_eq!(
        owner.open_note(0, &entry, &other_capsule[1..]).unwrap_err(),
        Tsp2WalletError::MalformedCapsule
    );
}

#[test]
fn the_wallet_keeps_its_notes_and_drops_spent_ones() {
    let first = account(0x11, 0);
    let second = account(0x11, 1);
    let stranger = account(0x12, 0);
    let mut notes = Tsp2WalletNotes::empty();
    let log = [
        note_for(&first, 1_000, 0x61),
        note_for(&stranger, 9_000, 0x62),
        note_for(&second, 2_000, 0x63),
        note_for(&first, 3_000, 0x64),
    ];
    for (entry, capsule) in &log {
        notes.scan(&[&first, &second], entry, capsule).unwrap();
    }
    assert_eq!(notes.next_leaf_index(), 4);
    assert_eq!(notes.balance_atoms(0), 4_000);
    assert_eq!(notes.balance_atoms(1), 2_000);
    assert_eq!(
        notes
            .notes()
            .map(|note| note.leaf_index())
            .collect::<Vec<_>>(),
        [0, 2, 3]
    );
    for note in notes.notes() {
        notes
            .tracker()
            .membership_witness(note.leaf_index())
            .expect("every own note has a current path");
    }
    let spent = notes.note(3).unwrap().nullifier();
    assert_eq!(notes.spend(&[spent]), 1);
    assert_eq!(notes.balance_atoms(0), 1_000);
    assert!(notes.tracker().membership_witness(3).is_err());
}

#[test]
fn unused_statement_sources_match_exact_own_nullifiers_and_cardinality() {
    let first = account(0x11, 0);
    let second = account(0x11, 1);
    let mut notes = Tsp2WalletNotes::empty();
    for (entry, capsule) in [
        note_for(&first, 1_000, 0x71),
        note_for(&second, 2_000, 0x72),
        note_for(&first, 3_000, 0x73),
    ] {
        notes.scan(&[&first, &second], &entry, &capsule).unwrap();
    }
    let first_nullifier = notes.note(0).unwrap().nullifier();
    let other_nullifier = notes.note(1).unwrap().nullifier();
    let last_nullifier = notes.note(2).unwrap().nullifier();
    assert!(notes.unspent_sources_match(0, &[0], &[first_nullifier]));
    assert!(notes.unspent_sources_match(0, &[2, 0], &[first_nullifier, last_nullifier]));
    assert!(!notes.unspent_sources_match(0, &[], &[]));
    assert!(!notes.unspent_sources_match(0, &[0], &[last_nullifier]));
    assert!(!notes.unspent_sources_match(0, &[0, 2], &[first_nullifier]));
    assert!(!notes.unspent_sources_match(0, &[0, 0], &[first_nullifier, first_nullifier]));
    assert!(!notes.unspent_sources_match(0, &[1], &[other_nullifier]));
    assert!(!notes.unspent_sources_match(0, &[0, 1], &[first_nullifier, other_nullifier]));
    assert!(!notes.unspent_sources_match(0, &[3], &[first_nullifier]));
    notes.spend(&[first_nullifier]);
    assert!(!notes.unspent_sources_match(0, &[0], &[first_nullifier]));
    assert!(!notes.unspent_sources_match(0, &[0, 2], &[first_nullifier, last_nullifier]));
    assert!(notes.unspent_sources_match(0, &[2], &[last_nullifier]));
}
