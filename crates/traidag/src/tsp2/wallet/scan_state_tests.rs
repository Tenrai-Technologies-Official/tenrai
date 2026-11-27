use rand_core::OsRng;

use super::*;
use crate::tsp2::{
    Tsp2NoteCommitmentContext,
    capsule::{Tsp2Capsule, Tsp2CapsuleContext},
    note_opening::{Tsp2NoteBlinding, Tsp2NoteOpening},
    private_note_log::Tsp2PrivateNoteLogEntry,
    tsp2_test_creation_lineage,
};
use crate::{Network, compiled_trusted_genesis_finality_bundle};

fn bundle() -> TrustedGenesisFinalityBundle {
    compiled_trusted_genesis_finality_bundle(Network::Development).unwrap()
}

fn account(entropy: u8, index: u32) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[entropy; 32], "").unwrap();
    let chain_id = bundle().rules().chain_id();
    Tsp2WalletAccount::new(
        tenrai_auth::derive_tsp2_account_keys(&root, chain_id.as_bytes(), index).unwrap(),
    )
    .unwrap()
}

/// A note of `value` sealed to `to`, as its log entry and capsule bytes.
fn note_for(
    to: &Tsp2WalletAccount,
    value: u128,
    marker: u8,
) -> (Tsp2PrivateNoteLogEntryBytes, Vec<u8>) {
    let creation = Tsp2NoteCommitmentContext::for_test(to.chain_id(), Hash384([0x44; 48])).unwrap();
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

/// A log of `count` notes: every third belongs to `owner`, the others to `other`.
fn log(
    owner: &Tsp2WalletAccount,
    other: &Tsp2WalletAccount,
    count: u8,
) -> Vec<(Tsp2PrivateNoteLogEntryBytes, Vec<u8>)> {
    (0..count)
        .map(|marker| {
            let to = if marker % 3 == 0 { owner } else { other };
            note_for(to, 1_000_000 + u128::from(marker), marker + 1)
        })
        .collect()
}

fn scanned(
    owner: &Tsp2WalletAccount,
    rows: &[(Tsp2PrivateNoteLogEntryBytes, Vec<u8>)],
) -> Tsp2ScanState {
    let mut state = Tsp2ScanState::new(bundle()).unwrap();
    for (entry, capsule) in rows {
        state.notes_mut().scan(&[owner], entry, capsule).unwrap();
    }
    state
}

fn same_notes(first: &Tsp2ScanState, second: &Tsp2ScanState) {
    let list = |state: &Tsp2ScanState| {
        state
            .notes()
            .notes()
            .map(|note| (note.leaf_index(), note.value_atoms(), note.nullifier()))
            .collect::<Vec<_>>()
    };
    assert_eq!(list(first), list(second));
    assert!(first.notes().tracker().state() == second.notes().tracker().state());
    for note in first.notes().notes() {
        assert!(
            first
                .notes()
                .tracker()
                .membership_witness(note.leaf_index())
                .unwrap()
                == second
                    .notes()
                    .tracker()
                    .membership_witness(note.leaf_index())
                    .unwrap()
        );
    }
}

#[test]
fn a_sealed_state_comes_back_whole_and_scans_on_as_if_it_never_stopped() {
    let owner = account(0x11, 0);
    let other = account(0x22, 0);
    let rows = log(&owner, &other, 12);

    let mut state = scanned(&owner, &rows[..7]);
    state.checked_height = 55;
    let sealed = state.seal(&owner, &mut OsRng).unwrap();
    let mut restored = Tsp2ScanState::unseal(bundle(), &owner, &sealed).unwrap();
    assert_eq!(restored.checked_height(), 55);
    assert_eq!(restored.finality().anchor(), state.finality().anchor());
    same_notes(&state, &restored);
    assert_eq!(
        restored.notes().balance_atoms(0),
        state.notes().balance_atoms(0)
    );

    for (entry, capsule) in &rows[7..] {
        restored
            .notes_mut()
            .scan(&[&owner], entry, capsule)
            .unwrap();
    }
    same_notes(&scanned(&owner, &rows), &restored);
}

#[test]
fn a_spent_note_stays_gone_after_a_restart() {
    let owner = account(0x11, 0);
    let other = account(0x22, 0);
    let mut state = scanned(&owner, &log(&owner, &other, 9));
    let first = state.notes().notes().next().unwrap();
    let (leaf, nullifier) = (first.leaf_index(), first.nullifier());
    assert_eq!(state.notes_mut().spend(&[nullifier]), 1);
    let sealed = state.seal(&owner, &mut OsRng).unwrap();
    let restored = Tsp2ScanState::unseal(bundle(), &owner, &sealed).unwrap();
    assert!(restored.notes().note(leaf).is_none());
    assert_eq!(restored.notes().notes().count(), 2);
}

#[test]
fn only_the_same_account_opens_the_state() {
    let owner = account(0x11, 0);
    let sealed = scanned(&owner, &log(&owner, &account(0x22, 0), 4))
        .seal(&owner, &mut OsRng)
        .unwrap();
    for stranger in [account(0x22, 0), account(0x11, 1)] {
        assert!(matches!(
            Tsp2ScanState::unseal(bundle(), &stranger, &sealed),
            Err(Tsp2WalletError::SealedState)
        ));
    }
}

#[test]
fn a_changed_or_cut_file_is_refused() {
    let owner = account(0x11, 0);
    let sealed = scanned(&owner, &log(&owner, &account(0x22, 0), 4))
        .seal(&owner, &mut OsRng)
        .unwrap();
    for position in [
        0,
        MAGIC.len(),
        HEADER_BYTES,
        HEADER_BYTES + 30,
        sealed.len() - 1,
    ] {
        let mut changed = sealed.clone();
        changed[position] ^= 1;
        assert!(matches!(
            Tsp2ScanState::unseal(bundle(), &owner, &changed),
            Err(Tsp2WalletError::SealedState)
        ));
    }
    assert!(matches!(
        Tsp2ScanState::unseal(bundle(), &owner, &sealed[..sealed.len() - 1]),
        Err(Tsp2WalletError::SealedState)
    ));
    assert!(matches!(
        Tsp2ScanState::unseal(bundle(), &owner, b"TRAI"),
        Err(Tsp2WalletError::SealedState)
    ));
}

/// Seals `plaintext` as the account itself would, to show what `decode` refuses even from a file
/// with a valid seal.
fn seal_raw(account: &Tsp2WalletAccount, plaintext: &[u8]) -> Vec<u8> {
    let sealed = seal_state(
        &seal_key(account),
        seal_context(account).as_bytes(),
        plaintext,
        &mut OsRng,
    );
    [MAGIC.as_slice(), &FORMAT.to_be_bytes(), &sealed].concat()
}

#[test]
fn opening_checks_again_what_the_seal_does_not_prove() {
    let owner = account(0x11, 0);
    let state = scanned(&owner, &log(&owner, &account(0x22, 0), 6));
    let plain = state.encode().unwrap();
    assert!(Tsp2ScanState::unseal(bundle(), &owner, &seal_raw(&owner, &plain)).is_ok());

    let notes_start = 48
        + FINALIZED_HEAD_RECORD_BYTES
        + STATE_COMMITMENT_BYTES
        + 8
        + 48
        + 8
        + 8
        + TSP2_NOTE_TREE_STATE_BYTES
        + 4;
    let refused = |plaintext: Vec<u8>| {
        assert!(matches!(
            Tsp2ScanState::unseal(bundle(), &owner, &seal_raw(&owner, &plaintext)),
            Err(Tsp2WalletError::MalformedState
                | Tsp2WalletError::MalformedCapsule
                | Tsp2WalletError::CapsuleMismatch
                | Tsp2WalletError::MalformedEntry
                | Tsp2WalletError::Finality(_)
                | Tsp2WalletError::Nullifier)
        ));
    };

    // Another genesis.
    let mut other_genesis = plain.clone();
    other_genesis[0] ^= 1;
    refused(other_genesis);

    // A saved anchor that is not this genesis's head and state.
    let mut other_anchor = plain.clone();
    other_anchor[48 + FINALIZED_HEAD_RECORD_BYTES + STATE_COMMITMENT_BYTES - 1] ^= 1;
    refused(other_anchor);

    // A note at another leaf: the nullifier and the path no longer fit.
    let mut other_leaf = plain.clone();
    other_leaf[notes_start + 7] ^= 1;
    refused(other_leaf);

    // A path with one wrong sibling.
    let first_note_end = notes_start
        + 8
        + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES
        + 4
        + state.notes().notes().next().unwrap().capsule_bytes().len()
        + NOTE_TREE_LEVELS * 48;
    let mut other_path = plain.clone();
    other_path[first_note_end - 1] ^= 1;
    refused(other_path);

    // A capsule that no longer matches its entry.
    let mut other_capsule = plain.clone();
    other_capsule[notes_start + 8 + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES + 4 + 40] ^= 1;
    refused(other_capsule);

    // A saved state with a note of another account.
    let stranger = account(0x22, 0);
    let foreign = scanned(&stranger, &log(&stranger, &owner, 3));
    refused(foreign.encode().unwrap());

    // Bytes left over.
    let mut longer = plain.clone();
    longer.push(0);
    refused(longer);
}

#[test]
fn the_proven_nullifier_root_comes_back_with_the_state() {
    let owner = account(0x11, 0);
    let rows = log(&owner, &account(0x22, 0), 12);
    let mut state = scanned(&owner, &rows);
    assert_eq!(state.nullifier_root(), Tsp2NullifierSet::empty().root());
    let proven = Hash384([0x5A; 48]);
    state.nullifier_root = proven;
    let sealed = state.seal(&owner, &mut OsRng).unwrap();
    let mut restored = Tsp2ScanState::unseal(bundle(), &owner, &sealed).unwrap();
    assert_eq!(restored.nullifier_root(), proven);
    restored.restart();
    assert_eq!(restored.nullifier_root(), Tsp2NullifierSet::empty().root());
}

#[test]
fn the_mark_shows_a_state_that_was_put_back() {
    let owner = account(0x11, 0);
    let mut state = scanned(&owner, &log(&owner, &account(0x22, 0), 3));
    state.checked_height = 40;
    let older = state.seal(&owner, &mut OsRng).unwrap();
    let older_mark = state.mark(&owner);
    state.checked_height = 90;
    let newer = state.seal(&owner, &mut OsRng).unwrap();
    let mark = state.mark(&owner);

    let current = Tsp2ScanState::unseal(bundle(), &owner, &newer).unwrap();
    assert_eq!(current.freshness(&owner, &mark), Tsp2ScanFreshness::Current);
    assert_eq!(
        current.freshness(&owner, &older_mark),
        Tsp2ScanFreshness::Current
    );

    let put_back = Tsp2ScanState::unseal(bundle(), &owner, &older).unwrap();
    assert_eq!(
        put_back.freshness(&owner, &mark),
        Tsp2ScanFreshness::RolledBack { height: 90 }
    );

    // A mark another account made, a changed one and none at all say nothing.
    let stranger = account(0x22, 0);
    let foreign = Tsp2ScanState::new(bundle()).unwrap().mark(&stranger);
    assert_eq!(
        current.freshness(&owner, &foreign),
        Tsp2ScanFreshness::Unknown
    );
    let mut changed = mark;
    changed[0] ^= 1;
    assert_eq!(
        put_back.freshness(&owner, &changed),
        Tsp2ScanFreshness::Unknown
    );
    assert_eq!(current.freshness(&owner, &[]), Tsp2ScanFreshness::Unknown);
}

#[test]
fn a_rescan_forgets_the_notes_and_keeps_the_verified_anchor() {
    let owner = account(0x11, 0);
    let mut state = scanned(&owner, &log(&owner, &account(0x22, 0), 6));
    state.checked_height = 9;
    let anchor = state.finality().anchor();
    assert!(!state.starts_from_the_beginning());
    state.restart();
    assert!(state.starts_from_the_beginning());
    assert_eq!(state.notes().notes().count(), 0);
    assert_eq!(state.finality().anchor(), anchor);
}
