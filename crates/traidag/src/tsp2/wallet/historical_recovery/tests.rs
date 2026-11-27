use super::*;
use crate::tsp2::{
    Tsp2NoteCommitmentContext,
    capsule::{Tsp2Capsule, Tsp2CapsuleContext},
    note_opening::{Tsp2NoteBlinding, Tsp2NoteOpening},
    private_note_log::Tsp2PrivateNoteLogEntry,
    tsp2_test_creation_lineage,
};
use rand_core::OsRng;
use std::collections::BTreeMap;

fn account(entropy: u8) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[entropy; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap())
        .unwrap()
}

fn note(account: &Tsp2WalletAccount, index: u64) -> (Tsp2PrivateNoteLogEntryBytes, Vec<u8>) {
    let context = Tsp2NoteCommitmentContext::for_test(Hash384([7; 48]), Hash384([8; 48])).unwrap();
    let record = account.recipient_record();
    let mut nonce = [9; 48];
    nonce[..8].copy_from_slice(&index.to_be_bytes());
    let opening = Tsp2NoteOpening::new(
        context,
        Hash384(nonce),
        1_000,
        record.digest_for_owner(account.owner()).unwrap(),
        record.owner_auth_commitment(),
        Tsp2NoteBlinding::from_rng(&mut OsRng),
    )
    .unwrap();
    let commitment = opening.commitment().unwrap().as_hash384();
    let capsule_context = Tsp2CapsuleContext::new(context, commitment).unwrap();
    let capsule = Tsp2Capsule::seal(
        capsule_context,
        &opening,
        account.owner(),
        record,
        &mut OsRng,
    )
    .unwrap();
    let entry = Tsp2PrivateNoteLogEntry::new(
        commitment,
        capsule.digest(capsule_context).unwrap(),
        tsp2_test_creation_lineage(7),
    )
    .unwrap();
    (
        Tsp2PrivateNoteLogEntryBytes::from_entry(entry),
        capsule.canonical_bytes().to_vec(),
    )
}

/// A recovery, the note log rows it reads and the nullifier keys of the notes spent among them.
type Fixture = (
    Tsp2HistoricalRecovery,
    Vec<(Tsp2PrivateNoteLogEntryBytes, Vec<u8>)>,
    Vec<Hash384>,
);

fn fixture(account: &Tsp2WalletAccount, rows: u64) -> Fixture {
    let log: Vec<_> = (0..rows).map(|index| note(account, index)).collect();
    let mut target = Tsp2NoteTreeState::empty();
    let mut spent = Vec::new();
    for (index, (entry, capsule)) in log.iter().enumerate() {
        let row = entry.entry();
        target
            .append(
                row.note_commitment(),
                row.capsule_digest(),
                row.creation_lineage().commitment(),
            )
            .unwrap();
        if index != 1 && index + 1 != log.len() {
            let opened = account
                .open_note(index as u64, entry, capsule)
                .unwrap()
                .unwrap();
            spent.push(Tsp2NullifierKeyRootCheck::key_of(opened.nullifier()));
        }
    }
    spent.sort_unstable();
    let mut root = Tsp2NullifierKeyRootCheck::default();
    root.insert_keys(&spent).unwrap();
    let binding = Tsp2LocalScanBinding {
        anchor: Hash384([1; 48]),
        note_root: target.tree_root(),
        nullifier_root: root.root().unwrap(),
        generation: Hash384([4; 48]),
    };
    let recovery = Tsp2HistoricalRecovery {
        binding,
        height: 9,
        target,
        count: rows,
        first: Tsp2NoteTreeState::empty(),
        candidates: Vec::with_capacity(PAGE),
        written: 0,
        ciphertext: None,
        sort: None,
        join: None,
        survivors: None,
        notes: None,
        phase: Phase::Gather,
        pending: None,
        pending_notes: std::collections::VecDeque::new(),
        paged: None,
        replay_tree: Tsp2NoteTreeState::empty(),
        replay_rows: Vec::new(),
        retained: Vec::new(),
        change: None,
        spends_verified: false,
    };
    (recovery, log, spent)
}

fn address(page: Tsp2LocalScanPage) -> (u8, u16, u64) {
    (page.order as u8, page.pass, page.index)
}

fn scan(
    mut recovery: Tsp2HistoricalRecovery,
    account: &Tsp2WalletAccount,
    log: &[(Tsp2PrivateNoteLogEntryBytes, Vec<u8>)],
    spent: &[Hash384],
    maximum_live: usize,
) -> (Tsp2WalletNotes, Vec<u64>) {
    let mut disk = BTreeMap::<_, Vec<u8>>::new();
    let mut remote_cursors = Vec::new();
    while let Some(request) = recovery.next(account).unwrap() {
        assert!(recovery.candidates.len() <= PAGE);
        assert!(recovery.pending_notes.len() <= 512);
        if recovery.phase != Phase::Replay {
            assert!(
                recovery.notes.is_none(),
                "no owned opening/path before the certified join"
            );
        } else {
            assert!(recovery.notes.as_ref().unwrap().notes().count() <= maximum_live);
        }
        match request {
            Tsp2HistoricalRequest::Inventory => panic!("legacy fixture requested paged inventory"),
            Tsp2HistoricalRequest::Notes { from } => {
                remote_cursors.push(from);
                let rows: Vec<_> = log
                    .iter()
                    .enumerate()
                    .skip(from as usize)
                    .take(512)
                    .map(|(index, (entry, capsule))| Tsp2ServedNote {
                        leaf_index: index as u64,
                        entry: entry.canonical_bytes().to_vec(),
                        capsule: capsule.clone(),
                    })
                    .collect();
                recovery.take_notes(&rows).unwrap();
            }
            Tsp2HistoricalRequest::Keys { at_height, after } => {
                let keys: Vec<_> = spent
                    .iter()
                    .copied()
                    .filter(|key| after.is_none_or(|after| *key > after))
                    .take(128)
                    .collect();
                let next = (keys.len() == 128).then(|| *keys.last().unwrap());
                recovery.take_keys(at_height, &keys, next).unwrap();
            }
            Tsp2HistoricalRequest::Read(page) => {
                recovery
                    .take_read(account, disk.get(&address(page)).unwrap())
                    .unwrap();
            }
            Tsp2HistoricalRequest::Write(page) => {
                let sealed = recovery.write_bytes(account, &mut OsRng).unwrap().to_vec();
                assert!(sealed.len() <= super::super::local_pages::TSP2_LOCAL_SCAN_MAX_SEALED_PAGE);
                disk.insert(address(page), sealed);
                recovery.written().unwrap();
            }
        }
    }
    (recovery.into_notes().unwrap(), remote_cursors)
}

#[test]
fn historical_owned_openings_never_accumulate_before_certified_spend_join() {
    let account = account(39);
    let (recovery, log, spent) = fixture(&account, 513);
    let target = recovery.target.clone();
    let (notes, cursors) = scan(recovery, &account, &log, &spent, 2);
    assert_eq!(cursors, [0, 512, 0, 512]);
    assert!(notes.tracker().state() == &target);
    assert_eq!(
        notes
            .notes()
            .map(|note| note.leaf_index())
            .collect::<Vec<_>>(),
        [1, 512]
    );
    assert_eq!(notes.balance_atoms(0), 2_000);
    for note in notes.notes() {
        notes
            .tracker()
            .membership_witness(note.leaf_index())
            .unwrap();
    }
}

#[test]
fn public_remote_note_cursors_are_identical_for_dense_sparse_and_absent_ownership() {
    let dense = account(40);
    let sparse = account(41);
    let absent = account(42);
    let mut log = Vec::new();
    let mut target = Tsp2NoteTreeState::empty();
    let mut spent = Vec::new();
    for index in 0..513 {
        let owner = if index % 3 == 0 { &sparse } else { &dense };
        let (entry, capsule) = note(owner, index);
        let row = entry.entry();
        target
            .append(
                row.note_commitment(),
                row.capsule_digest(),
                row.creation_lineage().commitment(),
            )
            .unwrap();
        if index % 3 == 0 && index != 0 {
            let opened = owner.open_note(index, &entry, &capsule).unwrap().unwrap();
            spent.push(Tsp2NullifierKeyRootCheck::key_of(opened.nullifier()));
        }
        log.push((entry, capsule));
    }
    spent.sort_unstable();
    let mut root = Tsp2NullifierKeyRootCheck::default();
    root.insert_keys(&spent).unwrap();
    let binding = Tsp2LocalScanBinding {
        anchor: Hash384([1; 48]),
        note_root: target.tree_root(),
        nullifier_root: root.root().unwrap(),
        generation: Hash384([4; 48]),
    };
    for (owner, live) in [(&dense, 342), (&sparse, 1), (&absent, 0)] {
        let recovery = Tsp2HistoricalRecovery {
            binding,
            height: 9,
            target: target.clone(),
            count: 513,
            first: Tsp2NoteTreeState::empty(),
            candidates: Vec::with_capacity(PAGE),
            written: 0,
            ciphertext: None,
            sort: None,
            join: None,
            survivors: None,
            notes: None,
            phase: Phase::Gather,
            pending: None,
            pending_notes: std::collections::VecDeque::new(),
            paged: None,
            replay_tree: Tsp2NoteTreeState::empty(),
            replay_rows: Vec::new(),
            retained: Vec::new(),
            change: None,
            spends_verified: false,
        };
        let (notes, cursors) = scan(recovery, owner, &log, &spent, live);
        assert_eq!(
            cursors,
            [0, 512, 0, 512],
            "network cursors never name a selected leaf"
        );
        assert_eq!(notes.notes().count(), live);
    }
}

#[test]
fn malformed_or_missing_first_pass_data_cannot_produce_a_recovered_inventory() {
    let account = account(39);
    let (mut recovery, log, _) = fixture(&account, 3);
    recovery.next(&account).unwrap();
    let omitted = [Tsp2ServedNote {
        leaf_index: 1,
        entry: log[1].0.canonical_bytes().to_vec(),
        capsule: log[1].1.clone(),
    }];
    assert!(recovery.take_notes(&omitted).is_err());
    let mut tampered = log[0].1.clone();
    tampered[0] ^= 1;
    let changed = [Tsp2ServedNote {
        leaf_index: 0,
        entry: log[0].0.canonical_bytes().to_vec(),
        capsule: tampered,
    }];
    recovery.take_notes(&changed).unwrap();
    assert!(recovery.next(&account).is_err());
    assert!(recovery.into_notes().is_err());
}
