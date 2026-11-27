use super::*;
use crate::tsp2::{
    note_opening::{Tsp2NoteBlinding, Tsp2NoteOpening},
    private_note_log::Tsp2PrivateNoteLogEntry,
    tsp2_test_creation_lineage,
    wallet::Tsp2WalletAccount,
};
use rand_core::OsRng;

const CHAIN: Hash384 = Hash384([0x31; 48]);

fn account() -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[0x11; 32], "").unwrap();
    Tsp2WalletAccount::new(
        tenrai_auth::derive_tsp2_account_keys(&root, CHAIN.as_bytes(), 0).unwrap(),
    )
    .unwrap()
}

fn row(account: &Tsp2WalletAccount, marker: u8) -> (Tsp2PrivateNoteLogEntry, Vec<u8>) {
    let creation = Tsp2NoteCommitmentContext::for_test(CHAIN, Hash384([0x44; 48])).unwrap();
    let record = account.recipient_record();
    let opening = Tsp2NoteOpening::new(
        creation,
        Hash384([marker; 48]),
        100_000,
        record.digest_for_owner(account.owner()).unwrap(),
        record.owner_auth_commitment(),
        Tsp2NoteBlinding::from_rng(&mut OsRng),
    )
    .unwrap();
    let commitment = opening.commitment().unwrap().as_hash384();
    let context = Tsp2CapsuleContext::new(creation, commitment).unwrap();
    let capsule =
        Tsp2Capsule::seal(context, &opening, account.owner(), record, &mut OsRng).unwrap();
    let entry = Tsp2PrivateNoteLogEntry::new(
        commitment,
        capsule.digest(context).unwrap(),
        tsp2_test_creation_lineage(marker),
    )
    .unwrap();
    let mut row = entry.canonical_bytes().to_vec();
    row.extend_from_slice(capsule.canonical_bytes());
    (entry, row)
}

#[test]
fn replay_requires_every_entry_in_order_and_exact_capsules() {
    let account = account();
    let (first, bytes) = row(&account, 0x61);
    let (second, other) = row(&account, 0x62);
    let mut expected = Tsp2PrivateNoteLogState::empty();
    expected.append(first).unwrap();
    expected.append(second).unwrap();
    let mut replay = Tsp2NoteLogReplay::default();
    assert!(
        !replay.matches(&expected),
        "missing prefix is not a valid empty balance"
    );
    assert!(
        replay
            .accept(CHAIN, snapshot_note_row_key(1), &other)
            .is_err()
    );
    replay
        .accept(CHAIN, snapshot_note_row_key(0), &bytes)
        .unwrap();
    assert!(
        !replay.matches(&expected),
        "truncation is not a complete certified log"
    );
    assert!(
        replay
            .accept(CHAIN, snapshot_note_row_key(0), &bytes)
            .is_err()
    );
    replay
        .accept(CHAIN, snapshot_note_row_key(1), &other)
        .unwrap();
    assert!(replay.matches(&expected));
    let mut changed = expected.clone();
    changed.append(first).unwrap();
    assert!(
        !replay.matches(&changed),
        "a different committed cursor/root is refused"
    );
}

#[test]
fn wrong_chain_replaced_capsule_and_changed_ciphertext_are_refused() {
    let account = account();
    let (_, bytes) = row(&account, 0x61);
    let (_, other) = row(&account, 0x62);
    let key = snapshot_note_row_key(0);
    let check = |bytes: &[u8]| {
        Tsp2NoteLogReplay::default()
            .accept(CHAIN, key, bytes)
            .is_err()
    };
    assert!(check(&bytes[..bytes.len() - 1]));
    let mut replaced = bytes.clone();
    replaced[TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES..]
        .copy_from_slice(&other[TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES..]);
    assert!(check(&replaced));
    let mut changed = bytes.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert!(check(&changed));
    assert!(
        Tsp2NoteLogReplay::default()
            .accept(Hash384([0x32; 48]), key, &bytes)
            .is_err(),
        "another network cannot donate its capsules",
    );
}

#[test]
fn replay_matches_across_an_immutable_segment_boundary() {
    let account = account();
    let (entry, row) = row(&account, 0x61);
    let mut expected = Tsp2PrivateNoteLogState::empty();
    let mut replay = Tsp2NoteLogReplay::default();
    for index in 0..257 {
        expected.append(entry).unwrap();
        replay
            .accept(CHAIN, snapshot_note_row_key(index), &row)
            .unwrap();
    }
    assert!(
        replay.matches(&expected),
        "sealed MMR segment plus partial tail are bound"
    );
}
