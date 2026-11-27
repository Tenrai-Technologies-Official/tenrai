use super::*;
use crate::tsp2::{
    TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2NoteCommitmentContext, Tsp2NoteNullifier,
    Tsp2NullifierSet, Tsp2NullifierSetOverlayLimits, Tsp2StateExtension, Tsp2StateRecord,
    capsule::{Tsp2Capsule, Tsp2CapsuleContext},
    note_opening::{Tsp2NoteBlinding, Tsp2NoteOpening},
    nullifier_set::Tsp2NullifierSetMemoryNodeStore,
    private_note_log::{Tsp2PrivateNoteLogEntry, Tsp2PrivateNoteLogState},
    recipient_registry_bundle::Tsp2RecipientRegistryBundleState,
    tsp2_test_creation_lineage,
};
use crate::{FinalizedHead, StateCommitment, ValueRoot, pos::PendingExitQueue};
use rand_core::OsRng;
use std::collections::{BTreeMap, BTreeSet};

fn hash(n: u8) -> Hash384 {
    Hash384([n; 48])
}
fn account(n: u8) -> Tsp2WalletAccount {
    let root = tenrai_auth::WalletRoot::new(&[n; 32], "").unwrap();
    Tsp2WalletAccount::new(tenrai_auth::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap())
        .unwrap()
}
fn row(owner: &Tsp2WalletAccount, leaf: u64) -> Tsp2ServedNote {
    let creation = Tsp2NoteCommitmentContext::for_test(hash(7), hash(44)).unwrap();
    let mut id = [2; 48];
    id[..8].copy_from_slice(&leaf.to_be_bytes());
    let opening = Tsp2NoteOpening::new(
        creation,
        Hash384(id),
        50_000 + u128::from(leaf),
        owner
            .recipient_record()
            .digest_for_owner(owner.owner())
            .unwrap(),
        owner.recipient_record().owner_auth_commitment(),
        Tsp2NoteBlinding::from_rng(&mut OsRng),
    )
    .unwrap();
    let commitment = opening.commitment().unwrap().as_hash384();
    let context = Tsp2CapsuleContext::new(creation, commitment).unwrap();
    let capsule = Tsp2Capsule::seal(
        context,
        &opening,
        owner.owner(),
        owner.recipient_record(),
        &mut OsRng,
    )
    .unwrap();
    let entry = Tsp2PrivateNoteLogEntry::new(
        commitment,
        capsule.digest(context).unwrap(),
        tsp2_test_creation_lineage((leaf % 251 + 1) as u8),
    )
    .unwrap();
    Tsp2ServedNote {
        leaf_index: leaf,
        entry: Tsp2PrivateNoteLogEntryBytes::from_entry(entry)
            .canonical_bytes()
            .to_vec(),
        capsule: capsule.canonical_bytes().to_vec(),
    }
}
// These fixtures test restart binding with a structural anchor.
// Production callers must authenticate it before calling `from_checkpoint`.
fn anchor(rows: &[Tsp2ServedNote], nullifier_root: Hash384, height: u64) -> Tsp2WalletAnchor {
    let mut log = Tsp2PrivateNoteLogState::empty();
    for row in rows {
        log.append(
            Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&row.entry)
                .unwrap()
                .entry(),
        )
        .unwrap();
    }
    let registry = Tsp2RecipientRegistryBundleState::empty();
    let extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        log.state_commitment(),
        nullifier_root,
        hash(80),
        registry.root(),
        hash(81),
    )
    .unwrap();
    let state = StateCommitment::new(
        2,
        height,
        ValueRoot::new(hash(1), 2),
        hash(3),
        hash(4),
        hash(5),
        hash(6),
        hash(7),
        hash(8),
        PendingExitQueue::empty().root(),
        hash(9),
        hash(10),
        hash(11),
        hash(12),
        hash(13),
        hash(14),
        extension.root(),
        hash(90),
    );
    let head = FinalizedHead::test_head(
        hash(7),
        2,
        height,
        hash(17),
        state.root(),
        hash(18),
        hash(90),
    );
    let record = Tsp2StateRecord::for_finalized_state(head, &state, extension, log).unwrap();
    Tsp2WalletAnchor::new(
        head,
        state,
        &record.canonical_bytes(),
        &registry.canonical_bytes(),
    )
    .unwrap()
}
fn exact_nullifiers(nullifiers: &[Tsp2NoteNullifier]) -> Hash384 {
    let set = Tsp2NullifierSet::empty();
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let mut overlay = set
        .overlay(&store, Tsp2NullifierSetOverlayLimits::default())
        .unwrap();
    for nf in nullifiers {
        overlay.insert(*nf).unwrap();
    }
    let update = overlay.finish().unwrap();
    set.apply_to_memory_store(&mut store, &update)
        .unwrap()
        .root()
}
fn page(page: Tsp2LocalScanPage) -> (u8, u16, u64) {
    (page.order as u8, page.pass, page.index)
}
fn phase(scan: &Tsp2HistoricalRecovery) -> u8 {
    match scan.phase {
        Phase::Gather => 0,
        Phase::SortKeys => 1,
        Phase::Join => 2,
        Phase::SortLeaves => 3,
        Phase::Replay => 4,
        Phase::Complete => 5,
    }
}

#[test]
fn paged_recovery_resumes_all_phases_and_exact_cursors_after_durable_acks() {
    let owner = account(5);
    let rows: Vec<_> = (0..513).map(|leaf| row(&owner, leaf)).collect();
    let mut spent = Vec::new();
    for row in &rows[257..] {
        let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&row.entry).unwrap();
        spent.push(
            owner
                .open_note(row.leaf_index, &entry, &row.capsule)
                .unwrap()
                .unwrap()
                .nullifier(),
        );
    }
    // Use several public-key pages and 257 live candidates to exercise both
    // merge directions and resume a partially consumed nullifier frontier.
    for n in 0_u64..513 {
        spent.push(
            Tsp2NoteNullifier::from_hash384(sha384_domain_hash(
                b"historical-checkpoint-test-nf",
                &[&n.to_be_bytes()],
            ))
            .unwrap(),
        );
    }
    let root = exact_nullifiers(&spent);
    let mut keys: Vec<_> = spent
        .iter()
        .map(|nf| Tsp2NullifierKeyRootCheck::key_of(*nf))
        .collect();
    keys.sort_unstable();
    assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
    let target = anchor(&rows, root, 9);
    let mut scan = Tsp2HistoricalRecovery::new_paged(&target, &mut OsRng).unwrap();
    let mut scratch = BTreeMap::<(u8, u16, u64), Vec<u8>>::new();
    let mut objects = BTreeMap::<Hash384, Vec<u8>>::new();
    let mut restored_phases = BTreeSet::new();
    let mut rejections = 0;
    let mut steps = 0;
    loop {
        steps += 1;
        assert!(steps < 100_000);
        let request = scan.next(&owner).unwrap();
        if scan.checkpoint_ready() {
            let saved_phase = phase(&scan);
            let sealed = scan.seal_checkpoint(&owner, &mut OsRng).unwrap();
            assert!(sealed.len() <= TSP2_HISTORICAL_MAX_CHECKPOINT_BYTES);
            scan = Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &sealed).unwrap();
            assert_eq!(phase(&scan), saved_phase);
            assert!(
                scan.next(&owner).unwrap() == request,
                "restart changed the pending cursor"
            );
            restored_phases.insert(saved_phase);
        }
        let Some(request) = request else {
            break;
        };
        match request {
            Tsp2HistoricalRequest::Notes { from } => {
                let end = rows.len().min(from as usize + 512);
                scan.take_notes(&rows[from as usize..end]).unwrap();
                assert!(
                    !scan.checkpoint_ready(),
                    "a public page is not yet fully consumed"
                );
                assert!(scan.seal_checkpoint(&owner, &mut OsRng).is_err());
                rejections += 1;
            }
            Tsp2HistoricalRequest::Read(at) => {
                scan.take_read(&owner, &scratch[&page(at)]).unwrap();
            }
            Tsp2HistoricalRequest::Write(at) => {
                assert!(!scan.checkpoint_ready());
                let bytes = scan.write_bytes(&owner, &mut OsRng).unwrap().to_vec();
                assert!(scan.seal_checkpoint(&owner, &mut OsRng).is_err());
                scratch.insert(page(at), bytes);
                scan.written().unwrap();
                if scan.checkpoint_ready() {
                    let sealed = scan.seal_checkpoint(&owner, &mut OsRng).unwrap();
                    scan =
                        Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &sealed).unwrap();
                }
            }
            Tsp2HistoricalRequest::Keys { at_height, after } => {
                let answer: Vec<_> = keys
                    .iter()
                    .copied()
                    .filter(|key| after.is_none_or(|at| *key > at))
                    .take(512)
                    .collect();
                let more = keys
                    .iter()
                    .any(|key| answer.last().is_some_and(|last| *key > *last));
                let next = more.then(|| *answer.last().unwrap());
                scan.take_keys(at_height, &answer, next).unwrap();
            }
            Tsp2HistoricalRequest::Inventory => {
                assert!(!scan.checkpoint_ready());
                while let Some(request) = scan.inventory_next(&owner, &mut OsRng).unwrap() {
                    match request {
                        Tsp2InventoryRequest::Read { id } => {
                            scan.inventory_read(&owner, id, &objects[&id]).unwrap();
                        }
                        Tsp2InventoryRequest::Write { id } => {
                            let bytes = scan.inventory_write_bytes(id).unwrap().to_vec();
                            if let Some(prior) = objects.insert(id, bytes.clone()) {
                                assert_eq!(prior, bytes);
                            }
                            assert!(!scan.checkpoint_ready());
                            scan.inventory_written(id).unwrap();
                        }
                    }
                }
                assert!(scan.checkpoint_ready());
            }
        }
    }
    assert_eq!(restored_phases, (0_u8..=5).collect::<BTreeSet<_>>());
    assert!(rejections >= 4);
    let inventory = scan.into_inventory(&target).unwrap();
    assert_eq!(inventory.note_count(), 257);
    assert_eq!(
        inventory.balance_atoms(),
        (0_u128..257).map(|leaf| 50_000 + leaf).sum::<u128>()
    );
    assert_eq!(inventory.verified_height(), target.height());
    assert_eq!(inventory.next_leaf_index(), 513);
}

#[test]
fn checkpoint_envelope_is_bound_to_account_generation_exact_target_and_all_bounded_payload_bytes() {
    let owner = account(5);
    let other = account(6);
    let target = anchor(&[], Tsp2NullifierSet::empty().root(), 9);
    let later = anchor(&[], Tsp2NullifierSet::empty().root(), 10);
    let scan = Tsp2HistoricalRecovery::new_paged(&target, &mut OsRng).unwrap();
    let bytes = scan.seal_checkpoint(&owner, &mut OsRng).unwrap();
    assert!(Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &bytes).is_ok());
    assert!(Tsp2HistoricalRecovery::from_checkpoint(&other, &target, &bytes).is_err());
    assert!(Tsp2HistoricalRecovery::from_checkpoint(&owner, &later, &bytes).is_err());
    for index in [0, 1, 2, 49, 50, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        assert!(Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &bad).is_err());
    }
    for length in [0, 1, 49, 50, 89, bytes.len() - 1] {
        assert!(
            Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &bytes[..length]).is_err()
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &trailing).is_err());
    assert!(
        Tsp2HistoricalRecovery::from_checkpoint(
            &owner,
            &target,
            &vec![0; TSP2_HISTORICAL_MAX_CHECKPOINT_BYTES + 1]
        )
        .is_err()
    );
    let mut changed = scan.encode_checkpoint().unwrap();
    changed[2 + 4 * 48] = 99;
    assert!(Tsp2HistoricalRecovery::decode_checkpoint(scan.binding, &changed).is_err());
    let sorter = Tsp2LocalCandidateSort::new(scan.binding, Tsp2LocalScanOrder::Nullifier, 513);
    let sorted = sorter.encode_checkpoint().unwrap();
    for length in 0..sorted.len() {
        assert!(Tsp2LocalCandidateSort::from_checkpoint(scan.binding, &sorted[..length]).is_err());
    }
    let mut oversized_rows = sorted.clone();
    oversized_rows[47..49].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(Tsp2LocalCandidateSort::from_checkpoint(scan.binding, &oversized_rows).is_err());
    let join = Tsp2LocalCandidateJoin::new(scan.binding, 9, 2, 513);
    let joined = join.encode_checkpoint().unwrap();
    for length in 0..joined.len() {
        assert!(Tsp2LocalCandidateJoin::from_checkpoint(scan.binding, &joined[..length]).is_err());
    }
    assert!(CandidateStream::from_checkpoint(scan.binding, &[0; (16 << 10) + 1]).is_err());
}

#[test]
fn empty_paged_history_restarts_through_empty_join_without_inventing_an_inventory_root() {
    let owner = account(5);
    let target = anchor(&[], Tsp2NullifierSet::empty().root(), 9);
    let mut scan = Tsp2HistoricalRecovery::new_paged(&target, &mut OsRng).unwrap();
    let request = scan.next(&owner).unwrap();
    assert!(matches!(
        request,
        Some(Tsp2HistoricalRequest::Keys {
            at_height: 9,
            after: None
        })
    ));
    let sealed = scan.seal_checkpoint(&owner, &mut OsRng).unwrap();
    scan = Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &sealed).unwrap();
    assert!(scan.next(&owner).unwrap() == request);
    scan.take_keys(9, &[], None).unwrap();
    assert!(scan.next(&owner).unwrap().is_none());
    let sealed = scan.seal_checkpoint(&owner, &mut OsRng).unwrap();
    scan = Tsp2HistoricalRecovery::from_checkpoint(&owner, &target, &sealed).unwrap();
    let inventory = scan.into_inventory(&target).unwrap();
    assert_eq!(inventory.note_count(), 0);
    assert_eq!(inventory.balance_atoms(), 0);
    assert_eq!(inventory.object_roots().count(), 0);
    assert_eq!(inventory.next_leaf_index(), 0);
}
