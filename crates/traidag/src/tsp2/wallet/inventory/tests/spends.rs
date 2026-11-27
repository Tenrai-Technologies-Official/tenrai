use super::super::inventory_change::tests::{Store, account, row};
use super::super::inventory_checkpoint::{Tsp2InventoryCheckpoint, Tsp2InventoryResume};
use super::super::inventory_delta::{Tsp2InventoryDeltaRequest, Tsp2InventorySpendDelta};
use super::*;
use crate::tsp2::{
    TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2NoteNullifier, Tsp2NullifierSet,
    Tsp2NullifierSetOverlayLimits, Tsp2NullifierUpdateProof, Tsp2PrivateNoteLogEntryBytes,
    Tsp2StateExtension, Tsp2StateRecord, nullifier_set::Tsp2NullifierSetMemoryNodeStore,
    private_note_log::Tsp2PrivateNoteLogState,
    recipient_registry_bundle::Tsp2RecipientRegistryBundleState,
};
use crate::{
    FinalityTracker, FinalizedHead, Network, StateCommitment, ValueRoot,
    compiled_trusted_genesis_finality_bundle, pos::PendingExitQueue,
};
use rand_core::OsRng;
use tenrai_primitives::sha384_domain_hash;

fn hash(n: u8) -> Hash384 {
    Hash384([n; 48])
}
pub(crate) fn anchor(
    rows: &[super::super::Tsp2ServedNote],
    root: Hash384,
    height: u64,
    chain: Hash384,
    protocol: u16,
    params: Hash384,
) -> (Tsp2WalletAnchor, FinalizedHead, StateCommitment) {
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
        root,
        hash(80),
        registry.root(),
        hash(81),
    )
    .unwrap();
    let state = StateCommitment::new(
        protocol,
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
        params,
    );
    let head = FinalizedHead::test_head(
        chain,
        protocol,
        height,
        hash(17),
        state.root(),
        hash(18),
        params,
    );
    let record = Tsp2StateRecord::for_finalized_state(head, &state, extension, log).unwrap();
    (
        Tsp2WalletAnchor::new(
            head,
            state,
            &record.canonical_bytes(),
            &registry.canonical_bytes(),
        )
        .unwrap(),
        head,
        state,
    )
}
fn exact_set(nullifiers: &[Tsp2NoteNullifier]) -> (Hash384, Tsp2NullifierSetMemoryNodeStore) {
    let set = Tsp2NullifierSet::empty();
    let mut store = Tsp2NullifierSetMemoryNodeStore::default();
    let mut overlay = set
        .overlay(&store, Tsp2NullifierSetOverlayLimits::default())
        .unwrap();
    for nullifier in nullifiers {
        overlay.insert(*nullifier).unwrap();
    }
    let update = overlay.finish().unwrap();
    let set = set.apply_to_memory_store(&mut store, &update).unwrap();
    (set.root(), store)
}
fn public_key(n: u64) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(sha384_domain_hash(
        b"test-public-nullifier",
        &[&n.to_be_bytes()],
    ))
    .unwrap()
}
fn drive_local(
    scan: &mut Tsp2InventorySpendScan,
    store: &mut Store,
    owner: &Tsp2WalletAccount,
) -> Option<Tsp2InventorySpendRequest> {
    loop {
        match scan.next(owner, &mut OsRng).unwrap() {
            Some(Tsp2InventorySpendRequest::Local(Tsp2InventoryRequest::Read { id })) => {
                scan.take_read(owner, id, &store.pages[&id]).unwrap()
            }
            Some(Tsp2InventorySpendRequest::Local(Tsp2InventoryRequest::Write { id })) => {
                store
                    .pages
                    .insert(id, scan.write_bytes(id).unwrap().to_vec());
                scan.written(id).unwrap();
            }
            result => return result,
        }
    }
}
#[test]
fn complete_sorted_merge_proves_unspents_without_an_owned_nullifier_query_and_resumes_per_page() {
    let owner = account(5);
    let mut store = Store::new();
    let rows: Vec<_> = (0..19)
        .map(|leaf| row(&owner, leaf, 10_000 + u128::from(leaf)))
        .collect();
    let empty = Tsp2PagedInventory::empty(&mut OsRng);
    let inventory = store.change(
        &owner,
        Tsp2InventoryChange::append_page(&empty, &owner, &rows, None).unwrap(),
    );
    let mut spent: Vec<_> = (0..37).map(public_key).collect();
    for leaf in [1, 7, 18] {
        let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&rows[leaf].entry).unwrap();
        spent.push(
            owner
                .open_note(leaf as u64, &entry, &rows[leaf].capsule)
                .unwrap()
                .unwrap()
                .nullifier(),
        );
    }
    let (root, _) = exact_set(&spent);
    let (anchor, _, _) = anchor(&rows, root, 11, owner.chain_id(), 7, hash(15));
    let mut keys: Vec<_> = spent
        .iter()
        .copied()
        .map(Tsp2NullifierKeyRootCheck::key_of)
        .collect();
    keys.sort_unstable();
    let mut scan = Tsp2InventorySpendScan::new(&inventory, &anchor).unwrap();
    assert!(matches!(
        drive_local(&mut scan, &mut store, &owner),
        Some(Tsp2InventorySpendRequest::Keys { after: None, .. })
    ));
    scan.take_keys(11, &[], Some(Hash384::ZERO)).unwrap();
    assert!(matches!(
        drive_local(&mut scan, &mut store, &owner),
        Some(Tsp2InventorySpendRequest::Checkpoint)
    ));
    let checkpoint = scan.checkpoint().unwrap();
    scan = Tsp2InventorySpendScan::resume(&anchor, &checkpoint).unwrap();
    assert!(matches!(
        drive_local(&mut scan, &mut store, &owner),
        Some(Tsp2InventorySpendRequest::Keys {
            after: Some(Hash384::ZERO),
            ..
        })
    ));
    scan.take_keys(11, &keys[..17], Some(keys[16])).unwrap();
    assert!(matches!(
        drive_local(&mut scan, &mut store, &owner),
        Some(Tsp2InventorySpendRequest::Checkpoint)
    ));
    let checkpoint = scan.checkpoint().unwrap();
    scan = Tsp2InventorySpendScan::resume(&anchor, &checkpoint).unwrap();
    assert!(matches!(
        drive_local(&mut scan, &mut store, &owner),
        Some(Tsp2InventorySpendRequest::Keys { .. })
    ));
    scan.take_keys(11, &keys[17..], None).unwrap();
    assert!(matches!(
        drive_local(&mut scan, &mut store, &owner),
        Some(Tsp2InventorySpendRequest::Checkpoint)
    ));
    scan.checkpoint_written().unwrap();
    assert!(drive_local(&mut scan, &mut store, &owner).is_none());
    let verified = scan.finish(&anchor).unwrap();
    assert_eq!(verified.note_count(), 16);
    for leaf in [0, 8, 17] {
        store.path(&owner, &verified, leaf);
    }
    assert_eq!(inventory.note_count(), 19);
}
#[test]
fn omitted_duplicate_reordered_wrong_height_or_wrong_root_streams_never_commit() {
    let owner = account(5);
    let inventory = Tsp2PagedInventory::empty(&mut OsRng);
    let spent: Vec<_> = (0..5).map(public_key).collect();
    let (root, _) = exact_set(&spent);
    let (anchor, _, _) = anchor(&[], root, 11, owner.chain_id(), 7, hash(15));
    let mut keys: Vec<_> = spent
        .into_iter()
        .map(Tsp2NullifierKeyRootCheck::key_of)
        .collect();
    keys.sort_unstable();
    let mut scan = Tsp2InventorySpendScan::new(&inventory, &anchor).unwrap();
    scan.next(&owner, &mut OsRng).unwrap();
    assert!(scan.take_keys(12, &keys, None).is_err());
    assert!(scan.take_keys(11, &[keys[0], keys[0]], None).is_err());
    assert!(scan.take_keys(11, &[keys[2], keys[1]], None).is_err());
    scan.take_keys(11, &keys[1..], None).unwrap();
    assert!(matches!(
        scan.next(&owner, &mut OsRng).unwrap(),
        Some(Tsp2InventorySpendRequest::Checkpoint)
    ));
    scan.checkpoint_written().unwrap();
    assert!(scan.next(&owner, &mut OsRng).is_err());
    assert!(scan.finish(&anchor).is_err());
}
#[test]
fn authenticated_checkpoint_restores_its_certified_target_and_rejects_other_wallets_or_tampering() {
    let bundle = compiled_trusted_genesis_finality_bundle(Network::Mainnet).unwrap();
    let root = tenrai_auth::WalletRoot::new(&[7; 32], "").unwrap();
    let owner = Tsp2WalletAccount::new(
        tenrai_auth::derive_tsp2_account_keys(&root, bundle.rules().chain_id().as_bytes(), 0)
            .unwrap(),
    )
    .unwrap();
    let trusted = bundle.verified_anchor().unwrap();
    let (target, _, _) = anchor(
        &[],
        Tsp2NullifierSet::empty().root(),
        11,
        owner.chain_id(),
        trusted.head().protocol_version(),
        trusted.head().params_hash(),
    );
    let finality = FinalityTracker::from_trust_root(bundle).unwrap();
    let committed = Tsp2PagedInventory::empty(&mut OsRng);
    let sealed = Tsp2InventoryCheckpoint::seal_notes(
        &finality, &target, &committed, &committed, &owner, &mut OsRng,
    )
    .unwrap();
    assert!(sealed.len() < 65_536);
    let resumed = Tsp2InventoryCheckpoint::open(bundle, &owner, &sealed).unwrap();
    assert_eq!(resumed.anchor().height(), 11);
    let parts = resumed.into_parts();
    assert_eq!(parts.0.anchor().head().height(), 0);
    assert_eq!(parts.1.height(), 11);
    assert!(matches!(parts.3, Tsp2InventoryResume::Notes(_)));
    assert!(Tsp2InventoryCheckpoint::open(bundle, &account(8), &sealed).is_err());
    let mut changed = sealed.clone();
    changed[80] ^= 1;
    assert!(Tsp2InventoryCheckpoint::open(bundle, &owner, &changed).is_err());
    assert!(Tsp2InventoryCheckpoint::open(bundle, &owner, &sealed[..sealed.len() - 1]).is_err());
}
#[test]
fn failed_partial_update_cannot_erase_a_note_when_falling_back_to_the_certified_full_set() {
    let owner = account(5);
    let mut store = Store::new();
    let rows = vec![row(&owner, 0, 50_000)];
    let empty = Tsp2PagedInventory::empty(&mut OsRng);
    let inventory = store.change(
        &owner,
        Tsp2InventoryChange::append_page(&empty, &owner, &rows, None).unwrap(),
    );
    let (target, _, _) = anchor(
        &rows,
        Tsp2NullifierSet::empty().root(),
        11,
        owner.chain_id(),
        7,
        hash(15),
    );
    let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&rows[0].entry).unwrap();
    let phony = owner
        .open_note(0, &entry, &rows[0].capsule)
        .unwrap()
        .unwrap()
        .nullifier();
    let memory = Tsp2NullifierSetMemoryNodeStore::default();
    let (proof, _) = Tsp2NullifierUpdateProof::build_forward(
        &memory,
        Tsp2NullifierSet::empty().root(),
        vec![phony],
    )
    .unwrap();
    let mut delta = Tsp2InventorySpendDelta::new(&inventory, &target).unwrap();
    assert!(matches!(
        delta.next(&owner, &mut OsRng).unwrap(),
        Some(Tsp2InventoryDeltaRequest::Proof { .. })
    ));
    delta.take_proof(&proof.encode(), Some(2)).unwrap();
    loop {
        match delta.next(&owner, &mut OsRng).unwrap() {
            Some(Tsp2InventoryDeltaRequest::Local(Tsp2InventoryRequest::Read { id })) => {
                delta.take_read(&owner, id, &store.pages[&id]).unwrap()
            }
            Some(Tsp2InventoryDeltaRequest::Local(Tsp2InventoryRequest::Write { id })) => {
                store
                    .pages
                    .insert(id, delta.write_bytes(id).unwrap().to_vec());
                delta.written(id).unwrap();
            }
            Some(Tsp2InventoryDeltaRequest::Checkpoint) => break,
            _ => panic!("partial proof must remain provisional"),
        }
    }
    assert_eq!(delta.inventory().note_count(), 0);
    let checkpoint = delta.checkpoint().unwrap();
    let delta = Tsp2InventorySpendDelta::resume(&target, &checkpoint).unwrap();
    let base = delta.fallback_base();
    assert_eq!(base.note_count(), 1);
    store.path(&owner, &base, 0);
    let mut full = Tsp2InventorySpendScan::new(&base, &target).unwrap();
    drive_local(&mut full, &mut store, &owner);
    full.take_keys(11, &[], None).unwrap();
    assert!(matches!(
        drive_local(&mut full, &mut store, &owner),
        Some(Tsp2InventorySpendRequest::Checkpoint)
    ));
    full.checkpoint_written().unwrap();
    assert!(drive_local(&mut full, &mut store, &owner).is_none());
    assert_eq!(full.finish(&target).unwrap().note_count(), 1);
}
