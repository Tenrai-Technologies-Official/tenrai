//! A pruned node on a chain with private transfers: a package of its head carries the private state
//! and the cuts statements may anchor to, checks out and restores, and its passes drop the items
//! below the body-history floor while compact private recovery rows remain available.

use super::*;
use crate::StorageConfig;
use crate::chain::private_updates::{NullifierUpdateError, nullifier_update};
use crate::chain::snapshot_limits::retention_limits;
use crate::chain::snapshot_packages::restored_from_new_package;
use tenrai_traidag::tsp2::wallet::{
    Tsp2ScanRefresh, Tsp2ScanRequest, Tsp2ScanState, Tsp2ServedAnchor, Tsp2ServedNote,
    Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError,
};
use tenrai_traidag_storage::{FinalizedStateLocator, PruningPolicy, RetentionLimits};

/// A day of 40 cuts, so the passes prune within a short chain.
const FORTY_CUTS_A_DAY_MILLIS: u32 = 2_160_000;
/// The first passes take a snapshot here and prune the bodies of the day before it; the next
/// snapshot waits for an epoch, longer than this test runs.
const SNAPSHOT_AT: u64 = 70;
const RESTORED_CUTS: u64 = 3;

fn pruned(path: &PathBuf, manifest: &GenesisManifest) -> CutEngine {
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let storage = StorageConfig::pruned(1).unwrap();
    let chain = ChainStore::open_with_storage_mode(path, manifest, storage).unwrap();
    let engine = CutEngine::new(chain, seats()).unwrap();
    prepare_signer(&engine);
    engine
}

/// Grows `node` to `height` with a registration in every fifth cut; returns where each ran.
fn grow(node: &mut CutEngine, height: u64) -> Vec<(u64, Hash384)> {
    let mut registered = Vec::new();
    while node.chain().finalized_head().unwrap().height() < height {
        let next = node.chain().finalized_head().unwrap().height() + 1;
        if next > ACTIVATION && next.is_multiple_of(5) {
            let mut entropy = [0x5a; 32];
            entropy[..8].copy_from_slice(&next.to_be_bytes());
            let (_, signed) = registration(node, entropy);
            node.admit_private_registration(&signed).unwrap();
            registered.push((next, registration_id(&signed)));
        }
        node.advance().unwrap();
    }
    registered
}

/// Runs retention passes until nothing is left to do for now; whether one took a snapshot.
fn passes(node: &CutEngine, limits: RetentionLimits) -> bool {
    let chain = node.chain();
    let policy = PruningPolicy::new(1, FORTY_CUTS_A_DAY_MILLIS).unwrap();
    let mut snapshot = false;
    for _ in 0..64 {
        let outcome = chain
            .store()
            .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
            .unwrap();
        snapshot |= outcome.checkpoint_updated();
        if !outcome.pruning_pending() {
            return snapshot;
        }
    }
    panic!("the retention passes never settled");
}

/// Read past the highest finalized cut in the test.
const READ_THROUGH: u64 = SNAPSHOT_AT + RESTORED_CUTS + 4;

/// Checks snapshot reads during cut installation or pruning. Each read returns items or "not held".
fn reading_while<T>(chain: &ChainStore, work: impl FnOnce() -> T) -> T {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering::Relaxed},
    };
    let stop = Arc::new(AtomicBool::new(false));
    // The work starts with the reader's first round; the reader ends the round it is in.
    let started = Arc::new(Barrier::new(2));
    let reader = {
        let (chain, stop, started) = (chain.clone(), Arc::clone(&stop), Arc::clone(&started));
        std::thread::spawn(move || {
            started.wait();
            let mut rounds = 0_u64;
            loop {
                for height in 0..=READ_THROUGH {
                    if let Err(error) = chain.store().retained_tsp2_cut_items_held(
                        chain.genesis(),
                        height,
                        chain.rules(),
                    ) {
                        panic!("the private items of the cut at {height}: {error}");
                    }
                }
                rounds += 1;
                if stop.load(Relaxed) {
                    return rounds;
                }
            }
        })
    };
    started.wait();
    let result = work();
    stop.store(true, Relaxed);
    assert!(reader.join().expect("every concurrent read succeeds") > 0);
    result
}

/// Snapshot and locked reads agree at every cut.
fn same_as_locked(chain: &ChainStore) {
    let store = chain.store();
    let head = chain.finalized_head().unwrap().height();
    let floor = store
        .retained_compact_history_floor(chain.genesis())
        .unwrap();
    for height in 0..=READ_THROUGH {
        let locked = if (floor..=head).contains(&height) {
            store
                .retained_tsp2_cut_items(height, chain.rules())
                .ok()
                .map(Some)
        } else {
            Some(None)
        };
        let held = store
            .retained_tsp2_cut_items_held(chain.genesis(), height, chain.rules())
            .ok();
        assert_eq!(held, locked, "the private items of the cut at {height}");
    }
}

#[test]
fn a_pruned_node_drops_old_proofs_and_restores_complete_private_recovery() {
    let (path, manifest) = private_chain("private-pruned");
    let restored = directory("private-pruned-restored");
    let packages = directory("private-pruned-packages");
    let limits = RetentionLimits {
        compact_history_days: Some(1),
        ..retention_limits().unwrap()
    };
    let mut node = pruned(&path, &manifest);
    let reads = node.chain().clone();
    let registered = reading_while(&reads, || grow(&mut node, SNAPSHOT_AT));
    assert!(
        reading_while(&reads, || passes(&node, limits)),
        "the first passes take a snapshot"
    );
    same_as_locked(node.chain());
    let store = node.chain().store();
    let body_floor = node.chain().storage_status().unwrap().body_history_floor;
    assert!(
        body_floor > ACTIVATION + 5,
        "the passes pruned the first private cuts"
    );

    // Proof items go with bodies. Compact notes, spends and recipient records remain available.
    let dropped = registered
        .iter()
        .filter(|(height, _)| *height < body_floor)
        .count();
    assert!(dropped > 0, "the floor {body_floor} passed a registration");
    assert_eq!(
        state(&node).record_count() as usize,
        registered.len(),
        "the state holds them all"
    );
    assert!(node.private_nullifiers_from(0, 64).is_ok());
    let compact_floor = store
        .retained_compact_history_floor(node.chain().genesis())
        .unwrap();
    for (height, id) in &registered {
        let kept = store
            .tsp2_item(Tsp2ItemId::Registration(*id))
            .unwrap()
            .is_some();
        assert_eq!(
            kept,
            *height >= body_floor,
            "the item of the cut at {height}"
        );
        // Item identities authenticate compact receipts until the compact horizon; opaque
        // signature/proof bytes follow the shorter raw horizon checked above.
        let items = store.tsp2_cut_items(*height).unwrap();
        let expected = if *height >= compact_floor {
            std::slice::from_ref(id)
        } else {
            &[]
        };
        assert_eq!(items.registrations(), expected);
        assert!(items.statements().is_empty());
    }
    assert_eq!(
        node.private_records_from(0, 64).unwrap().len(),
        registered.len()
    );

    // A package of the pruned node's head carries the private state and restores.
    let chain = node.chain();
    let head = chain.finalized_head().unwrap();
    let locator = FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root());
    let expected = store
        .tsp2_anchor_state(chain.genesis(), chain.rules(), locator)
        .unwrap();
    let copy = restored_from_new_package(
        chain,
        &manifest,
        StorageConfig::pruned(1).unwrap(),
        &packages,
        &restored,
    );
    same_as_locked(&copy);
    let mut resumed = CutEngine::new(copy, seats()).unwrap();
    assert_eq!(resumed.private_state().unwrap(), expected);
    let (_, signed) = registration(&resumed, [0x77; 32]);
    resumed.admit_private_registration(&signed).unwrap();
    let resumed_reads = resumed.chain().clone();
    reading_while(&resumed_reads, || {
        for _ in 0..RESTORED_CUTS {
            resumed.advance().unwrap();
        }
    });
    same_as_locked(resumed.chain());
    assert_eq!(
        resumed.chain().finalized_head().unwrap().height(),
        head.height() + RESTORED_CUTS
    );
    assert_eq!(
        state(&resumed).record_count(),
        expected.expect("private transfers run").record_count() + 1
    );
    drop(resumed);
    drop(resumed_reads);

    // The pruned node itself goes on and keeps passing.
    let (_, signed) = registration(&node, [0x78; 32]);
    node.admit_private_registration(&signed).unwrap();
    node.advance().unwrap();
    assert_eq!(state(&node).record_count() as usize, registered.len() + 1);
    reading_while(&reads, || passes(&node, limits));
    same_as_locked(node.chain());

    drop(node);
    drop(reads);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&restored);
    let _ = std::fs::remove_dir_all(&packages);
}

/// A node restored from a pruned node's snapshot holds the whole private state: it refuses a transfer
/// of notes the chain spent before the snapshot, verifies and runs an EXIT of a note made before it,
/// and tells a wallet that it holds no rows from before it. The pruned node itself refuses the same
/// double spend.
#[test]
#[ignore = "needs the production prover binary; runs four real proofs"]
fn a_node_restored_from_a_snapshot_runs_new_statements_and_refuses_spent_notes() {
    use crate::chain::private_tests::{
        STATEMENT_ACCOUNTS, account, proven_enter, proven_exit, proven_transfer, proven_transfer_of,
    };
    use tenrai_traidag::tsp2::private_pool::Tsp2PoolError;

    let (path, manifest) = private_chain("private-pruned-statements");
    let restored = directory("private-pruned-statements-restored");
    let packages = directory("private-pruned-statements-packages");
    let limits = retention_limits().unwrap();
    let mut node = pruned(&path, &manifest);
    while node.chain().finalized_head().unwrap().height() <= ACTIVATION {
        node.advance().unwrap();
    }
    for entropy in STATEMENT_ACCOUNTS {
        let (_, signed) = registration(&node, entropy);
        node.admit_private_registration(&signed).unwrap();
    }
    node.advance().unwrap();
    node.admit_private_enter(&proven_enter(&node)).unwrap();
    node.advance().unwrap();
    node.admit_private_transfer(&proven_transfer(&node))
        .unwrap();
    node.advance().unwrap();
    assert_eq!(
        node.private_nullifiers_from(0, 64).unwrap().len(),
        2,
        "the transfer spent both ENTER notes"
    );
    grow(&mut node, SNAPSHOT_AT);

    // Statements proven while the node still holds every row.
    let double = proven_transfer_of(&node, [0, 1]);
    let exit = proven_exit(&node);
    let spent: Vec<_> = node
        .private_nullifiers_from(0, 64)
        .unwrap()
        .into_iter()
        .map(|row| row.nullifier)
        .collect();
    assert!(passes(&node, limits), "the first passes move the boundary");

    // Old proofs are gone, while compact recovery rows and the consensus nullifier set remain.
    assert_eq!(node.private_nullifiers_from(0, 64).unwrap().len(), 2);
    {
        let chain = node.chain();
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .unwrap();
        let reader = view.state_nodes();
        for nullifier in &spent {
            assert!(
                state(&node).is_spent(&reader, *nullifier).unwrap(),
                "{nullifier:?} stays spent"
            );
        }
    }

    let chain = node.chain();
    let head = chain.finalized_head().unwrap();
    let held = state(&node).confidential_atoms();
    let refused_twice = |engine: &CutEngine| {
        matches!(
            engine.admit_private_transfer(&double),
            Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
        )
    };
    assert!(
        refused_twice(&node),
        "the pruned node refuses notes it saw spent"
    );

    let copy = restored_from_new_package(
        chain,
        &manifest,
        StorageConfig::full(1).unwrap(),
        &packages,
        &restored,
    );
    let resumed = CutEngine::new(copy, seats()).unwrap();
    assert_eq!(resumed.chain().finalized_head().unwrap(), head);
    assert!(
        refused_twice(&resumed),
        "the restored node knows the notes are spent"
    );
    assert_eq!(
        resumed.private_notes_from(0, 64).unwrap(),
        node.private_notes_from(0, 64).unwrap(),
        "a new full node imports complete compact recovery from its pruned peer",
    );
    assert_eq!(
        resumed.private_records_from(0, 64).unwrap(),
        node.private_records_from(0, 64).unwrap(),
        "the record log comes along whole: a sender needs it"
    );

    let chain_id = resumed
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .chain_id();
    let receiver = account(STATEMENT_ACCOUNTS[1], chain_id);
    let mut from_source = wallet_of(&node);
    refreshed(&node, &mut from_source, &receiver).unwrap();
    let expected = from_source.notes().balance_atoms(receiver.account());
    assert!(expected > 0);
    let mut seed_restored = wallet_of(&resumed);
    refreshed(&resumed, &mut seed_restored, &receiver).unwrap();
    assert_eq!(
        seed_restored.notes().balance_atoms(receiver.account()),
        expected
    );
    drop(resumed);
    let copy =
        ChainStore::open_with_storage_mode(&restored, &manifest, StorageConfig::full(1).unwrap())
            .unwrap();
    let mut resumed = CutEngine::new(copy, seats()).unwrap();
    let mut after_restart = wallet_of(&resumed);
    refreshed(&resumed, &mut after_restart, &receiver).unwrap();
    assert_eq!(
        after_restart.notes().balance_atoms(receiver.account()),
        expected
    );

    // Two more full nodes import from a full node that itself came from the pruned peer.
    // All three retain the recovery log and can provide it without any archive node.
    let replica_root = directory("private-full-recovery-peers");
    let mut peers: Vec<CutEngine> = Vec::new();
    for index in 0..2 {
        let provider = peers.last().unwrap_or(&resumed);
        let path = replica_root.join(format!("full-{index}"));
        let packages = replica_root.join(format!("packages-{index}"));
        let copy = restored_from_new_package(
            provider.chain(),
            &manifest,
            StorageConfig::full(1).unwrap(),
            &packages,
            &path,
        );
        let peer = CutEngine::new(copy, seats()).unwrap();
        assert_eq!(peer.chain().finalized_head().unwrap(), head);
        assert!(refused_twice(&peer));
        let mut restored_seed = wallet_of(&peer);
        refreshed(&peer, &mut restored_seed, &receiver).unwrap();
        assert_eq!(
            restored_seed.notes().balance_atoms(receiver.account()),
            expected
        );
        peers.push(peer);
    }

    let digest = resumed.admit_private_exit(&exit).unwrap();
    resumed.advance().unwrap();
    let ran = resumed
        .private_statement(digest)
        .unwrap()
        .expect("the EXIT ran");
    assert_eq!(ran.cut.map(|(height, _)| height), Some(head.height() + 1));
    let left = state(&resumed).confidential_atoms();
    assert!(
        left < held,
        "the EXIT took its note out of the private value: {held} -> {left}"
    );
    assert!(
        resumed.admit_private_exit(&exit).is_err(),
        "the same EXIT does not run twice"
    );
    assert!(refused_twice(&resumed));

    drop((node, resumed, peers));
    let _ = std::fs::remove_dir_all(&replica_root);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&restored);
    let _ = std::fs::remove_dir_all(&packages);
}

/// A refresh as every wallet runs it, against what this node answers. A refusal of the node goes
/// where the wallets send it.
fn refreshed(
    node: &CutEngine,
    wallet: &mut Tsp2ScanState,
    account: &Tsp2WalletAccount,
) -> Result<(), Tsp2WalletError> {
    let chain = node.chain();
    let mut refresh = Tsp2ScanRefresh::start(wallet, 0);
    let mut local = std::collections::BTreeMap::<(Hash384, u8, u16, u64), Vec<u8>>::new();
    while let Some(request) = refresh.next(wallet, account)? {
        match request {
            Tsp2ScanRequest::LocalStart => refresh.start_local(&mut rand_core::OsRng)?,
            Tsp2ScanRequest::LocalRead { generation, page } => {
                let key = (generation, page.order as u8, page.pass, page.index);
                refresh.take_local_read(
                    account,
                    local.get(&key).expect("durable local fixture page"),
                )?;
            }
            Tsp2ScanRequest::LocalWrite { generation, page } => {
                let key = (generation, page.order as u8, page.pass, page.index);
                local.insert(
                    key,
                    refresh
                        .local_write_bytes(account, &mut rand_core::OsRng)?
                        .to_vec(),
                );
                refresh.local_written()?;
            }
            Tsp2ScanRequest::Anchor => {
                let current = state(node);
                refresh.take_anchor(
                    wallet,
                    Tsp2ServedAnchor {
                        head: current.head().encode().to_vec(),
                        state: current.state().encode().to_vec(),
                        record: current.record_bytes(),
                        registry: current.registry_bytes(),
                    },
                )?;
            }
            Tsp2ScanRequest::CutProof { height } => {
                let proof = chain
                    .store()
                    .finalized_cut_proof_at(chain.genesis(), chain.rules(), height)
                    .unwrap()
                    .unwrap()
                    .encode()
                    .unwrap();
                refresh.take_cut_proof(wallet, &proof)?;
            }
            Tsp2ScanRequest::Notes { from } => match node.private_notes_from(from, 512) {
                Ok(rows) => {
                    let rows: Vec<_> = rows
                        .into_iter()
                        .map(|row| Tsp2ServedNote {
                            leaf_index: row.leaf_index,
                            entry: row.entry.canonical_bytes().to_vec(),
                            capsule: row.capsule,
                        })
                        .collect();
                    refresh.take_notes(wallet, account, &rows)?;
                }
                Err(CutEngineError::PrivateHistoryUnavailable) => {
                    use tenrai_traidag::tsp2::wallet::Tsp2WalletRecords;
                    let anchor = refresh.anchor().unwrap();
                    let mut records = Tsp2WalletRecords::new(anchor, &[account.owner()])?;
                    while let Some(from) = records.next_index() {
                        let rows = node.private_records_from(from, 512).unwrap();
                        assert!(!rows.is_empty());
                        for row in rows
                            .into_iter()
                            .take_while(|row| u128::from(row.record_index) < anchor.record_count())
                        {
                            records.take(row.record_index, row.owner, row.record)?;
                        }
                    }
                    records.finish(anchor)?;
                    let registered = records.holds(account.owner(), anchor)?;
                    refresh.notes_refused(wallet, registered)?;
                }
                Err(error) => panic!("the node failed: {error}"),
            },
            Tsp2ScanRequest::SpendProof {
                from_height,
                at_height,
                root,
            } => match nullifier_update(chain, from_height, at_height, root) {
                Ok((page, next)) => refresh.take_spend_proof(wallet, &page.encode(), next)?,
                Err(NullifierUpdateError::Unavailable) => refresh.spend_proof_refused()?,
                Err(error) => panic!("the node failed: {error}"),
            },
            Tsp2ScanRequest::SpendKeys { at_height, after } => {
                let store = chain.store();
                let ready = loop {
                    match store.maintain_private_nullifier_keys(chain.genesis(), chain.rules()) {
                        Ok(tenrai_traidag_storage::NullifierKeyMaintenance::Ready) => break true,
                        Ok(tenrai_traidag_storage::NullifierKeyMaintenance::Building) => continue,
                        Ok(tenrai_traidag_storage::NullifierKeyMaintenance::Unavailable)
                        | Err(_) => break false,
                    }
                };
                if ready {
                    let page = store
                        .private_nullifier_key_page(at_height, after, 512)
                        .unwrap();
                    refresh.take_spend_keys(wallet, page.at_height, &page.keys, page.next)?;
                } else {
                    refresh.spend_keys_refused(wallet)?;
                }
            }
            other => panic!("this chain needs no {other:?}"),
        }
    }
    assert_eq!(
        wallet.checked_height(),
        chain.finalized_head().unwrap().height()
    );
    Ok(())
}

fn wallet_of(node: &CutEngine) -> Tsp2ScanState {
    let chain = node.chain();
    Tsp2ScanState::new(TrustedGenesisFinalityBundle::for_test(
        chain.rules(),
        chain.genesis(),
        chain.genesis_state().state(),
    ))
    .unwrap()
}

/// What a wallet meets on a node that lets old private rows go, and on one that keeps them. Both run
/// the same chain, with real proofs.
#[test]
#[ignore = "needs the production prover binary; runs real proofs"]
fn a_wallet_works_on_a_node_that_let_old_rows_go_as_far_as_it_can_know_what_it_needs() {
    use crate::chain::private_tests::{STATEMENT_ACCOUNTS, account, proven_enter, proven_transfer};

    let (path, manifest) = private_chain("private-wallet-pruned");
    let full_path = directory("private-wallet-full");
    let mut limits = retention_limits().unwrap();
    limits.keep_private_rows = false;
    let mut node = pruned(&path, &manifest);
    let full = StorageConfig::default();
    let full_chain = ChainStore::open_with_storage_mode(&full_path, &manifest, full).unwrap();
    let mut keeping = CutEngine::new(full_chain, seats()).unwrap();
    prepare_signer(&keeping);
    let chain_id = node.chain().rules().genesis().execution_rules().chain_id();
    let (sender, receiver) = (
        account(STATEMENT_ACCOUNTS[0], chain_id),
        account(STATEMENT_ACCOUNTS[1], chain_id),
    );

    let both = |node: &mut CutEngine, keeping: &mut CutEngine| {
        let head = node.advance().unwrap();
        assert_eq!(
            keeping.advance().unwrap(),
            head,
            "the two nodes run one chain"
        );
    };
    while node.chain().finalized_head().unwrap().height() <= ACTIVATION {
        both(&mut node, &mut keeping);
    }
    for entropy in STATEMENT_ACCOUNTS {
        let (_, signed) = registration(&node, entropy);
        node.admit_private_registration(&signed).unwrap();
        keeping.admit_private_registration(&signed).unwrap();
    }
    both(&mut node, &mut keeping);
    let enter = proven_enter(&node);
    node.admit_private_enter(&enter).unwrap();
    keeping.admit_private_enter(&enter).unwrap();
    both(&mut node, &mut keeping);

    // This wallet reads the chain while all of it is there, then goes away.
    let mut away = wallet_of(&node);
    refreshed(&node, &mut away, &sender).unwrap();
    assert_eq!(
        away.notes().notes().count(),
        2,
        "the two notes of the ENTER"
    );

    let transfer = proven_transfer(&node);
    node.admit_private_transfer(&transfer).unwrap();
    keeping.admit_private_transfer(&transfer).unwrap();
    both(&mut node, &mut keeping);
    while node.chain().finalized_head().unwrap().height() < SNAPSHOT_AT {
        both(&mut node, &mut keeping);
    }

    // This one stays with the node until just before the old rows go.
    let mut staying = wallet_of(&node);
    refreshed(&node, &mut staying, &receiver).unwrap();
    let balance = staying.notes().notes().count();
    assert!(balance > 0, "the transfer reached the receiver");

    assert!(passes(&node, limits), "the first passes move the boundary");
    let kept = node.chain().store().tsp2_rows_kept().unwrap();
    assert!(
        kept.first_note > 0 && kept.first_spend_height > ACTIVATION,
        "old rows went: {kept:?}"
    );

    // A wallet that kept up goes on: the rows it needs are all there.
    for _ in 0..3 {
        both(&mut node, &mut keeping);
    }
    refreshed(&node, &mut staying, &receiver).unwrap();
    assert_eq!(staying.notes().notes().count(), balance);

    // A wallet whose place in the log is gone hears that, and keeps what it knows.
    assert!(matches!(
        refreshed(&node, &mut away, &sender),
        Err(Tsp2WalletError::SpendsUnavailable | Tsp2WalletError::NotesUnavailable(_))
    ));

    // A wallet of an account with a record, restored from its seed, hears that it needs more than
    // this node holds, never a balance of nothing.
    let mut restored = wallet_of(&node);
    assert!(matches!(
        refreshed(&node, &mut restored, &receiver),
        Err(Tsp2WalletError::NotesUnavailable(0))
    ));

    // A node that keeps the rows brings it all back, with no cut left of those days.
    let mut restored = wallet_of(&keeping);
    refreshed(&keeping, &mut restored, &receiver).unwrap();
    assert_eq!(restored.notes().notes().count(), balance);

    // An account with no record can hold no note: it starts here, whatever went before.
    let new = account([0x5a; 32], chain_id);
    let mut fresh = wallet_of(&node);
    refreshed(&node, &mut fresh, &new).unwrap();
    assert_eq!(fresh.notes().notes().count(), 0);
    assert!(fresh.checked_height() >= SNAPSHOT_AT);
    let (_, signed) = registration(&node, [0x5a; 32]);
    node.admit_private_registration(&signed).unwrap();
    keeping.admit_private_registration(&signed).unwrap();
    both(&mut node, &mut keeping);
    refreshed(&node, &mut fresh, &new).unwrap();

    // A node that lies about the log cannot make a registered account start at the head.
    let current = state(&node);
    let anchor = Tsp2WalletAnchor::new(
        current.head(),
        *current.state(),
        &current.record_bytes(),
        &current.registry_bytes(),
    )
    .unwrap();
    let mut hidden: Vec<_> = node
        .private_records_from(0, 512)
        .unwrap()
        .into_iter()
        .map(|row| (row.owner, row.record))
        .collect();
    assert!(anchor.holds_record(&hidden, receiver.owner()).unwrap());
    hidden.retain(|(owner, _)| *owner != receiver.owner());
    assert!(
        anchor.holds_record(&hidden, receiver.owner()).is_err(),
        "the log no longer rebuilds"
    );

    drop((node, keeping));
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&full_path);
}
