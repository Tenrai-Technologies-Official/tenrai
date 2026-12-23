//! A node started from a snapshot of a chain with private transfers: it holds the private state of the
//! snapshot, checked against its roots, follows the chain from there, and verifies statements that anchor
//! below the snapshot. Compact recovery rows remain complete after snapshot bootstrap.

use super::*;

#[path = "snapshot_genesis.rs"]
mod genesis;
use crate::StorageConfig;
use crate::chain::private_stage::PrivateItemAdmission;
use crate::chain::snapshot_fixture::{continuation_limits, restore_snapshot, stage_snapshot};
use std::path::Path;
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationRecord, BootstrapContinuationRecordKind as Kind,
};
use tenrai_traidag_storage::FinalizedStateLocator;

fn restored(
    source: &CutEngine,
    manifest: &GenesisManifest,
    root: &Path,
    label: &str,
    storage: StorageConfig,
) -> CutEngine {
    let (_, genesis) = manifest.build().unwrap();
    let chain = restore_snapshot(
        source,
        genesis,
        &root.join(label),
        &root.join(format!("{label}-package")),
        storage,
    );
    CutEngine::new(chain, Vec::new()).unwrap()
}

/// Both nodes hold the same head, private state and record of every height above `from`.
fn same_chain(first: &CutEngine, second: &CutEngine) {
    assert_eq!(
        first.chain().finalized_head().unwrap(),
        second.chain().finalized_head().unwrap()
    );
    assert_eq!(state(first), state(second));
    assert_eq!(balanced(first), balanced(second));
}

fn recipient(
    node: &CutEngine,
    owner: SpendLock,
) -> Option<tenrai_traidag::tsp2::Tsp2RecipientRecord> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    state(node).recipient(&view.state_nodes(), owner).unwrap()
}

fn locator_at(node: &CutEngine, height: u64) -> FinalizedStateLocator {
    let chain = node.chain();
    chain
        .store()
        .finalized_locator_at(chain.genesis(), chain.rules(), height)
        .unwrap()
        .unwrap()
}

/// The reasons of an error and its causes, for checking why a package was refused.
fn reasons(error: &dyn std::error::Error) -> String {
    let mut reasons = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        reasons = format!("{reasons} / {inner}");
        cause = inner.source();
    }
    reasons
}

/// A source with one registration, and enough cuts below its head for a window of anchors.
fn source_with_a_record(label: &str) -> (PathBuf, PathBuf, GenesisManifest, CutEngine, Vec<u8>) {
    let root = directory(label);
    std::fs::create_dir_all(&root).unwrap();
    let (path, manifest) = private_chain(&format!("{label}-source"));
    let mut source = open(&path, &manifest);
    for _ in 1..=ACTIVATION {
        source.advance().unwrap();
    }
    let (_, bytes) = registration(&source, SENDER_ENTROPY);
    source.admit_private_registration(&bytes).unwrap();
    for _ in 0..3 {
        source.advance().unwrap();
    }
    (root, path, manifest, source, bytes)
}

/// The snapshot brings the private state; the node goes on from it, serves a snapshot of its own, and
/// comes back after a restart. Nothing of this needs a private row from before the snapshot.
#[test]
fn a_node_goes_on_from_a_snapshot_of_a_chain_with_private_state() {
    let (root, source_path, manifest, mut source, signed) =
        source_with_a_record("private-snapshot");
    let owner = crate::chain::private_tests::registration_frame(&signed)
        .unwrap()
        .authorization()
        .owner();
    let mut node = restored(&source, &manifest, &root, "first", StorageConfig::default());
    same_chain(&node, &source);
    assert_eq!(state(&node).record_count(), 1);
    assert_eq!(
        recipient(&node, owner),
        recipient(&source, owner),
        "the registry index came along"
    );

    assert_eq!(
        node.private_records_from(0, 8).unwrap(),
        source.private_records_from(0, 8).unwrap()
    );
    let snapshot = node.chain().recovery_snapshot_anchor().unwrap();
    assert_eq!(
        node.private_nullifiers_from(snapshot.height(), 8).unwrap(),
        source
            .private_nullifiers_from(snapshot.height(), 8)
            .unwrap(),
    );

    // Every height a later statement may anchor to reads as on the source, from the rows it brought.
    let head = node.chain().finalized_head().unwrap().height();
    for height in ACTIVATION..head {
        let locator = locator_at(&source, height);
        let chain = node.chain();
        let anchor = chain
            .store()
            .tsp2_anchor_state(chain.genesis(), chain.rules(), locator)
            .unwrap();
        let chain = source.chain();
        let expected = chain
            .store()
            .tsp2_anchor_state(chain.genesis(), chain.rules(), locator)
            .unwrap();
        assert_eq!(anchor, expected, "the anchor at {height}");
        assert!(anchor.is_some());
    }

    // Reject anchors from another chain on both history paths.
    let locator = locator_at(&source, head - 1);
    let other = FinalizedStateLocator::new(head - 1, Hash384([7; 48]), locator.state_root());
    let chain = node.chain();
    assert!(
        chain
            .store()
            .tsp2_anchor_state(chain.genesis(), chain.rules(), other)
            .is_err()
    );

    // It follows: a registration above the snapshot joins the state and the rows.
    let (joining, bytes) = registration(&source, RECEIVER_ENTROPY);
    source.admit_private_registration(&bytes).unwrap();
    let outcome = source.advance_detailed().unwrap();
    let items = outcome.payload.private.clone();
    assert!(matches!(
        node.apply_certified_cut(outcome.payload.clone()),
        Err(CutEngineError::PrivatePool(Tsp2PoolError::Missing(missing))) if missing == items
    ));
    for id in items.ids() {
        assert_eq!(
            node.admit_private_item(id, &bytes),
            PrivateItemAdmission::Admitted
        );
    }
    node.apply_certified_cut(outcome.payload).unwrap();
    same_chain(&node, &source);
    assert_eq!(
        recipient(&node, joining.owner()),
        recipient(&source, joining.owner())
    );
    let rows = node.private_records_from(1, 8).unwrap();
    assert_eq!(rows.len(), 1, "the record above the snapshot has its row");
    assert_eq!(rows[0].owner, joining.owner());

    // The restored node serves a snapshot itself, with the anchors it was given.
    let second = restored(&node, &manifest, &root, "second", StorageConfig::default());
    same_chain(&second, &source);
    drop(second);

    // After a restart nothing changed, and it follows on.
    let target = root.join("first");
    drop(node);
    let mut node =
        CutEngine::new(ChainStore::open(&target, &manifest).unwrap(), Vec::new()).unwrap();
    same_chain(&node, &source);
    let outcome = source.advance_detailed().unwrap();
    node.apply_certified_cut(outcome.payload).unwrap();
    same_chain(&node, &source);

    drop((node, source));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&source_path);
}

fn with_records(
    continuation: BootstrapContinuation,
    change: impl FnOnce(&mut Vec<BootstrapContinuationRecord>),
) -> BootstrapContinuation {
    let mut records = continuation.records().to_vec();
    change(&mut records);
    BootstrapContinuation::new(records, continuation_limits()).unwrap()
}

fn position(records: &[BootstrapContinuationRecord], kind: Kind) -> usize {
    records
        .iter()
        .position(|record| record.kind() == kind)
        .expect("the package holds such a record")
}

/// Everything a package brings for private anchors is bound: nothing may be left out, added or changed.
#[test]
fn a_package_cannot_bring_other_private_anchors_than_the_chain_holds() {
    let (root, source_path, manifest, source, _) = source_with_a_record("private-snapshot-package");
    let attempt = |label: &str, change: fn(BootstrapContinuation) -> BootstrapContinuation| {
        let (_, genesis) = manifest.build().unwrap();
        stage_snapshot(
            &source,
            genesis,
            &root.join(label),
            &root.join(format!("{label}-package")),
            StorageConfig::default(),
            change,
        )
        .map(|_| ())
        .err()
        .map(|error| reasons(&error))
    };

    let refused = attempt("no-anchor", |continuation| {
        with_records(continuation, |records| {
            let first = position(records, Kind::PrivateAnchor);
            records.remove(first);
        })
    });
    assert!(
        refused
            .as_ref()
            .is_some_and(|why| why.contains("no private anchor")),
        "{refused:?}"
    );

    let refused = attempt("no-value", |continuation| {
        with_records(continuation, |records| {
            let first = position(records, Kind::PrivateValue);
            records.remove(first);
        })
    });
    assert!(
        refused
            .as_ref()
            .is_some_and(|why| why.contains("private state value")),
        "{refused:?}"
    );

    let refused = attempt("changed-value", |continuation| {
        with_records(continuation, |records| {
            let first = position(records, Kind::PrivateValue);
            let mut value = records[first].value().unwrap().to_vec();
            *value.last_mut().unwrap() ^= 1;
            records[first] = BootstrapContinuationRecord::new(
                Kind::PrivateValue,
                records[first].key().to_vec(),
                value,
            );
        })
    });
    assert!(refused.is_some(), "a changed value is refused");

    let refused = attempt("changed-anchor", |continuation| {
        with_records(continuation, |records| {
            let first = position(records, Kind::PrivateAnchor);
            let mut value = records[first].value().unwrap().to_vec();
            *value.last_mut().unwrap() ^= 1;
            records[first] = BootstrapContinuationRecord::new(
                Kind::PrivateAnchor,
                records[first].key().to_vec(),
                value,
            );
        })
    });
    assert!(refused.is_some(), "a changed anchor is refused");

    let refused = attempt("surplus-value", |continuation| {
        with_records(continuation, |records| {
            let last = position(records, Kind::PrivateValue);
            let surplus =
                BootstrapContinuationRecord::new(Kind::PrivateValue, vec![0; 48], vec![1]);
            records.insert(last, surplus);
        })
    });
    assert!(
        refused
            .as_ref()
            .is_some_and(|why| why.contains("differ from the derived closure")),
        "{refused:?}"
    );

    assert_eq!(
        attempt("honest", |continuation| continuation),
        None,
        "the unchanged package stages"
    );
    drop(source);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&source_path);
}

/// With real proofs: the snapshot carries spent nullifiers, so a replayed statement is refused on the new
/// node, and an EXIT that anchors below the snapshot runs there and balances.
#[test]
#[ignore = "needs the production prover binary; runs three real proofs"]
fn a_statement_anchored_below_the_snapshot_runs_on_a_node_started_from_it() {
    let root = directory("private-snapshot-proofs");
    std::fs::create_dir_all(&root).unwrap();
    let (source_path, manifest) = private_chain("private-snapshot-proofs-source");
    let depositor = MlDsa65KeygenSeed::from_bytes([0x6c; 32]);
    let fixture = funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), FUNDING);
    let mut source = open(&source_path, &manifest);
    let chain_id = source
        .chain()
        .rules()
        .genesis()
        .execution_rules()
        .chain_id();
    let profile = Tsp2Profile::release();
    let (suite, schedule, fee) = (
        profile.suite(),
        profile.schedule_bytes(),
        profile.transfer_fee_atoms(),
    );
    for _ in 1..=ACTIVATION {
        source.advance().unwrap();
    }
    let sender = account(SENDER_ENTROPY, chain_id);
    let receiver = account(RECEIVER_ENTROPY, chain_id);
    let rules_hash = source.chain().finalized_head().unwrap().params_hash();
    for (index, wallet) in [&sender, &receiver].into_iter().enumerate() {
        let signed = wallet
            .registration(rules_hash, [0x31; ML_DSA65_SIGNING_RANDOMNESS_BYTES])
            .unwrap();
        // A registration runs only inside its sponsor-funded frame.
        let authorization =
            tenrai_traidag::tsp2::Tsp2RecipientRegistryAuthorization::from_bytes(&signed.encode())
                .unwrap();
        let funded = fund_registration(&source, authorization, index as u8);
        source
            .admit_private_registration(&funded.canonical_bytes())
            .unwrap();
    }
    source.advance().unwrap();

    // ENTER and TRANSFER run before the snapshot, so its nullifier set is not empty.
    let anchor_cut = anchor(&source);
    let recipient_paths = paths(&source, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let enter = anchor_cut
        .prepare_enter(
            suite,
            &schedule,
            &Tsp2EnterPlan {
                inputs: &[(fixture.outpoint, FUNDING)],
                notes: &[
                    (&recipient_paths[0], FIRST_NOTE),
                    (&recipient_paths[0], FUNDING - fee - FIRST_NOTE),
                ],
                valid_from_height: height + 1,
                valid_until_height: height + 20,
            },
            &mut OsRng,
        )
        .unwrap();
    let next_rules = source.chain().rules().at(height + 1).execution_rules();
    let payments = PaymentRules::from_execution_rules(next_rules);
    let limits = payments.ledger().transaction_limits();
    let rules_hash = payments
        .signed_ledger_hash(enter.statement().prefix().protocol_version)
        .unwrap();
    let transaction = signed(
        enter.transaction_body(rules_hash, limits).unwrap(),
        &depositor,
        FUNDING,
        limits,
    );
    source
        .admit_private_enter(
            &enter
                .frame(transaction, prove(enter.prover_input()))
                .unwrap(),
        )
        .unwrap();
    source.advance().unwrap();

    let anchor_cut = anchor(&source);
    let recipient_paths = paths(&source, &anchor_cut, &[&sender, &receiver]);
    let height = anchor_cut.height();
    let sender_notes = scanned(&source, &[&sender]);
    let sources: Vec<u64> = sender_notes.notes().map(|note| note.leaf_index()).collect();
    let transfer = sender_notes
        .prepare_transfer(
            &sender,
            &anchor_cut,
            suite,
            &schedule,
            &Tsp2TransferPlan {
                sources: [sources[0], sources[1]],
                sender: &recipient_paths[0],
                receiver: &recipient_paths[1],
                amount_atoms: TRANSFERRED,
                valid_from_height: height + 1,
                valid_until_height: height + 20,
            },
            &mut OsRng,
        )
        .unwrap();
    let artifact = transfer.artifact(prove(transfer.prover_input())).unwrap();
    let transfer_id = statement_item(Tsp2StatementClass::Transfer, transfer.statement_digest());
    source.admit_private_transfer(&artifact).unwrap();
    source.advance().unwrap();

    // The EXIT anchors here; the snapshot comes two cuts later.
    let destination = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x6d; 32])
            .public_key()
            .as_bytes(),
    );
    let anchor_cut = anchor(&source);
    let recipient_paths = paths(&source, &anchor_cut, &[&receiver]);
    let height = anchor_cut.height();
    let receiver_notes = scanned(&source, &[&receiver]);
    let note = receiver_notes
        .notes()
        .next()
        .expect("the receiver holds one note")
        .leaf_index();
    let exit = receiver_notes
        .prepare_exit(
            &receiver,
            &anchor_cut,
            suite,
            &schedule,
            &Tsp2ExitPlan {
                sources: &[note],
                sender: &recipient_paths[0],
                destination,
                valid_from_height: height + 1,
                valid_until_height: height + 20,
            },
            &mut OsRng,
        )
        .unwrap();
    let frame = exit.frame(prove(exit.prover_input())).unwrap();
    let exit_id = statement_item(Tsp2StatementClass::Exit, exit.statement_digest());
    source.advance().unwrap();
    source.advance().unwrap();

    let mut node = restored(
        &source,
        &manifest,
        &root,
        "target",
        StorageConfig::default(),
    );
    same_chain(&node, &source);
    assert_eq!(
        node.private_notes_from(0, 8).unwrap(),
        source.private_notes_from(0, 8).unwrap(),
    );
    let snapshot = node.chain().recovery_snapshot_anchor().unwrap().height();
    assert_eq!(
        node.private_nullifiers_from(snapshot, 8).unwrap(),
        source.private_nullifiers_from(snapshot, 8).unwrap(),
    );

    // The spent nullifiers came with the snapshot: the same transfer is stale here, not false.
    assert_eq!(
        node.admit_private_item(transfer_id, &artifact),
        PrivateItemAdmission::Ignored
    );
    assert_eq!(node.private_pool_counts().0, 0);

    // A false proof anchored below the snapshot is recognized as false.
    let mut tampered = frame.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        node.admit_private_item(exit_id, &tampered),
        PrivateItemAdmission::Invalid
    );

    // The anchor lies below the snapshot, and the node verifies the proof against it all the same.
    assert_eq!(
        node.admit_private_item(exit_id, &frame),
        PrivateItemAdmission::Admitted
    );
    source.admit_private_exit(&frame).unwrap();
    let outcome = source.advance_detailed().unwrap();
    node.apply_certified_cut(outcome.payload).unwrap();
    same_chain(&node, &source);
    let exit_output = OutPoint {
        transaction_id: exit.statement_digest(),
        output_index: 0,
    };
    let paid = unspent(&node, exit_output).expect("the EXIT created its output");
    assert_eq!(paid.amount(), TRANSFERRED - fee);
    assert_eq!(paid.lock(), destination);
    assert_eq!(
        node.private_item(exit_id).unwrap(),
        Some(frame),
        "it serves what it ran"
    );
    assert_eq!(
        node.private_nullifiers_from(snapshot + 1, 8).unwrap().len(),
        1,
        "the nullifier row above the snapshot"
    );

    drop((node, source));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&source_path);
}

#[path = "snapshot_release.rs"]
mod release;
