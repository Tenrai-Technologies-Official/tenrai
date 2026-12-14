use super::*;
use tenrai_primitives::Hash384;
use tenrai_primitives::params::consensus::REGISTRATION_WINDOW_HEIGHTS;
use tenrai_traidag::{CertifiedSnapshotBridgeLimits, NativeOperation, VALIDATOR_HEARTBEAT_CONTEXT};

/// The genesis validator of the development manifest.
const VALIDATOR_ID: Hash384 = Hash384([0xa1; 48]);

/// A heartbeat of the genesis validator paid from `coin`, and what is left of the coin.
fn heartbeat(node: &CutEngine, coin: &Coin, owner: &MlDsa65KeygenSeed) -> (WireTransaction, Coin) {
    let seats = seats();
    let validator = &seats[0].seed;
    let chain = node.chain();
    let snapshot = chain
        .validator_heartbeat_snapshot(VALIDATOR_ID, &validator.public_key().to_bytes(), &[])
        .unwrap();
    let rules = chain.rules().genesis().execution_rules();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let from = chain.finalized_head().unwrap().height();
    let build = |fee: u128| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Heartbeat,
            from,
            from + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![coin.outpoint],
            vec![TxOutput {
                amount: coin.amount - fee,
                lock,
            }],
            Some(NativeOperation::Heartbeat {
                validator_id: VALIDATOR_ID,
                expected_consensus_key_version: snapshot.validator().consensus_key_version(),
                expected_heartbeat_epoch: snapshot.validator().last_heartbeat_epoch(),
            }),
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let spend = owner
            .sign(
                body.spend_message(0, coin.amount, lock).unwrap().as_bytes(),
                SPEND_CONTEXT,
                [0x3c; 32],
            )
            .unwrap();
        let alive = validator
            .sign(
                body.validator_heartbeat_message().as_bytes(),
                VALIDATOR_HEARTBEAT_CONTEXT,
                [0x3d; 32],
            )
            .unwrap();
        WireTransaction::new(
            body,
            vec![
                Witness::inline(owner.public_key().to_bytes(), spend.to_bytes()),
                Witness::inline(validator.public_key().to_bytes(), alive.to_bytes()),
            ],
            rules.ledger().transaction_limits(),
        )
        .unwrap()
    };
    let fee = u128::from(rules.ledger().mass_rules().mass(&build(0)).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    let transaction = build(fee);
    let change = Coin {
        outpoint: OutPoint {
            transaction_id: transaction.transaction_id(),
            output_index: 0,
        },
        amount: coin.amount - fee,
        spendable: true,
    };
    (transaction, change)
}

fn grow_to(node: &mut CutEngine, height: u64) {
    while node.chain().finalized_head().unwrap().height() < height {
        node.advance().unwrap();
    }
}

/// The start of the epoch after `height`.
fn next_epoch_start(height: u64) -> u64 {
    (height / DAY_CUTS + 1) * DAY_CUTS
}

#[test]
fn a_pruned_provider_can_export_the_latest_epoch_end_after_activation() {
    let _guard = exclusive();
    let fixture = short_day_fixture();
    let path = directory("pruned-epoch-end-provider");
    let storage = Kind::Pruned.storage();
    let mut node = engine(&path, &fixture, storage);
    node.keep_state_history_cuts(64);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    let mut coin = Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    };
    grow_to(&mut node, DAY_CUTS - 1);
    crate::chain::snapshot_bridge_tests::store_bridge(node.chain(), DAY_CUTS - 1);
    for epoch in 1..3 {
        grow_to(&mut node, epoch * DAY_CUTS + 1);
        let (transaction, change) = heartbeat(&node, &coin, &fixture.owner);
        mine(&mut node, vec![transaction]);
        while !holds(&node, change.outpoint) {
            node.advance().unwrap();
        }
        coin = change;
        let end = (epoch + 1) * DAY_CUTS - 1;
        grow_to(&mut node, end);
        crate::chain::snapshot_bridge_tests::store_bridge(node.chain(), end);
    }

    let end = node.chain().finalized_head().unwrap();
    grow_to(&mut node, end.height() + 4);
    drop(node);

    let chain = open(&path, &fixture);
    let store = chain.store();
    store.keep_private_values_for_test(SHORT_VALUE_WINDOW);
    passes_under(&chain, short_day_policy(), retention_limits().unwrap());
    let origin = DAY_CUTS - 2;
    assert!(store.history_retirement_cursor().unwrap() > origin);

    let (genesis, rules) = (chain.genesis(), chain.rules());
    let written = export_snapshot_package(&chain, end, &path.join("packages"), &|| false)
        .unwrap()
        .unwrap();
    assert!(store.history_retirement_held().unwrap().contains(&origin));
    let package = BootstrapBundlePackage::open(
        &written,
        genesis,
        rules,
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let bridge_limits = CertifiedSnapshotBridgeLimits::standard();
    let mut anchor = crate::chain::snapshot_bridge_tests::genesis_anchor(&chain);
    let bridges = store
        .load_rooted_certified_snapshot_bridge_path_from_anchor(
            genesis,
            rules,
            anchor,
            bridge_limits,
        )
        .unwrap();
    let mut committees = Vec::new();
    for stored in bridges {
        let (next, proven) = stored
            .bridge()
            .verify_committees_from_anchor(rules, genesis, anchor, bridge_limits)
            .unwrap();
        anchor = next;
        committees.extend(proven);
    }
    let recovered = package
        .verify(
            anchor.trusted_checkpoint(),
            &committees,
            snapshot_semantic_limits().unwrap(),
        )
        .unwrap();
    assert_eq!(recovered.head(), end);
    drop(chain);
    std::fs::remove_dir_all(path).unwrap();
}

/// An export of the epoch end after an activation that stops after its first segment goes on after
/// a restart: the node adds more cuts than its state history keeps and cleans up meanwhile, yet the
/// hold keeps the state, the committee's origin cut stays, and the finished package checks out.
#[test]
fn a_pruned_provider_finishes_an_export_it_stopped_after_a_restart_and_cleanup() {
    use crate::chain::snapshot_packages::{SnapshotPackageExportError, remove_interrupted_package};
    use tenrai_traidag_storage::{SnapshotExportError, SnapshotPackageWriteError};

    const SMALL_SEGMENT_BYTES: usize = 2_048;
    let _guard = exclusive();
    let fixture = short_day_fixture();
    let path = directory("pruned-epoch-end-resume");
    let packages = directory("pruned-epoch-end-resume-packages");
    let storage = Kind::Pruned.storage();
    let mut node = engine(&path, &fixture, storage);
    node.keep_state_history_cuts(64);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    let mut coin = Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    };
    grow_to(&mut node, DAY_CUTS - 1);
    crate::chain::snapshot_bridge_tests::store_bridge(node.chain(), DAY_CUTS - 1);
    for epoch in 1..3 {
        grow_to(&mut node, epoch * DAY_CUTS + 1);
        let (transaction, change) = heartbeat(&node, &coin, &fixture.owner);
        mine(&mut node, vec![transaction]);
        while !holds(&node, change.outpoint) {
            node.advance().unwrap();
        }
        coin = change;
        let end = (epoch + 1) * DAY_CUTS - 1;
        grow_to(&mut node, end);
        crate::chain::snapshot_bridge_tests::store_bridge(node.chain(), end);
    }
    let end = node.chain().finalized_head().unwrap();
    grow_to(&mut node, end.height() + 4);
    drop(node);

    let origin = DAY_CUTS - 2;
    let held = |chain: &ChainStore| {
        chain
            .store()
            .package_export_hold()
            .unwrap()
            .is_some_and(|hold| hold.locator().height() == end.height())
    };
    let chain = open(&path, &fixture);
    chain
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    chain
        .store()
        .cap_package_segments_for_test(SMALL_SEGMENT_BYTES);
    passes_under(&chain, short_day_policy(), retention_limits().unwrap());
    chain.store().stop_package_after_segments_for_test(1);
    let stopped = export_snapshot_package(&chain, end, &packages, &|| false);
    chain.store().stop_package_after_segments_for_test(0);
    assert!(
        matches!(
            stopped,
            Err(SnapshotPackageExportError::Package(
                SnapshotPackageWriteError::Snapshot(SnapshotExportError::Stopping)
            ))
        ),
        "the export stops after its first segment: {stopped:?}"
    );
    assert!(held(&chain), "the stopped export keeps its hold");
    drop(chain);

    let mut node = engine(&path, &fixture, storage);
    node.keep_state_history_cuts(64);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    grow_to(&mut node, end.height() + 4 + 3 * 64);
    drop(node);

    let chain = open(&path, &fixture);
    let store = chain.store();
    store.keep_private_values_for_test(SHORT_VALUE_WINDOW);
    store.cap_package_segments_for_test(SMALL_SEGMENT_BYTES);
    passes_under(&chain, short_day_policy(), retention_limits().unwrap());
    assert!(
        held(&chain),
        "the hold outlasts the restart and the cleanup"
    );
    assert!(
        store.state_history_floor() <= end.height(),
        "the state of the epoch end stays: floor {}",
        store.state_history_floor()
    );
    assert!(
        store.history_retirement_held().unwrap().contains(&origin),
        "the origin of the committee stays"
    );
    remove_interrupted_package(&packages).unwrap();
    let written = export_snapshot_package(&chain, end, &packages, &|| false)
        .unwrap()
        .unwrap();
    assert!(
        store.package_went_on_after_for_test() >= 1,
        "the export goes on from the segment it wrote"
    );

    let (genesis, rules) = (chain.genesis(), chain.rules());
    let package = BootstrapBundlePackage::open(
        &written,
        genesis,
        rules,
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let bridge_limits = CertifiedSnapshotBridgeLimits::standard();
    let mut anchor = crate::chain::snapshot_bridge_tests::genesis_anchor(&chain);
    let bridges = store
        .load_rooted_certified_snapshot_bridge_path_from_anchor(
            genesis,
            rules,
            anchor,
            bridge_limits,
        )
        .unwrap();
    let mut committees = Vec::new();
    for stored in bridges {
        let (next, proven) = stored
            .bridge()
            .verify_committees_from_anchor(rules, genesis, anchor, bridge_limits)
            .unwrap();
        anchor = next;
        committees.extend(proven);
    }
    let recovered = package
        .verify(
            anchor.trusted_checkpoint(),
            &committees,
            snapshot_semantic_limits().unwrap(),
        )
        .unwrap();
    assert_eq!(recovered.head(), end);
    drop(chain);
    let _ = std::fs::remove_dir_all(&packages);
    let mut staging = packages.file_name().unwrap().to_os_string();
    staging.push(".staging");
    let _ = std::fs::remove_dir_all(packages.with_file_name(staging));
    std::fs::remove_dir_all(path).unwrap();
}

/// While no successor covers enough stake the committee stays with its origin: old cuts retire past
/// it, that one cut stays by itself, and a restart keeps it. A heartbeat brings a successor; the
/// origin stays while the epoch end before the activation can still be exported and goes once the
/// state floor passes that epoch end, within a bounded number of cuts.
#[test]
#[ignore = "acceptance: seven short days; minutes in a release build"]
fn a_cut_an_extended_committee_names_stays_alone_and_goes_after_it() {
    let _guard = exclusive();
    let fixture = short_day_fixture();
    let path = directory("pruned-history-extended-committee");
    let storage = Kind::Pruned.storage();
    let limits = retention_limits().unwrap();

    let mut node = engine(&path, &fixture, storage);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    node.advance().unwrap();
    grow_to(&mut node, 5 * DAY_CUTS + 3);
    drop(node);

    let chain = open(&path, &fixture);
    passes_under(&chain, short_day_policy(), limits);
    let store = chain.store();
    let cursor = store.history_retirement_cursor().unwrap();
    let held = store.history_retirement_held().unwrap();
    let origin = 2 * DAY_CUTS - 2;
    assert_eq!(held, vec![origin], "the origin of the extended committee");
    assert!(
        cursor > 3 * DAY_CUTS,
        "the retirement stands at {cursor}: {}",
        store
            .history_retirement_gates(chain.genesis(), chain.rules())
            .unwrap()
    );
    for at in 1..cursor {
        assert_eq!(
            store.cut_id_at_height(at).unwrap().is_some(),
            at == origin,
            "at {at}"
        );
    }
    drop(chain);

    let mut node = engine(&path, &fixture, storage);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    let coin = Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    };
    let (transaction, change) = heartbeat(&node, &coin, &fixture.owner);
    mine(&mut node, vec![transaction]);
    while !holds(&node, change.outpoint) {
        node.advance().unwrap();
    }
    let head = node.chain().finalized_head().unwrap().height();
    let activation = next_epoch_start(next_epoch_start(head));
    let last_end = activation - 1;
    grow_to(&mut node, activation + REGISTRATION_WINDOW_HEIGHTS);
    let floor = node.chain().store().state_history_floor();
    drop(node);

    if floor <= last_end {
        let chain = open(&path, &fixture);
        passes_under(&chain, short_day_policy(), limits);
        let held = chain.store().history_retirement_held().unwrap();
        assert!(
            held.contains(&origin),
            "the state of the epoch end {last_end} stands from {floor} on, so its origin stays: {held:?}"
        );
        assert!(chain.store().cut_id_at_height(origin).unwrap().is_some());
        drop(chain);
    }

    let mut node = engine(&path, &fixture, storage);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    let from = node.chain().finalized_head().unwrap().height();
    while node.chain().store().state_history_floor() <= last_end {
        node.advance().unwrap();
        let added = node.chain().finalized_head().unwrap().height() - from;
        assert!(
            added <= 2 * REGISTRATION_WINDOW_HEIGHTS,
            "the floor stays at {} after {added} more cuts",
            node.chain().store().state_history_floor()
        );
    }
    drop(node);

    let chain = open(&path, &fixture);
    passes_under(&chain, short_day_policy(), limits);
    let store = chain.store();
    let held = store.history_retirement_held().unwrap();
    assert!(!held.contains(&origin), "the origin stays: {held:?}");
    assert_eq!(store.cut_id_at_height(origin).unwrap(), None);
    assert!(
        store.history_retirement_cursor().unwrap() > cursor,
        "the retirement went on"
    );
    drop(chain);
    let _ = std::fs::remove_dir_all(&path);
}
