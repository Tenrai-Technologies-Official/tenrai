use super::*;

/// Payments per cut, each with eight outputs, so the anchors of queued work differ from the head.
const PAYMENTS_PER_CUT: usize = 4;

/// Signed payments are large; a block holds four of them.
const PAYMENTS_PER_BLOCK: usize = 4;

/// Enough large coins for a payment in every cut while each waits a cut for its change.
const LARGE_COINS: usize = 2 * PAYMENTS_PER_CUT;

const OUTPUTS: usize = 8;

const SMALL_OUTPUT: u128 = 1_000;

/// The first retention pass moves the boundary here, once a day of 40 cuts has passed.
pub(super) const SNAPSHOT_AT: u64 = 44;

/// Past that by more than the registration window, so its anchors are long released.
const GROWN_TO: u64 = SNAPSHOT_AT + 100;

pub(super) const RESTORED_CUTS: u64 = 3;

/// Spends `coin` into `large` equal coins and small outputs that are never spent again.
pub(super) fn split(
    node: &CutEngine,
    coin: &Coin,
    owner: &MlDsa65KeygenSeed,
    large: usize,
) -> (WireTransaction, Vec<Coin>) {
    let rules = node.chain().rules().genesis().execution_rules();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let from = node.chain().finalized_head().unwrap().height();
    let build = |fee: u128| {
        let small = (OUTPUTS - large) as u128 * SMALL_OUTPUT;
        let each = (coin.amount - fee - small) / large as u128;
        let outputs = (0..OUTPUTS)
            .map(|index| TxOutput {
                amount: if index < large { each } else { SMALL_OUTPUT },
                lock,
            })
            .collect();
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Payment,
            from,
            from + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![coin.outpoint],
            outputs,
            None,
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let message = body.spend_message(0, coin.amount, lock).unwrap();
        let signature = owner
            .sign(message.as_bytes(), SPEND_CONTEXT, [0x3c; 32])
            .unwrap();
        let payment = WireTransaction::new(
            body,
            vec![Witness::inline(
                owner.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        (payment, each)
    };
    let (probe, _) = build(0);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    let (payment, each) = build(fee);
    let coins = (0..large)
        .map(|index| Coin {
            outpoint: OutPoint {
                transaction_id: payment.transaction_id(),
                output_index: index as u32,
            },
            amount: each,
            spendable: false,
        })
        .collect();
    (payment, coins)
}

/// Grows the chain with `PAYMENTS_PER_CUT` payments in every cut once enough coins exist.
pub(super) fn grow_loaded(
    node: &mut CutEngine,
    owner: &MlDsa65KeygenSeed,
    coins: &mut Vec<Coin>,
    to: u64,
) {
    grow_loaded_with_follower(node, owner, coins, to, None);
}

pub(super) fn grow_loaded_with_follower(
    node: &mut CutEngine,
    owner: &MlDsa65KeygenSeed,
    coins: &mut Vec<Coin>,
    to: u64,
    mut follower: Option<&mut CutEngine>,
) {
    while node.chain().finalized_head().unwrap().height() < to {
        for coin in coins.iter_mut() {
            if !coin.spendable && holds(node, coin.outpoint) {
                coin.spendable = true;
            }
        }
        let mut payments = Vec::new();
        let mut kept = Vec::new();
        let mut large_coins = coins.len();
        for coin in coins.drain(..) {
            if coin.spendable && payments.len() < PAYMENTS_PER_CUT {
                let large = if large_coins < LARGE_COINS { 2 } else { 1 };
                large_coins += large - 1;
                let (payment, change) = split(node, &coin, owner, large);
                payments.push(payment);
                kept.extend(change);
            } else {
                kept.push(coin);
            }
        }
        *coins = kept;
        if payments.is_empty() {
            mine(node, Vec::new());
        }
        for block in payments.chunks(PAYMENTS_PER_BLOCK) {
            mine(node, block.to_vec());
        }
        let cut = node.advance_detailed().unwrap();
        if let Some(follower) = follower.as_deref_mut() {
            assert_eq!(
                follower.apply_certified_cut(cut.payload).unwrap().head,
                cut.head
            );
        }
    }
}

pub(super) fn open(path: &Path, fixture: &FundedManifest) -> ChainStore {
    ChainStore::open_with_storage_mode(path, &fixture.manifest, Kind::Pruned.storage()).unwrap()
}

pub(super) fn pass(chain: &ChainStore, limits: RetentionLimits) -> Result<bool, String> {
    let policy = PruningPolicy::new(1, FORTY_CUTS_A_DAY_MILLIS).unwrap();
    chain
        .store()
        .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
        .map(|outcome| outcome.checkpoint_updated())
        .map_err(|error| error.to_string())
}

/// The boundary's height and the anchors of the work queued at it.
fn boundary_anchors(chain: &ChainStore) -> (u64, Vec<u64>) {
    let store = chain.store();
    let metadata = store
        .load_retention_metadata(chain.genesis())
        .unwrap()
        .expect("the pass set a boundary");
    assert!(
        metadata.manifest().is_none(),
        "the boundary needs no snapshot"
    );
    let snapshot = metadata.checkpoint().snapshot();
    let view = store
        .finalized_state_at(
            chain.genesis(),
            chain.rules(),
            FinalizedStateLocator::new(snapshot.height(), snapshot.cut_id(), snapshot.state_root()),
        )
        .unwrap();
    let mut anchors = view
        .registration_queue()
        .unwrap()
        .entries()
        .iter()
        .map(|entry| entry.registered().anchor_height())
        .chain(
            view.availability_queue()
                .unwrap()
                .entries()
                .iter()
                .map(|entry| entry.descriptor().anchor_height()),
        )
        .filter(|height| *height < snapshot.height())
        .collect::<Vec<_>>();
    anchors.sort_unstable();
    anchors.dedup();
    (snapshot.height(), anchors)
}

#[test]
fn a_pruned_node_deletes_old_state_under_load_and_a_package_of_its_head_restores() {
    let _guard = exclusive();
    let fixture = funded_manifest();
    let path = directory("pruned-state-history");
    let restored = directory("pruned-state-history-restored");
    let packages = directory("pruned-state-history-packages");
    let storage = Kind::Pruned.storage();
    let limits = retention_limits().unwrap();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, storage);
    node.advance().unwrap();
    grow_loaded(&mut node, &fixture.owner, &mut coins, SNAPSHOT_AT);
    drop(node);

    let chain = open(&path, &fixture);
    assert_eq!(
        pass(&chain, limits),
        Ok(true),
        "the first pass sets the boundary"
    );
    let (boundary, anchors) = boundary_anchors(&chain);
    assert!(
        !anchors.is_empty(),
        "work queued at {boundary} is anchored below it"
    );
    drop(chain);

    let mut node = engine(&path, &fixture, storage);
    grow_loaded(&mut node, &fixture.owner, &mut coins, GROWN_TO);
    drop(node);
    let floor = floor_of(&path, &fixture, storage);
    assert!(
        floor > boundary,
        "the state floor {floor} passed the boundary at {boundary}"
    );
    for height in anchors.iter().copied().chain([boundary]) {
        assert!(
            !complete_at(&path, &fixture, storage, height),
            "the state at {height} is gone from the live store"
        );
    }

    let chain = open(&path, &fixture);
    assert!(pass(&chain, limits).is_ok(), "the next pass still runs");
    let body_floor = chain.storage_status().unwrap().body_history_floor;
    assert!(body_floor > 0, "the passes pruned bodies");
    let head = chain.finalized_head().unwrap();
    let copy = restored_from_new_package(&chain, &fixture.manifest, storage, &packages, &restored);
    drop(chain);
    let mut resumed = CutEngine::new(copy, seats()).unwrap();
    for _ in 0..RESTORED_CUTS {
        resumed.advance().unwrap();
    }
    assert_eq!(
        resumed.chain().finalized_head().unwrap().height(),
        head.height() + RESTORED_CUTS,
        "the restored package executes the work queued in it"
    );
    drop(resumed);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&restored);
    let _ = std::fs::remove_dir_all(&packages);
}

/// Runs retention passes until none has more to do.
fn passes_until_done(chain: &ChainStore, limits: RetentionLimits) {
    passes_under(
        chain,
        PruningPolicy::new(1, FORTY_CUTS_A_DAY_MILLIS).unwrap(),
        limits,
    );
}

pub(super) fn passes_under(chain: &ChainStore, policy: PruningPolicy, limits: RetentionLimits) {
    for _ in 0..10_000 {
        let outcome = chain
            .store()
            .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
            .unwrap();
        if !outcome.pruning_pending() {
            return;
        }
    }
    panic!("the passes never finished");
}

/// Below its floor a pruned node keeps no certified cuts, no block headers and no transaction
/// locations; above it nothing is missing, it goes on after a restart, and a package of its head
/// restores like any other.
#[test]
fn a_pruned_node_retires_what_it_keeps_of_old_cuts_and_goes_on() {
    let _guard = exclusive();
    let fixture = funded_manifest();
    let path = directory("pruned-history-retirement");
    let restored = directory("pruned-history-retirement-restored");
    let packages = directory("pruned-history-retirement-packages");
    let storage = Kind::Pruned.storage();
    let limits = retention_limits().unwrap();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut node = engine(&path, &fixture, storage);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    node.advance().unwrap();
    grow_loaded(&mut node, &fixture.owner, &mut coins, GROWN_TO);
    let (old_height, old_blocks, old_transactions) = {
        let store = node.chain().store();
        let height = (2..GROWN_TO / 2)
            .find(|height| {
                !store
                    .finalized_transaction_locations_at_height(*height, None, 8)
                    .unwrap()
                    .records()
                    .is_empty()
            })
            .expect("a cut with payments");
        let blocks = store.executed_work_at(height).unwrap().unwrap();
        assert!(store.work_registration_height(blocks[0]).unwrap().is_some());
        let transactions = store
            .finalized_transaction_locations_at_height(height, None, 8)
            .unwrap()
            .records()
            .iter()
            .map(|record| record.transaction_id())
            .collect::<Vec<_>>();
        (height, blocks, transactions)
    };
    drop(node);

    let chain = open(&path, &fixture);
    passes_until_done(&chain, limits);
    let store = chain.store();
    let (genesis, rules) = (chain.genesis(), chain.rules());
    let head = chain.finalized_head().unwrap().height();
    let floor = chain.storage_status().unwrap().body_history_floor;
    assert!(
        floor > old_height + 1,
        "the floor {floor} passed the old cut {old_height}"
    );
    assert_eq!(store.cut_id_at_height(old_height).unwrap(), None);
    assert_eq!(
        store
            .finalized_locator_at(genesis, rules, old_height)
            .unwrap(),
        None
    );
    assert!(
        store
            .raw_certified_cut_at(genesis, rules, old_height)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .historical_cut(genesis, rules, old_height)
            .unwrap()
            .is_none()
    );
    assert_eq!(store.work_registration_height(old_blocks[0]).unwrap(), None);
    for transaction in old_transactions {
        assert!(
            store
                .finalized_transaction_location(transaction)
                .unwrap()
                .is_none()
        );
    }
    for height in floor..=head {
        assert!(
            store
                .servable_historical_cut(genesis, rules, height)
                .unwrap()
                .is_some(),
            "the cut at {height} above the floor {floor} stays servable"
        );
    }
    drop(chain);

    let mut node = engine(&path, &fixture, storage);
    node.chain()
        .store()
        .keep_private_values_for_test(SHORT_VALUE_WINDOW);
    assert_eq!(node.chain().finalized_head().unwrap().height(), head);
    grow_loaded(&mut node, &fixture.owner, &mut coins, GROWN_TO + 60);
    drop(node);

    let chain = open(&path, &fixture);
    passes_until_done(&chain, limits);
    let head = chain.finalized_head().unwrap();
    let copy = restored_from_new_package(&chain, &fixture.manifest, storage, &packages, &restored);
    drop(chain);
    let mut resumed = CutEngine::new(copy, seats()).unwrap();
    for _ in 0..RESTORED_CUTS {
        resumed.advance().unwrap();
    }
    assert_eq!(
        resumed.chain().finalized_head().unwrap().height(),
        head.height() + RESTORED_CUTS,
        "a package of a store that retired its old cuts restores and runs"
    );
    drop(resumed);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&restored);
    let _ = std::fs::remove_dir_all(&packages);
}

/// Cuts a retention cycle grows by: the floor moves once per epoch, and an epoch is a day.
pub(super) const CYCLE_CUTS: u64 = DAY_CUTS + 40;

/// The first cuts of each cycle hold payments.
const LOADED_CUTS: u64 = 40;

pub(super) const CYCLES: u64 = 4;

/// Private values retire this many cuts below the state floor in these tests, not after 1,800.
pub(super) const SHORT_VALUE_WINDOW: u64 = 8;

pub(super) fn short_day_fixture() -> FundedManifest {
    let mut fixture = funded_manifest();
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    fixture
}

pub(super) fn short_day_policy() -> PruningPolicy {
    PruningPolicy::new(1, u32::try_from(86_400_000 / DAY_CUTS).unwrap()).unwrap()
}

/// Every cycle moves the retirement on, nothing stays below it, nothing above it is missing, the
/// store opens again at each step, and a package of the last head restores and runs.
#[test]
#[ignore = "acceptance: four short days; minutes in a release build"]
fn old_cuts_retire_over_many_cycles_and_the_cursor_never_stands_still() {
    let _guard = exclusive();
    let fixture = short_day_fixture();
    let path = directory("pruned-history-cycles");
    let restored = directory("pruned-history-cycles-restored");
    let packages = directory("pruned-history-cycles-packages");
    let storage = Kind::Pruned.storage();
    let limits = retention_limits().unwrap();
    let mut coins = vec![Coin {
        outpoint: fixture.outpoint,
        amount: fixture.amount,
        spendable: true,
    }];
    let mut height = 0;
    let mut last_cursor = 1;
    for cycle in 1..=CYCLES {
        let mut node = engine(&path, &fixture, storage);
        node.chain()
            .store()
            .keep_private_values_for_test(SHORT_VALUE_WINDOW);
        if cycle == 1 {
            node.advance().unwrap();
        }
        grow_loaded(&mut node, &fixture.owner, &mut coins, height + LOADED_CUTS);
        height += CYCLE_CUTS;
        while node.chain().finalized_head().unwrap().height() < height {
            node.advance().unwrap();
        }
        drop(node);

        let chain = open(&path, &fixture);
        passes_under(&chain, short_day_policy(), limits);
        let store = chain.store();
        let (genesis, rules) = (chain.genesis(), chain.rules());
        let cursor = store.history_retirement_cursor().unwrap();
        if cycle > 1 {
            let gates = store.history_retirement_gates(genesis, rules).unwrap();
            assert!(
                cursor > last_cursor,
                "cycle {cycle}: the cursor stands at {cursor}: {gates}"
            );
        }
        let held = store.history_retirement_held().unwrap();
        assert!(held.len() <= 2, "cycle {cycle}: {held:?} stay");
        for at in 1..cursor {
            assert_eq!(
                store.cut_id_at_height(at).unwrap().is_some(),
                held.contains(&at),
                "cycle {cycle}: {at} stayed or went, {held:?} stay"
            );
        }
        let head = chain.finalized_head().unwrap().height();
        for at in cursor..=head {
            assert!(
                store
                    .raw_certified_cut_at(genesis, rules, at)
                    .unwrap()
                    .is_some(),
                "cycle {cycle}: {at} went above the cursor {cursor}"
            );
        }
        let floor = chain.storage_status().unwrap().body_history_floor;
        for at in floor..=head {
            assert!(
                store
                    .servable_historical_cut(genesis, rules, at)
                    .unwrap()
                    .is_some(),
                "cycle {cycle}: {at} above the floor {floor} is not servable"
            );
        }
        last_cursor = cursor;
    }
    assert!(last_cursor > 1, "the retirement went somewhere");

    let chain = open(&path, &fixture);
    let head = chain.finalized_head().unwrap().height();
    let copy = restored_from_new_package(&chain, &fixture.manifest, storage, &packages, &restored);
    drop(chain);
    let mut resumed = CutEngine::new(copy, seats()).unwrap();
    for _ in 0..RESTORED_CUTS {
        resumed.advance().unwrap();
    }
    assert_eq!(
        resumed.chain().finalized_head().unwrap().height(),
        head + RESTORED_CUTS
    );
    drop(resumed);
    let _ = std::fs::remove_dir_all(&path);
    let _ = std::fs::remove_dir_all(&restored);
    let _ = std::fs::remove_dir_all(&packages);
}

/// What each kind holds as the days go by under one load: a kind that lets go levels off, an
/// archive grows with the chain. Prints a line per day, columns in MiB.
#[test]
#[ignore = "measurement: short days per kind (TENRAI_KIND_DAYS, 8); half an hour in a release build"]
fn what_each_kind_holds_as_the_days_go_by() {
    let _guard = exclusive();
    let days = std::env::var("TENRAI_KIND_DAYS").map_or(8, |days| days.parse().unwrap());
    let millis_per_cut = u32::try_from(86_400_000 / DAY_CUTS).unwrap();
    for (kind, storage) in [
        ("pruned", crate::StorageConfig::pruned(1).unwrap()),
        ("full", crate::StorageConfig::full(3).unwrap()),
        ("archive", Kind::Archive.storage()),
    ] {
        let fixture = short_day_fixture();
        let path = directory(&format!("kinds-on-disk-{kind}"));
        let packages = path.join("snapshots");
        let mut coins = vec![Coin {
            outpoint: fixture.outpoint,
            amount: fixture.amount,
            spendable: true,
        }];
        let mut node = engine(&path, &fixture, storage);
        node.advance().unwrap();
        let started = std::time::Instant::now();
        for end in crate::chain::snapshot_bridge_tests::epoch_ends(node.chain(), days * DAY_CUTS) {
            grow_loaded(&mut node, &fixture.owner, &mut coins, end);
            let chain = node.chain();
            crate::chain::snapshot_bridge_tests::store_bridge(chain, end);
            export_snapshot_package(chain, chain.finalized_head().unwrap(), &packages, &|| false)
                .unwrap();
            if let Some(days) = storage.prune_days() {
                let limits = RetentionLimits {
                    keep_private_rows: storage.keeps_private_rows(),
                    ..retention_limits().unwrap()
                };
                passes_under(
                    chain,
                    PruningPolicy::new(days, millis_per_cut).unwrap(),
                    limits,
                );
            }
            chain.store().flush_and_compact_for_measurement().unwrap();
            let mut columns = chain.store().column_sizes_for_measurement().unwrap();
            columns.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
            let in_columns = columns.iter().map(|(_, bytes)| *bytes).sum::<u64>();
            let top = columns
                .iter()
                .take(6)
                .map(|(name, bytes)| format!("{name} {}", bytes >> 20))
                .collect::<Vec<_>>()
                .join(", ");
            let status = chain.storage_status().unwrap();
            eprintln!(
                "{kind} cut {end}: store {} MiB, packages {} MiB, floor {}, {:.0} s; {top}",
                in_columns >> 20,
                crate::p2p::prefill::directory_bytes(&packages) >> 20,
                status.body_history_floor,
                started.elapsed().as_secs_f64(),
            );
        }
        drop(node);
        let _ = std::fs::remove_dir_all(&path);
    }
}

/// With the normal window the cursor does not wait for ever: private values retire 1,800 cuts
/// below the floor, and a chain without private rules passes that like any other.
#[test]
#[ignore = "acceptance: 1,920 cuts; minutes in a release build"]
fn old_cuts_retire_with_the_normal_window_of_private_values() {
    let _guard = exclusive();
    let fixture = funded_manifest();
    let path = directory("pruned-history-normal-window");
    let storage = Kind::Pruned.storage();
    let limits = retention_limits().unwrap();
    let mut node = engine(&path, &fixture, storage);
    let to = 1_800 + 3 * 40;
    while node.chain().finalized_head().unwrap().height() < to {
        node.advance().unwrap();
    }
    drop(node);
    let chain = open(&path, &fixture);
    passes_until_done(&chain, limits);
    assert!(
        chain.store().history_retirement_cursor().unwrap() > 1,
        "the retirement never started"
    );
    drop(chain);
    let _ = std::fs::remove_dir_all(&path);
}
