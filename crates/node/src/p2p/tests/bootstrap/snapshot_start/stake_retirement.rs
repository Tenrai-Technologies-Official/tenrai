use super::*;

/// What the payouts of a chain decide, at one height of two nodes.
fn paid_state(chain: &ChainStore) -> [tenrai_primitives::Hash384; 7] {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let state = view.state();
    [
        state.utxo().root(),
        state.stake_state_root(),
        state.validator_registry_root(),
        state.pending_exit_root(),
        state.settlement_root(),
        state.emission_root(),
        state.block_status_root(),
    ]
}

/// A delegation that earns, leaves and is paid over several days: a pruned node that retires its
/// old cuts all along runs the same payouts as a full node, height by height. A payout reads
/// states from the day before, so a record it needs that went too early stops this chain.
#[test]
#[ignore = "acceptance: three short days on two nodes; minutes"]
fn a_pruned_node_runs_the_same_stake_payouts_while_it_retires_old_cuts() {
    let funded = funded();
    let (full_path, pruned_path) = (
        directory("stake-retirement-full"),
        directory("stake-retirement-pruned"),
    );
    let storage = crate::StorageConfig::pruned(1).unwrap();
    let full = ChainStore::open(&full_path, &funded.manifest).unwrap();
    let pruned =
        ChainStore::open_with_storage_mode(&pruned_path, &funded.manifest, storage).unwrap();
    let mut full = CutEngine::new(full, seats()).unwrap();
    let mut pruned = CutEngine::new(pruned, seats()).unwrap();
    pruned.keep_state_history_cuts(0);
    pruned.chain().store().keep_private_values_for_test(8);
    let policy = tenrai_traidag_storage::PruningPolicy::new(
        1,
        u32::try_from(86_400_000 / DAY_CUTS).unwrap(),
    )
    .unwrap();
    let limits = crate::chain::snapshot_limits::retention_limits().unwrap();

    full.advance().unwrap();
    pruned.advance().unwrap();
    let (position, change) = delegate(&mut full, &funded);
    assert_eq!(delegate(&mut pruned, &funded), (position, change));
    assert_eq!(paid_state(full.chain()), paid_state(pruned.chain()));

    let mut left = false;
    let mut last_cursor = 0;
    while full.chain().finalized_head().unwrap().height() < HEIGHT {
        let height = full.chain().finalized_head().unwrap().height();
        if !left && height >= EXIT {
            let end = 2 * DAY_CUTS;
            leave(&mut full, &funded.owner, position, change, end);
            leave(&mut pruned, &funded.owner, position, change, end);
            left = true;
        } else {
            full.advance().unwrap();
            pruned.advance().unwrap();
        }
        assert_eq!(
            paid_state(full.chain()),
            paid_state(pruned.chain()),
            "the two nodes differ at {height}"
        );
        let chain = pruned.chain();
        for attempt in 0..100 {
            if chain
                .store()
                .sweep_work_indexes(chain.genesis(), chain.rules(), || true)
                .unwrap()
            {
                break;
            }
            assert!(attempt < 99, "cleanup stalled at {height}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if height.is_multiple_of(64) {
            loop {
                let outcome = chain
                    .store()
                    .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
                    .unwrap();
                if !outcome.pruning_pending() {
                    break;
                }
            }
            last_cursor = chain.store().history_retirement_cursor().unwrap();
        }
    }
    assert!(left, "the delegation left");
    let owner = SpendLock::for_mldsa65(funded.owner.public_key().as_bytes());
    let exit = delegation(full.chain(), owner)
        .reward_exit_height()
        .unwrap();
    assert!(pruned.chain().store().state_history_floor() > exit);
    assert_eq!(
        pool_before(pruned.chain(), exit),
        pool_before(full.chain(), exit)
    );
    // The head names its last two epoch ends, so with two days behind it the first is what can go.
    assert!(
        last_cursor >= DAY_CUTS - 2,
        "the pruned node retired the first day of cuts: {last_cursor}"
    );
    drop((full, pruned));
    let _ = std::fs::remove_dir_all(&full_path);
    let _ = std::fs::remove_dir_all(&pruned_path);
}
