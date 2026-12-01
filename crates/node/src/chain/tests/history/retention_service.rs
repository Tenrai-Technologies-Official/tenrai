use super::*;
use crate::chain::engine::tests::{directory, engine, manifest, mine};
use crate::{DiskPressureConfig, DiskPressureMode, StorageConfig, StorageMode};

#[test]
fn pruning_uses_the_active_cut_cadence() {
    let (rules, _) = manifest().build().unwrap();
    let policy = pruning_policy(rules.genesis(), 3).unwrap();
    assert_eq!(policy.retained_cuts(), 103_680);
}

#[test]
fn full_and_pruned_storage_start_retention_with_distinct_query_horizons() {
    let full = StorageConfig::default();
    let archive = StorageConfig {
        mode: StorageMode::Archive,
        ..StorageConfig::default()
    };
    assert_eq!(full.prune_days(), Some(7));
    assert_eq!(full.body_history_days(), Some(1));
    assert_eq!(archive.prune_days(), None);
    assert_eq!(archive.body_history_days(), None);
    assert_eq!(StorageConfig::pruned(3).unwrap().prune_days(), Some(3));
    assert_eq!(
        StorageConfig::pruned(3).unwrap().body_history_days(),
        Some(3)
    );
}

#[test]
fn checkpoint_cadence_rounds_up_and_never_waits_a_whole_epoch() {
    assert_eq!(checkpoint_interval_cuts(2_500), 120);
    assert_eq!(checkpoint_interval_cuts(700), 429);
    assert_eq!(checkpoint_interval_cuts(300_000), 1);
    assert_eq!(checkpoint_interval_cuts(300_001), 1);
    assert_eq!(checkpoint_interval_cuts(u32::MAX), 1);
}

#[test]
fn pending_retirement_has_capacity_above_the_legal_transaction_and_event_rate() {
    // At 2.5 s cuts: 2,560 transparent transactions and at most 23,840 address events.
    // Each 4,096-row bounded pass shares this poll cadence; processing time needs headroom too.
    let maximum_units_per_second = (2_560 + 23_840) * 1_000 / 2_500;
    let polls_per_second = 1_000 / RETENTION_POLL_INTERVAL.as_millis();
    assert!(4_096 * polls_per_second > maximum_units_per_second);
    assert!(RETENTION_POLL_INTERVAL >= Duration::from_millis(100));
}

#[test]
fn the_first_snapshot_waits_for_the_retained_horizon() {
    let policy = PruningPolicy::new(3, 2_500).unwrap();
    assert_eq!(policy.target_floor(policy.retained_cuts() - 1), 0);
    assert_eq!(policy.target_floor(policy.retained_cuts()), 1);
}

#[test]
fn local_limits_are_bounded() {
    let limits = retention_limits().unwrap();
    assert_eq!(limits.pruning.maximum_cut_records(), 4);
    assert_eq!(limits.pruning.maximum_work_ids(), 512);
    assert!(
        limits.pruning.maximum_work_ids()
            >= tenrai_traidag_storage::MAX_CUT_EXECUTION_WORK_IDS as usize
    );
}

#[test]
fn disk_pressure_uses_reclamation_before_pausing_retention() {
    let monitor = DiskPressureMonitor::new(
        ".",
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    assert_eq!(retention_work(None), RetentionWork::Full);

    monitor.observe_probe_result(Ok(400));
    assert_eq!(retention_work(Some(&monitor)), RetentionWork::Full);
    monitor.observe_probe_result(Ok(200));
    assert_eq!(retention_work(Some(&monitor)), RetentionWork::ReclaimOnly);
    monitor.observe_probe_result(Ok(100));
    assert_eq!(retention_work(Some(&monitor)), RetentionWork::Paused);
    monitor.observe_probe_result(Err(std::io::Error::other("probe failed")));
    assert_eq!(retention_work(Some(&monitor)), RetentionWork::Paused);
}

#[tokio::test]
async fn maintenance_runs_after_the_engine_lock_is_released() {
    let path = directory("pruned-retention-service");
    let mut node = engine(&path);
    node.advance().unwrap();
    let chain = node.chain().clone();
    drop(node);

    let outcome = maintain(
        &chain,
        PruningPolicy::new(1, 86_400_000).unwrap(),
        retention_limits().unwrap(),
        None,
    )
    .await
    .unwrap();
    assert!(outcome.checkpoint_updated());
    assert!(!outcome.pruning_pending());

    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn maintenance_rechecks_admission_after_it_moved_the_boundary() {
    let path = directory("pruned-retention-admission");
    let mut node = engine(&path);
    node.advance().unwrap();
    let chain = node.chain().clone();
    drop(node);

    let refused = chain
        .store()
        .maintain_retention_with_admission(
            chain.genesis(),
            chain.rules(),
            PruningPolicy::new(1, 86_400_000).unwrap(),
            retention_limits().unwrap(),
            || false,
        )
        .unwrap();
    assert!(!refused.checkpoint_updated());
    assert!(refused.deferred());
    assert!(
        chain
            .store()
            .load_retention_metadata(chain.genesis())
            .unwrap()
            .is_none()
    );

    let checks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let admission = std::sync::Arc::clone(&checks);
    let limits = retention_limits().unwrap();
    let outcome = chain
        .store()
        .maintain_retention_with_admission(
            chain.genesis(),
            chain.rules(),
            PruningPolicy::new(1, 86_400_000).unwrap(),
            limits,
            move || admission.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0,
        )
        .unwrap();

    assert!(outcome.checkpoint_updated());
    assert!(outcome.deferred());
    assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 2);

    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn maintenance_rechecks_admission_before_body_pruning() {
    let path = directory("pruned-retention-pruning-admission");
    let mut node = engine(&path);
    node.advance().unwrap();
    let chain = node.chain().clone();
    drop(node);

    let checks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let admission = std::sync::Arc::clone(&checks);
    let limits = retention_limits().unwrap();
    let outcome = chain
        .store()
        .maintain_retention_with_admission(
            chain.genesis(),
            chain.rules(),
            PruningPolicy::new(1, 86_400_000).unwrap(),
            limits,
            move || admission.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2,
        )
        .unwrap();

    assert!(outcome.checkpoint_updated());
    assert!(outcome.deferred());
    assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 3);

    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn soft_pressure_does_not_create_a_retention_snapshot() {
    let path = directory("pruned-retention-soft-without-snapshot");
    let mut node = engine(&path);
    node.advance().unwrap();
    let chain = node.chain().clone();
    drop(node);

    let monitor = DiskPressureMonitor::new(
        &path,
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    monitor.observe_probe_result(Ok(200));

    let outcome = reclaim(&chain, retention_limits().unwrap(), Some(monitor))
        .await
        .unwrap();
    assert!(outcome.deferred());
    assert!(!outcome.checkpoint_updated());
    assert!(
        chain
            .store()
            .load_retention_metadata(chain.genesis())
            .unwrap()
            .is_none()
    );

    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn soft_pressure_reclaims_only_from_the_active_snapshot() {
    let path = directory("pruned-retention-soft-reclamation");
    let mut node = engine(&path);
    node.advance().unwrap();
    let chain = node.chain().clone();
    drop(node);

    let policy = PruningPolicy::new(1, 86_400_000).unwrap();
    let initial = maintain(&chain, policy, retention_limits().unwrap(), None)
        .await
        .unwrap();
    assert!(initial.checkpoint_updated());
    let before = chain
        .store()
        .load_retention_metadata(chain.genesis())
        .unwrap()
        .unwrap();

    let monitor = DiskPressureMonitor::new(
        &path,
        DiskPressureConfig::new(
            DiskPressureMode::Enforce,
            100,
            200,
            300,
            Duration::from_secs(1),
        )
        .unwrap(),
    );
    monitor.observe_probe_result(Ok(200));
    let outcome = reclaim(&chain, retention_limits().unwrap(), Some(monitor))
        .await
        .unwrap();

    assert!(!outcome.checkpoint_updated());
    let after = chain
        .store()
        .load_retention_metadata(chain.genesis())
        .unwrap()
        .unwrap();
    assert_eq!(after, before);

    drop(chain);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn bounded_body_pruning_drains_a_checkpoint_while_cuts_keep_finalizing() {
    let path = directory("pruned-retention-multiple-batches");
    let mut node = engine(&path);
    let mut work = Vec::new();
    for height in 1..=9 {
        if [2, 4, 8].contains(&height) {
            work.push((height + 1, mine(&mut node, height)));
        }
        assert_eq!(node.advance().unwrap().height(), height);
    }

    let chain = node.chain().clone();
    let store = chain.store();
    let (genesis, rules) = (chain.genesis(), chain.rules());
    let body = PruningPolicy::new(1, 86_400_000).unwrap();
    let compact = pruning_policy(rules.genesis(), 1).unwrap();
    let limits = retention_limits().unwrap();
    let pass = || {
        store
            .maintain_retention_with_test_policies(genesis, rules, body, compact, limits)
            .unwrap()
    };
    for (pruned_height, head_height) in [(4, 9), (8, 10)] {
        let outcome = pass();
        assert_eq!(outcome.checkpoint_updated(), head_height == 9);
        assert_eq!(outcome.pruned_work_bodies(), 1);
        assert!(outcome.pruning_pending());
        assert_eq!(
            store.retained_body_history_floor(genesis).unwrap(),
            pruned_height + 1
        );
        for &(height, id) in &work {
            let pruned = height <= pruned_height;
            assert_eq!(store.retained_work(rules, id).unwrap().is_none(), pruned);
            assert_eq!(store.compact_work(rules, id).unwrap().is_some(), pruned);
        }
        assert_eq!(node.advance().unwrap().height(), head_height + 1);
    }

    assert!((0..4).any(|_| !pass().pruning_pending()));
    assert!(store.load_body_pruning_cursor(genesis).unwrap().is_none());
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 9);
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 0);
    assert_eq!(
        store
            .load_retention_metadata(genesis)
            .unwrap()
            .unwrap()
            .checkpoint()
            .finalized_height(),
        9
    );

    drop(chain);
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
