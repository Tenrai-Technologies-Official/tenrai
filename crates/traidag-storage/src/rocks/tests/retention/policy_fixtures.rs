use super::*;

#[test]
fn production_compact_days_still_use_the_actual_operating_cadence() {
    let rules: RuleSchedule = crate::rocks::epoch_snapshot_tests::profile().into();
    let height = 100_000;
    let cadence = rules
        .at(height + 1)
        .operating_work()
        .rate()
        .target_cut_interval_millis();
    let expected = PruningPolicy::new(2, cadence).unwrap();
    let selected = selected_compact_policy(rules, height, Some(2), None)
        .unwrap()
        .unwrap();
    assert_eq!(selected, expected);
    assert_eq!(
        selected.retained_cuts(),
        2 * 86_400_000_u64.div_ceil(u64::from(cadence))
    );
    assert_eq!(
        selected_compact_policy(rules, height, None, None).unwrap(),
        None
    );
    assert!(selected_compact_policy(rules, height, Some(0), None).is_err());
}

#[test]
fn explicit_test_policy_scales_compact_and_transfer_horizons_together() {
    let rules: RuleSchedule = crate::rocks::epoch_snapshot_tests::profile().into();
    let body = PruningPolicy::new(1, 86_400_000 / 512).unwrap();
    let compact = PruningPolicy::new(2, 86_400_000 / 512).unwrap();
    let selected = selected_compact_policy(rules, 3_000, None, Some(compact))
        .unwrap()
        .unwrap();
    assert_eq!(body.retained_cuts(), 512);
    assert_eq!(selected.retained_cuts(), 1_024);
    assert_eq!(selected, compact);
    assert!(body.target_floor(3_000) > selected.target_floor(3_000));
    let production = selected_compact_policy(rules, 3_000, Some(2), None)
        .unwrap()
        .unwrap();
    assert_ne!(
        production, selected,
        "the source fixture cannot silently claim a real-time two-day duration"
    );
}

#[test]
fn explicit_test_and_normal_paths_both_defer_to_the_same_required_provider_gate() {
    use crate::rocks::test_support::{remove_test_directory, test_directory};
    let path = test_directory("retention-explicit-test-provider-gate");
    let (store, genesis, profile, _) = crate::rocks::epoch_snapshot_tests::prepared_store(&path);
    let rules: RuleSchedule = profile.into();
    let head = store.finalized_head(genesis, rules).unwrap();
    let body = PruningPolicy::new(1, u32::MAX).unwrap();
    let compact = PruningPolicy::new(2, u32::MAX).unwrap();
    assert!(body.target_floor(head.height()) > 0);
    store.require_retention_provider().unwrap();
    let limits = RetentionLimits {
        pruning: BodyPruningLimits::new(16, 16).unwrap(),
        kept_height: None,
        keep_private_rows: true,
        compact_history_days: Some(2),
    };
    let explicit = store
        .maintain_retention_with_test_policies(genesis, rules, body, compact, limits)
        .unwrap();
    assert!(explicit.deferred());
    let normal = store
        .maintain_retention(genesis, rules, body, limits)
        .unwrap();
    assert!(normal.deferred());
    assert_eq!(store.retained_body_history_floor(genesis).unwrap(), 0);
    assert_eq!(store.retained_compact_history_floor(genesis).unwrap(), 0);
    assert_eq!(store.finalized_head(genesis, rules).unwrap(), head);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn compact_retirement_yields_after_availability_and_resumes_with_the_same_proof() {
    use crate::rocks::{
        availability_history_retention_tests::{persist_source, prepared_store, source},
        retention::{AVAILABILITY_HISTORY_FLOOR_KEY, CUT_SUMMARY_RETIREMENT_CURSOR_KEY},
        schema::CF_RETENTION,
        test_support::remove_test_directory,
    };
    use rocksdb::WriteBatch;
    use std::{sync::mpsc, thread, time::Duration};

    let (path, store, genesis, profile) = prepared_store("compact-retirement-cut-priority");
    let rules = profile.into();
    let limits = RetentionLimits {
        pruning: BodyPruningLimits::new(1, 16).unwrap(),
        kept_height: None,
        keep_private_rows: true,
        compact_history_days: None,
    };
    persist_source(&store, &source(genesis, 99));
    let mut batch = WriteBatch::default();
    let retention = store.cf(CF_RETENTION).unwrap();
    for key in [
        AVAILABILITY_HISTORY_FLOOR_KEY,
        CUT_SUMMARY_RETIREMENT_CURSOR_KEY,
    ] {
        batch.put_cf(&retention, key, 99_u64.to_be_bytes());
    }
    store.write_sync(batch).unwrap();
    let head = store.finalized_head(genesis, rules).unwrap();
    let proof = store.load_retention_metadata(genesis).unwrap().unwrap();

    let paused = thread::scope(|scope| {
        let (start, go) = mpsc::channel();
        let (holding, held) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let cut_store = &store;
        let wait = Duration::from_secs(5);
        scope.spawn(move || {
            go.recv_timeout(wait).unwrap();
            cut_store.hold_install_lock_while(|| {
                holding.send(()).unwrap();
                released.recv_timeout(wait).unwrap();
            });
        });

        let mut checks = 0;
        let outcome = store.retire_compact_history(genesis, rules, limits, false, || {
            checks += 1;
            if checks == 3 {
                start.send(()).unwrap();
                held.recv_timeout(wait).unwrap();
            }
            true
        });
        release.send(()).unwrap();
        outcome.unwrap()
    });
    assert!(paused.deferred() && paused.pruning_pending());
    assert_eq!(paused.retired_availability_cuts(), 1);
    let cursor = || {
        store
            .get_value(CF_RETENTION, CUT_SUMMARY_RETIREMENT_CURSOR_KEY)
            .unwrap()
            .unwrap()
    };
    assert_eq!(cursor(), 99_u64.to_be_bytes());

    let mut checks = 0;
    let resumed = store
        .retire_compact_history(genesis, rules, limits, false, || {
            checks += 1;
            checks <= 3
        })
        .unwrap();
    assert!(resumed.deferred() && resumed.pruning_pending());
    assert_eq!(resumed.retired_availability_cuts(), 0);
    assert_eq!(cursor(), 100_u64.to_be_bytes());
    assert_eq!(store.finalized_head(genesis, rules).unwrap(), head);
    assert_eq!(
        store.load_retention_metadata(genesis).unwrap(),
        Some(proof.clone())
    );
    assert!(store.has_retention_recovery_proof(&proof).unwrap());
    drop(retention);
    drop(store);
    remove_test_directory(path);
}
