use super::*;
use tenrai_node::StorageConfig;

fn pruned_store(data_dir: &Path) -> TraiDagChainStore {
    let manifest = tenrai_node::TraiDagManifest::from_json(include_bytes!(
        "../../../../config/development.traidag.json"
    ))
    .unwrap();
    let (rules, genesis) = manifest.build().unwrap();
    TraiDagChainStore::open_from_genesis(
        data_dir,
        rules,
        genesis,
        StorageConfig::pruned(1).unwrap(),
    )
    .unwrap()
}

fn recovery_directory(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "tenraid-history-recovery-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn head(height: u64, marker: u8) -> FinalizedHead {
    let mut encoded = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([marker.wrapping_add(1); 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([3; 48]).as_bytes());
    encoded[210..258].copy_from_slice(Hash384([4; 48]).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

fn status(floor: u64) -> StorageStatus {
    StorageStatus {
        mode: StorageMode::Pruned,
        body_history_floor: floor,
        archive_capable: false,
    }
}

#[test]
fn a_degraded_full_store_keeps_its_storage_profile_in_the_handoff() {
    let current = head(40, 9);
    let full = StorageStatus {
        mode: StorageMode::Full,
        body_history_floor: 17,
        archive_capable: false,
    };
    let intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        full,
        current,
        HistoryRecoveryNotice {
            local_head: current,
            local_history_floor: 17,
            first_unserved_height: 41,
        },
    )
    .unwrap();

    assert!(intent.matches_local(current.chain_id(), Hash384([7; 48]), full, current));
    assert!(!intent.matches_local(
        current.chain_id(),
        Hash384([7; 48]),
        StorageStatus {
            mode: StorageMode::Archive,
            body_history_floor: 0,
            archive_capable: true,
        },
        current,
    ));
}

#[tokio::test]
async fn a_current_pruned_gap_creates_one_restart_handoff() {
    let data_dir = recovery_directory("current-gap");
    let chain = pruned_store(&data_dir);
    let head = chain.finalized_head().unwrap();
    let status = chain.storage_status().unwrap();
    let chain_id = chain.genesis().chain_id();
    let genesis_id = chain.genesis().genesis_id();
    let (sender, receiver) = broadcast::channel(1);
    let mut supervisor =
        HistoryRecoverySupervisor::new(receiver, data_dir.clone(), chain_id, genesis_id);

    sender
        .send(HistoryRecoveryNotice {
            local_head: head,
            local_history_floor: status.body_history_floor,
            first_unserved_height: head.height().checked_add(1).unwrap(),
        })
        .unwrap();
    supervisor.wait_for_handoff(&chain).await.unwrap();

    assert!(has_matching_handoff_context(&data_dir, chain_id, genesis_id).unwrap());
    drop(chain);
    assert!(take_matching_handoff(&data_dir, chain_id, genesis_id, status, head).unwrap());
    assert!(!has_matching_handoff_context(&data_dir, chain_id, genesis_id).unwrap());
    assert_eq!(
        RecoveryIntent::load(&intent_path(&data_dir))
            .unwrap()
            .unwrap()
            .state,
        RecoveryIntentState::Suppressed
    );

    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn an_older_intent_cannot_reopen_a_handoff() {
    let current = head(40, 9);
    let data_dir = recovery_directory("older-intent");
    let mut intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        status(17),
        current,
        HistoryRecoveryNotice {
            local_head: current,
            local_history_floor: 17,
            first_unserved_height: 41,
        },
    )
    .unwrap();
    intent.version = INTENT_VERSION - 1;
    intent.persist(&data_dir).unwrap();

    assert!(RecoveryIntent::load(&intent_path(&data_dir)).is_err());
    assert!(
        !has_matching_handoff_context(&data_dir, current.chain_id(), Hash384([7; 48]),).unwrap()
    );
    assert!(!intent_path(&data_dir).exists());

    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn live_notice_must_match_the_current_pruned_store() {
    let current = head(40, 9);
    let notice = HistoryRecoveryNotice {
        local_head: current,
        local_history_floor: 17,
        first_unserved_height: 41,
    };
    let intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        status(17),
        current,
        notice,
    )
    .unwrap();
    assert!(intent.matches_local(current.chain_id(), Hash384([7; 48]), status(17), current,));
    assert!(!intent.matches_local(current.chain_id(), Hash384([7; 48]), status(18), current,));
    assert!(!intent.matches_local(
        current.chain_id(),
        Hash384([7; 48]),
        status(17),
        head(41, 10),
    ));
}

#[test]
fn live_notice_keeps_a_degraded_full_profile_and_an_archive_waits() {
    let current = head(40, 9);
    let notice = HistoryRecoveryNotice {
        local_head: current,
        local_history_floor: 17,
        first_unserved_height: 41,
    };
    let full = StorageStatus {
        mode: StorageMode::Full,
        body_history_floor: 17,
        archive_capable: false,
    };
    let intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        full,
        current,
        notice,
    )
    .unwrap();
    assert!(intent.matches_local(current.chain_id(), Hash384([7; 48]), full, current));

    let archive = StorageStatus {
        mode: StorageMode::Archive,
        body_history_floor: 17,
        archive_capable: false,
    };
    assert!(
        RecoveryIntent::from_live_notice(
            current.chain_id(),
            Hash384([7; 48]),
            archive,
            current,
            notice
        )
        .is_none()
    );
}

#[test]
fn inconsistent_archive_status_cannot_create_a_handoff() {
    let current = head(40, 9);
    assert!(
        RecoveryIntent::from_live_notice(
            current.chain_id(),
            Hash384([7; 48]),
            StorageStatus {
                mode: StorageMode::Archive,
                body_history_floor: 17,
                archive_capable: true,
            },
            current,
            HistoryRecoveryNotice {
                local_head: current,
                local_history_floor: 17,
                first_unserved_height: 41,
            },
        )
        .is_none()
    );
}

/// A full node lets its history go anyway, so one left behind by every peer takes a snapshot even
/// when it holds everything from genesis; a complete archive never does by itself.
#[test]
fn only_an_archive_with_complete_history_creates_no_automatic_handoff() {
    let current = head(40, 9);
    let notice = HistoryRecoveryNotice {
        local_head: current,
        local_history_floor: 0,
        first_unserved_height: 41,
    };
    let full = StorageStatus {
        mode: StorageMode::Full,
        body_history_floor: 0,
        archive_capable: false,
    };
    assert!(
        RecoveryIntent::from_live_notice(
            current.chain_id(),
            Hash384([7; 48]),
            full,
            current,
            notice
        )
        .is_some()
    );
    let archive = StorageStatus {
        mode: StorageMode::Archive,
        body_history_floor: 0,
        archive_capable: true,
    };
    assert!(
        RecoveryIntent::from_live_notice(
            current.chain_id(),
            Hash384([7; 48]),
            archive,
            current,
            notice
        )
        .is_none()
    );
}

#[test]
fn noncanonical_unserved_height_cannot_schedule_a_handoff() {
    let current = head(40, 9);
    assert!(
        RecoveryIntent::from_live_notice(
            current.chain_id(),
            Hash384([7; 48]),
            status(17),
            current,
            HistoryRecoveryNotice {
                local_head: current,
                local_history_floor: 17,
                first_unserved_height: 40,
            },
        )
        .is_none()
    );
}

#[test]
fn a_matching_handoff_is_suppressed_before_recovery() {
    let current = head(40, 9);
    let data_dir = std::env::temp_dir().join(format!(
        "tenraid-history-recovery-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        status(17),
        current,
        HistoryRecoveryNotice {
            local_head: current,
            local_history_floor: 17,
            first_unserved_height: 41,
        },
    )
    .unwrap();
    intent.persist(&data_dir).unwrap();

    assert!(
        has_matching_handoff_context(&data_dir, current.chain_id(), Hash384([7; 48]),).unwrap()
    );
    assert!(
        take_matching_handoff(
            &data_dir,
            current.chain_id(),
            Hash384([7; 48]),
            status(17),
            current,
        )
        .unwrap()
    );
    assert!(intent_path(&data_dir).exists());
    assert!(
        !has_matching_handoff_context(&data_dir, current.chain_id(), Hash384([7; 48]),).unwrap()
    );
    assert!(
        !take_matching_handoff(
            &data_dir,
            current.chain_id(),
            Hash384([7; 48]),
            status(17),
            current,
        )
        .unwrap()
    );

    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn failed_handoff_uses_a_bounded_retry_per_local_head() {
    let current = head(40, 9);
    let data_dir = std::env::temp_dir().join(format!(
        "tenraid-history-recovery-suppressed-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let notice = HistoryRecoveryNotice {
        local_head: current,
        local_history_floor: 17,
        first_unserved_height: 41,
    };
    let intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        status(17),
        current,
        notice,
    )
    .unwrap();
    assert!(intent.schedule_at(&data_dir, 100).unwrap());
    assert!(
        take_matching_handoff_at(
            &data_dir,
            current.chain_id(),
            Hash384([7; 48]),
            status(17),
            current,
            100,
        )
        .unwrap()
    );

    // A pinned peer can repeat its advisory.
    // The local retry delay still bounds restarts.
    assert!(!intent.schedule_at(&data_dir, 101).unwrap());
    assert!(
        intent
            .schedule_at(&data_dir, 100 + RETRY_DELAYS_SECONDS[0])
            .unwrap()
    );

    assert!(
        take_matching_handoff_at(
            &data_dir,
            current.chain_id(),
            Hash384([7; 48]),
            status(17),
            current,
            100 + RETRY_DELAYS_SECONDS[0],
        )
        .unwrap()
    );
    assert!(
        !intent
            .schedule_at(&data_dir, 101 + RETRY_DELAYS_SECONDS[0])
            .unwrap()
    );

    // Keep retrying at the maximum delay so a returning source can be reached.
    let mut retry_at = 100 + RETRY_DELAYS_SECONDS[0];
    for attempt in 3..=(RETRY_DELAYS_SECONDS.len() as u8 + 4) {
        let index = usize::from(attempt - 2).min(RETRY_DELAYS_SECONDS.len() - 1);
        retry_at = retry_at.saturating_add(RETRY_DELAYS_SECONDS[index]);
        assert!(
            !intent.schedule_at(&data_dir, retry_at - 1).unwrap(),
            "attempt {attempt}"
        );
        assert!(
            intent.schedule_at(&data_dir, retry_at).unwrap(),
            "attempt {attempt}"
        );
        assert!(
            take_matching_handoff_at(
                &data_dir,
                current.chain_id(),
                Hash384([7; 48]),
                status(17),
                current,
                retry_at,
            )
            .unwrap()
        );
    }

    let advanced = head(41, 10);
    let advanced_intent = RecoveryIntent::from_live_notice(
        advanced.chain_id(),
        Hash384([7; 48]),
        status(17),
        advanced,
        HistoryRecoveryNotice {
            local_head: advanced,
            local_history_floor: 17,
            first_unserved_height: 42,
        },
    )
    .unwrap();
    assert!(advanced_intent.schedule_at(&data_dir, 102).unwrap());
    assert!(
        has_matching_handoff_context(&data_dir, advanced.chain_id(), Hash384([7; 48]),).unwrap()
    );

    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_start_takes_up_a_failed_handoff_after_the_shortest_wait() {
    let current = head(40, 9);
    let data_dir = recovery_directory("start-again");
    let mut intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        status(17),
        current,
        HistoryRecoveryNotice {
            local_head: current,
            local_history_floor: 17,
            first_unserved_height: 41,
        },
    )
    .unwrap();
    for _ in 0..8 {
        intent = intent.suppress_at(1_000);
    }
    intent.persist(&data_dir).unwrap();
    let take = |now| {
        take_matching_handoff_at(
            &data_dir,
            current.chain_id(),
            Hash384([7; 48]),
            status(17),
            current,
            now,
        )
        .unwrap()
    };

    let due = 1_000 + RETRY_DELAYS_SECONDS[0];
    assert!(!take(due - 1));
    assert!(take(due));
    // A recovery that ended the process is not tried again by the very next start.
    assert!(!take(due + 1));

    // A running node still waits out its longer delay before it exits for another attempt.
    let failed = RecoveryIntent::load(&intent_path(&data_dir))
        .unwrap()
        .unwrap();
    assert_eq!(failed.attempts, 9);
    let longest = RETRY_DELAYS_SECONDS[RETRY_DELAYS_SECONDS.len() - 1];
    assert!(!failed.schedule_at(&data_dir, due + longest - 1).unwrap());
    assert!(failed.schedule_at(&data_dir, due + longest).unwrap());

    let _ = fs::remove_dir_all(data_dir);
}

#[test]
fn a_stale_handoff_is_consumed_without_replacing_the_store() {
    let current = head(40, 9);
    let data_dir = std::env::temp_dir().join(format!(
        "tenraid-history-recovery-stale-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let intent = RecoveryIntent::from_live_notice(
        current.chain_id(),
        Hash384([7; 48]),
        status(17),
        current,
        HistoryRecoveryNotice {
            local_head: current,
            local_history_floor: 17,
            first_unserved_height: 41,
        },
    )
    .unwrap();
    intent.persist(&data_dir).unwrap();

    assert!(
        !take_matching_handoff(
            &data_dir,
            current.chain_id(),
            Hash384([7; 48]),
            status(17),
            head(41, 10),
        )
        .unwrap()
    );
    assert!(!intent_path(&data_dir).exists());

    let _ = fs::remove_dir_all(data_dir);
}
