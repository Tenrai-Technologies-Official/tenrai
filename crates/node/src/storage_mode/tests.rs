use super::*;

#[test]
fn only_an_archive_keeps_every_cut() {
    let config: StorageConfig = serde_json::from_str(r#"{"mode":"archive"}"#).unwrap();
    assert_eq!(config.mode, StorageMode::Archive);
    assert_eq!(config.prune_days(), None);
    assert_eq!(StorageConfig::default().mode, StorageMode::Full);
    assert_eq!(
        StorageConfig::default().prune_days(),
        Some(DEFAULT_FULL_HISTORY_DAYS)
    );
    assert_eq!(StorageConfig::full(7).unwrap().prune_days(), Some(7));
    assert_eq!(StorageConfig::full(0), Err(StorageConfigError::PruneDays));
}

#[test]
fn every_mode_keeps_private_rows_for_a_wallet_restored_from_its_seed() {
    assert!(StorageConfig::default().keeps_private_rows());
    let archive = StorageConfig {
        mode: StorageMode::Archive,
        ..StorageConfig::default()
    };
    assert!(archive.keeps_private_rows());
    assert!(StorageConfig::pruned(2).unwrap().keeps_private_rows());
}

#[test]
fn canonical_and_compact_horizons_preserve_explicit_configuration() {
    for (config, canonical, compact) in [
        (StorageConfig::default(), Some(1), Some(7)),
        (StorageConfig::full(1).unwrap(), Some(1), Some(1)),
        (StorageConfig::full(30).unwrap(), Some(1), Some(30)),
        (StorageConfig::pruned(2).unwrap(), Some(2), Some(2)),
        (StorageConfig::pruned(7).unwrap(), Some(7), Some(7)),
        (
            StorageConfig {
                mode: StorageMode::Archive,
                ..StorageConfig::default()
            },
            None,
            None,
        ),
    ] {
        assert_eq!(config.body_history_days(), canonical);
        assert_eq!(config.prune_days(), compact);
        assert_eq!(
            StorageCapability::from_config(config, false).prune_days,
            canonical
        );
    }
}

#[test]
fn full_canonical_policy_does_not_reduce_compact_or_pruned_history() {
    let full = StorageConfig::default();
    assert_eq!(
        full.body_history_days(),
        Some(DEFAULT_FULL_BODY_HISTORY_DAYS)
    );
    assert_eq!(full.prune_days(), Some(DEFAULT_FULL_HISTORY_DAYS));
    let pruned: StorageConfig = serde_json::from_str(r#"{"mode":"pruned"}"#).unwrap();
    assert_eq!(pruned.body_history_days(), Some(DEFAULT_PRUNE_DAYS));
    assert_eq!(pruned.prune_days(), Some(DEFAULT_PRUNE_DAYS));
    assert_eq!(DEFAULT_FULL_BODY_HISTORY_DAYS, 1);
    assert_eq!(DEFAULT_FULL_HISTORY_DAYS, 7);
    assert_eq!(DEFAULT_PRUNE_DAYS, 2);
}

#[test]
fn serialized_config_defaults_follow_the_selected_mode() {
    for (document, expected) in [
        (r#"{}"#, StorageConfig::default()),
        (r#"{"mode":"full"}"#, StorageConfig::default()),
        (r#"{"mode":"pruned"}"#, StorageConfig::pruned(2).unwrap()),
        (
            r#"{"mode":"full","prune_days":30}"#,
            StorageConfig::full(30).unwrap(),
        ),
        (
            r#"{"mode":"pruned","prune_days":7}"#,
            StorageConfig::pruned(7).unwrap(),
        ),
    ] {
        let config: StorageConfig = serde_json::from_str(document).unwrap();
        assert_eq!(config, expected);
        assert_eq!(
            serde_json::from_str::<StorageConfig>(&serde_json::to_string(&config).unwrap())
                .unwrap(),
            config
        );
    }
    assert!(serde_json::from_str::<StorageConfig>(r#"{"mode":"full","unexpected":2}"#).is_err());
    assert!(serde_json::from_str::<StorageConfig>(r#"{"mode":"full","prune_days":null}"#).is_err());
}

#[test]
fn a_full_node_prefers_its_own_kind_and_takes_a_pruned_peer_last() {
    let rank = |local, peer| {
        StorageCapability {
            mode: peer,
            prune_days: None,
            archive_capable: false,
        }
        .source_rank_for(local)
    };
    use StorageMode::{Archive, Full, Pruned};
    assert!(rank(Full, Full) < rank(Full, Archive));
    assert!(rank(Full, Archive) < rank(Full, Pruned));
    assert!(rank(Archive, Archive) < rank(Archive, Full));
    assert!(rank(Archive, Full) < rank(Archive, Pruned));
    assert_eq!(rank(Pruned, Pruned), rank(Pruned, Full));
    assert_eq!(rank(Pruned, Full), rank(Pruned, Archive));
}

#[test]
fn a_peer_declares_its_days_unless_it_keeps_every_cut() {
    let claim = |mode, prune_days, archive_capable| StorageCapability {
        mode,
        prune_days,
        archive_capable,
    };
    assert!(claim(StorageMode::Full, Some(30), false).is_consistent_for_history(9, 0));
    assert!(claim(StorageMode::Pruned, Some(2), false).is_consistent_for_history(9, 3));
    assert!(claim(StorageMode::Archive, None, true).is_consistent_for_history(9, 0));
    assert!(claim(StorageMode::Archive, None, false).is_consistent_for_history(9, 5));
    assert!(!claim(StorageMode::Full, None, false).is_consistent_for_history(9, 0));
    assert!(!claim(StorageMode::Full, Some(30), true).is_consistent_for_history(9, 0));
    assert!(!claim(StorageMode::Archive, Some(2), false).is_consistent_for_history(9, 0));
    assert!(!claim(StorageMode::Archive, None, true).is_consistent_for_history(9, 5));
    assert!(!claim(StorageMode::Pruned, Some(2), false).is_consistent_for_history(3, 9));
}

#[test]
fn storage_mode_parser_is_strict() {
    assert_eq!("archive".parse(), Ok(StorageMode::Archive));
    assert_eq!("pruned".parse(), Ok(StorageMode::Pruned));
    assert!("archive-node".parse::<StorageMode>().is_err());
}

#[test]
fn pruned_config_keeps_a_bounded_retention_horizon() {
    assert_eq!(StorageConfig::pruned(1).unwrap().prune_days(), Some(1));
    assert_eq!(StorageConfig::pruned(999).unwrap().prune_days(), Some(999));
    assert_eq!(StorageConfig::pruned(0), Err(StorageConfigError::PruneDays));
    assert_eq!(
        StorageConfig::pruned(1_000),
        Err(StorageConfigError::PruneDays)
    );
}

#[test]
fn automatic_history_recovery_never_replaces_an_archive_with_all_of_it() {
    assert!(
        StorageStatus {
            mode: StorageMode::Pruned,
            body_history_floor: 0,
            archive_capable: false,
        }
        .permits_automatic_history_recovery()
    );
    assert!(
        StorageStatus {
            mode: StorageMode::Full,
            body_history_floor: 7,
            archive_capable: false,
        }
        .permits_automatic_history_recovery()
    );
    assert!(
        !StorageStatus {
            mode: StorageMode::Archive,
            body_history_floor: 7,
            archive_capable: false,
        }
        .permits_automatic_history_recovery()
    );
    assert!(
        StorageStatus {
            mode: StorageMode::Full,
            body_history_floor: 0,
            archive_capable: false,
        }
        .permits_automatic_history_recovery()
    );
    assert!(
        !StorageStatus {
            mode: StorageMode::Archive,
            body_history_floor: 0,
            archive_capable: true,
        }
        .permits_automatic_history_recovery()
    );
}
