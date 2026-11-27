use super::*;

#[tokio::test]
async fn a_poisoned_newer_package_does_not_consume_the_lease_or_block_an_older_honest_provider() {
    let newer = fixture_from_with_advances("provider-fallback-newer", manifest(), 5);
    let older = fixture("provider-fallback-older");
    assert!(newer.checkpoint.head().height() > older.checkpoint.head().height() + 3);
    let peers = ordered_peers();
    let bad = MockTransport {
        peers: BTreeMap::from([(
            peers[0],
            ServedPeer {
                package: offers::invalid_continuation_package(&newer, 0x03),
                unavailable_artifacts: false,
                corrupt_segments: false,
                poison_finish_root: None,
            },
        )]),
    };
    let good = MockTransport {
        peers: BTreeMap::from([(peers[1], offers::serving(&older.served, false))]),
    };
    let data_dir = bootstrap_data_dir("bootstrap-poisoned-fallback-data");
    let target = directory("bootstrap-poisoned-fallback-target");
    let mut session =
        TraiDagChainStore::begin_session(&target, older.rules, older.genesis.clone()).unwrap();
    let bad_recovery = controller(&newer)
        .download_resumable(&bad, &[peers[0]], &data_dir)
        .await
        .unwrap();
    let error = match bad_recovery.stage_bootstrap_attempt(
        &mut session,
        StorageConfig::pruned(3).unwrap(),
        false,
    ) {
        Ok(_) => panic!("poisoned package passed verification"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        crate::p2p::bootstrap_sync::PeerBootstrapInstallError::Chain(_)
    ));
    let good_recovery = controller(&older)
        .download_resumable(&good, &[peers[1]], &data_dir)
        .await
        .unwrap();
    let staged = good_recovery
        .stage_bootstrap_attempt(&mut session, StorageConfig::pruned(3).unwrap(), false)
        .unwrap();
    let restored = staged.activate_at_snapshot().unwrap();
    assert_eq!(restored.finalized_head().unwrap(), older.checkpoint.head());
    drop(restored);
    drop(session);
    fs_remove(&target);
    fs_remove(&data_dir);
}

fn fs_remove(path: &Path) {
    std::fs::remove_dir_all(path).unwrap();
}
