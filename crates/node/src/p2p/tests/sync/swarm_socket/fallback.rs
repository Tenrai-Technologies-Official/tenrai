use super::*;
use crate::chain::engine::EngineLock;

#[test]
fn a_client_falls_back_from_a_truthfully_limited_pruned_peer_to_an_archive_peer() {
    let _guard = exclusive();
    let archive_path = directory("failover-archive");
    let pruned_path = directory("failover-pruned");
    let client_path = directory("failover-client");
    let expected = seed(&archive_path, 4);
    copy_store(&archive_path, &pruned_path);

    // Keep the Pruned source's advertised floor consistent with the missing first cut.
    {
        let store = ChainStore::open_with_storage_mode(
            &pruned_path,
            &manifest(),
            StorageConfig::pruned(1).unwrap(),
        )
        .unwrap();
        assert!(store.store().forget_history_at(1).unwrap());
        store.note_unservable_history(1).unwrap();
        assert_eq!(
            store.storage_status().unwrap(),
            StorageStatus {
                mode: StorageMode::Pruned,
                body_history_floor: 2,
                archive_capable: false,
            }
        );
        assert_eq!(store.sync_history_anchor_floor().unwrap(), 1);
        drop(store);
    }

    let runtime = runtime();
    let (reached, observed_pruned_floor, saw_pruned_history_gap, completed) =
        runtime.block_on(async {
            let pruned = open_with_storage(&pruned_path, StorageConfig::pruned(1).unwrap());
            assert_eq!(
                pruned.storage_status().unwrap(),
                StorageStatus {
                    mode: StorageMode::Pruned,
                    body_history_floor: 2,
                    archive_capable: false,
                }
            );
            assert_eq!(pruned.sync_history_anchor_floor().unwrap(), 1);

            let archive = open_with_storage(
                &archive_path,
                StorageConfig {
                    mode: StorageMode::Archive,
                    ..StorageConfig::default()
                },
            );
            assert_eq!(
                archive.storage_status().unwrap(),
                StorageStatus {
                    mode: StorageMode::Archive,
                    body_history_floor: 0,
                    archive_capable: true,
                }
            );

            // Listed first, so the client reaches the pruned peer first.
            let pruned_peer = serve_host(pruned, &pruned_path, Transport::Tcp);
            let archive_listen = listen_addr(Transport::Tcp);
            let archive_identity = identity(&archive_path);
            let archive_peer = SwarmPeer {
                peer_id: archive_identity.peer_id,
                node_identity: archive_identity.node_identity,
                addresses: vec![pinned(&archive_listen, archive_identity.peer_id)],
            };
            tokio::time::sleep(Duration::from_millis(500)).await;

            let client = open(&client_path);
            let client_peer = identity(&client_path).peer_id;
            trace::reset();
            let dial_client = client.clone();
            let client_dir = client_path.clone();
            let mut client_config = config(
                vec![listen_addr(Transport::Tcp)],
                vec![archive_peer],
                "standard",
                true,
            );
            client_config.sync_peer = Some(pruned_peer.clone());
            tokio::spawn(async move {
                let _ = run_public_swarm(dial_client, client_dir, client_config).await;
            });

            let observed_pruned_floor = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if client.network_status().peers.iter().any(|peer| {
                        peer.peer_id == pruned_peer.peer_id.to_string()
                            && peer.authenticated
                            && peer.advertised_history_floor == Some(1)
                    }) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .is_ok();
            let saw_pruned_history_gap = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if trace::verdicts(client_peer)
                        .iter()
                        .any(|entry| entry.contains("HistoryGap"))
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .is_ok();
            assert_eq!(client.head().unwrap().height(), 0);

            let archive_dir = archive_path.clone();
            tokio::spawn(async move {
                let _ = run_public_swarm(
                    archive,
                    archive_dir,
                    config(vec![archive_listen], Vec::new(), "bootstrap", false),
                )
                .await;
            });

            let reached = tokio::time::timeout(CATCH_UP_TIMEOUT, async {
                loop {
                    if client.head().unwrap().height() == expected.height() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .is_ok();
            (
                client.head().unwrap(),
                observed_pruned_floor,
                saw_pruned_history_gap,
                reached,
            )
        });
    runtime.shutdown_timeout(Duration::from_secs(5));

    assert!(
        observed_pruned_floor,
        "the client must receive the Pruned peer's truthful retained-history floor"
    );
    assert!(
        saw_pruned_history_gap,
        "the preferred Pruned peer must be rejected as a bridge before Archive fallback"
    );
    assert!(
        completed,
        "the Archive peer must complete the remaining sync"
    );
    assert_eq!(
        reached, expected,
        "the Archive peer must complete sync after the Pruned peer reports its gap"
    );
    let _ = std::fs::remove_dir_all(&archive_path);
    let _ = std::fs::remove_dir_all(&pruned_path);
    let _ = std::fs::remove_dir_all(&client_path);
}

#[test]
fn a_recovered_pruned_peer_serves_only_after_its_snapshot_anchor() {
    let _guard = exclusive();
    let source_path = directory("recovered-socket-source");
    let follower_path = directory("recovered-socket-follower");
    let behind_path = directory("recovered-socket-behind");
    let recovered = restore_pruned_snapshot(&source_path, "recovered-socket");
    let anchor = recovered.head;
    assert_eq!(
        anchor.height(),
        1,
        "the fixture recovers the first successor"
    );
    drop(recovered.chain);

    // Copy before identities are created so every socket has a distinct identity.
    copy_store(&source_path, &follower_path);

    let source_manifest = manifest();
    let (rules, genesis_state) = source_manifest.build().unwrap();
    let genesis = genesis_state.descriptor();
    let source_chain = ChainStore::open_with_storage_mode(
        &source_path,
        &source_manifest,
        StorageConfig::pruned(3).unwrap(),
    )
    .unwrap();
    let mut source_engine = CutEngine::new(source_chain, seats()).unwrap();
    let immediate = source_engine
        .chain()
        .store()
        .maintain_retention(
            genesis,
            rules,
            PruningPolicy::new(1, 86_400_000).unwrap(),
            retention_limits().unwrap(),
        )
        .unwrap();
    assert!(immediate.deferred());
    let next = source_engine.advance().unwrap();
    assert_eq!(next.height(), anchor.height() + 1);
    let activated = source_engine
        .chain()
        .store()
        .maintain_retention(
            genesis,
            rules,
            PruningPolicy::new(1, 86_400_000).unwrap(),
            retention_limits().unwrap(),
        )
        .unwrap();
    assert!(activated.checkpoint_updated());
    let source = NodeHost::new(Arc::new(EngineLock::new(source_engine)));

    trace::reset();
    let runtime = runtime();
    let (advertised_anchor, refused_behind, follower_reached, follower_head) =
        runtime.block_on(async {
            let source_listen = listen_addr(Transport::Tcp);
            let source_identity = identity(&source_path);
            let source_peer_id = source_identity.peer_id;
            let source_peer = SwarmPeer {
                peer_id: source_peer_id,
                node_identity: source_identity.node_identity,
                addresses: vec![pinned(&source_listen, source_peer_id)],
            };
            let source_dir = source_path.clone();
            let source_task = tokio::spawn({
                let source = source.clone();
                async move {
                    let _ = run_public_swarm(
                        source,
                        source_dir,
                        config(vec![source_listen], Vec::new(), "bootstrap", false),
                    )
                    .await;
                }
            });
            tokio::time::sleep(Duration::from_millis(500)).await;

            let behind = open(&behind_path);
            assert_eq!(behind.head().unwrap().height(), anchor.height() - 1);
            let behind_identity = identity(&behind_path);
            let behind_dir = behind_path.clone();
            let behind_task = tokio::spawn({
                let source_peer = source_peer.clone();
                let behind = behind.clone();
                async move {
                    let _ = run_public_swarm(
                        behind,
                        behind_dir,
                        config(
                            vec![listen_addr(Transport::Tcp)],
                            vec![source_peer],
                            "standard",
                            true,
                        ),
                    )
                    .await;
                }
            });
            let refused_behind = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if trace::verdicts(behind_identity.peer_id)
                        .iter()
                        .any(|entry| entry.contains("HistoryGap"))
                    {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok();
            assert_eq!(behind.head().unwrap().height(), anchor.height() - 1);
            behind_task.abort();
            let _ = behind_task.await;
            drop(behind);

            let follower_chain = ChainStore::open_with_storage_mode(
                &follower_path,
                &source_manifest,
                StorageConfig::pruned(3).unwrap(),
            )
            .unwrap();
            assert_eq!(follower_chain.finalized_head().unwrap(), anchor);
            let follower = NodeHost::new(Arc::new(EngineLock::new(
                CutEngine::new(follower_chain, seats()).unwrap(),
            )));
            let _ = identity(&follower_path);
            let follower_dir = follower_path.clone();
            let follower_task = tokio::spawn({
                let follower = follower.clone();
                let source_peer = source_peer.clone();
                async move {
                    let _ = run_public_swarm(
                        follower,
                        follower_dir,
                        config(
                            vec![listen_addr(Transport::Tcp)],
                            vec![source_peer],
                            "standard",
                            true,
                        ),
                    )
                    .await;
                }
            });
            let advertised_anchor = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if follower.network_status().peers.iter().any(|peer| {
                        peer.peer_id == source_peer_id.to_string()
                            && peer.authenticated
                            && peer.advertised_history_floor == Some(anchor.height())
                    }) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok();
            let follower_reached = tokio::time::timeout(CATCH_UP_TIMEOUT, async {
                loop {
                    if follower.head().unwrap() == next {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .is_ok();
            let follower_head = follower.head().unwrap();
            follower_task.abort();
            let _ = follower_task.await;
            drop(follower);

            let reopened = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    match ChainStore::open_with_storage_mode(
                        &follower_path,
                        &source_manifest,
                        StorageConfig::pruned(3).unwrap(),
                    ) {
                        Ok(chain) => return chain,
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                }
            })
            .await
            .expect("the follower store reopens after its restart");
            assert_eq!(reopened.finalized_head().unwrap(), next);
            drop(reopened);
            source_task.abort();
            let _ = source_task.await;
            (
                advertised_anchor,
                refused_behind,
                follower_reached,
                follower_head,
            )
        });
    runtime.shutdown_timeout(Duration::from_secs(5));

    assert!(
        advertised_anchor,
        "the recovered boundary was not advertised"
    );
    assert!(
        refused_behind,
        "a peer behind the recovered anchor must not receive a partial history"
    );
    assert!(
        follower_reached,
        "the peer at the anchor did not resume at H + 1"
    );
    assert_eq!(follower_head, next);
    drop(source);
    let _ = std::fs::remove_dir_all(&source_path);
    let _ = std::fs::remove_dir_all(&follower_path);
    let _ = std::fs::remove_dir_all(&behind_path);
}
