use super::*;

fn storage_of_the_fresh_node() -> StorageConfig {
    match std::env::var("TENRAI_SCALE_STORAGE").as_deref() {
        Ok("full") => StorageConfig::full(2).unwrap(),
        Ok("archive") => StorageConfig {
            mode: StorageMode::Archive,
            ..StorageConfig::default()
        },
        _ => StorageConfig::pruned(1).unwrap(),
    }
}

pub(super) fn start() {
    let dir = scale_dir();
    let fixture = fixture();
    let (rules, genesis) = fixture.manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let client =
        std::env::var_os("TENRAI_SCALE_CLIENT").map_or_else(|| dir.join("client"), PathBuf::from);
    let storage = storage_of_the_fresh_node();
    let follow: u64 = std::env::var("TENRAI_SCALE_FOLLOW_CUTS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(40);
    if let Some(seconds) = std::env::var("TENRAI_SCALE_KILL_AFTER")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds));
            println!(
                "killed after {seconds} s, with {:.2} GiB on disk",
                gib(directory_bytes(&scale_dir_client()))
            );
            std::process::exit(9);
        });
    }
    let refused_is_right = std::env::var_os("TENRAI_SCALE_EXPECT_REFUSAL").is_some();
    // Pause before tail replay so peers can go offline while the verified snapshot is staged.
    let stop_before_the_tail = std::env::var_os("TENRAI_SCALE_STOP_BEFORE_THE_TAIL").is_some();
    if stop_before_the_tail {
        crate::p2p::bootstrap_open::GONE_BEFORE_THE_TAIL
            .lock()
            .unwrap()
            .push(client.clone());
    }
    let started = Instant::now();
    runtime().block_on(async {
        let dial: Multiaddr = std::fs::read_to_string(dir.join(SERVING)).unwrap().parse().unwrap();
        let peer = peer_entry(&dir.join(STORE), &dial);
        let opened_node = try_start_compiled_mainnet_peer_bootstrap(
            &client,
            rules,
            genesis,
            storage,
            vec![peer.clone()],
            options(),
        )
        .await;
        // Restart a completed bootstrap through the normal open path when explicitly allowed.
        let resume = std::env::var_os("TENRAI_SCALE_RESUME").is_some();
        let mut opened_again = false;
        let engine = match opened_node {
            Ok(Some(began_with)) if !refused_is_right => began_with.into_parts().0,
            // A fresh node can choose an older intact package when the latest fails.
            Ok(Some(began_with)) => {
                let damaged = std::env::var("TENRAI_SCALE_DAMAGED_HEIGHT")
                    .ok()
                    .and_then(|height| height.trim().parse::<u64>().ok());
                let from = NodeHost::new(began_with.into_parts().0)
                    .chain_store()
                    .unwrap()
                    .recovery_snapshot_anchor()
                    .map(|head| head.height());
                assert!(
                    damaged.is_some() && from.is_some() && from != damaged,
                    "damaged data started a node: from {from:?}, the damaged package {damaged:?}"
                );
                report(
                    &dir,
                    "start, damaged data",
                    started,
                    &[format!(
                        "the damaged package of height {damaged:?} started nothing; the node started from the checked one of height {from:?}"
                    )],
                );
                return;
            }
            refused if refused_is_right => {
                report(
                    &dir,
                    "start, damaged data",
                    started,
                    &[format!("refused: {:?}", refused.map(|_| "no package taken"))],
                );
                return;
            }
            Ok(None) if resume => {
                opened_again = true;
                opened(&client, &fixture.manifest, storage).await.shared_engine()
            }
            Ok(None) => panic!("the provider serves no package"),
            Err(error) if stop_before_the_tail => {
                assert!(
                    error.to_string().contains("could not be reached"),
                    "the start ended before the tail for another reason: {error}"
                );
                report(
                    &dir,
                    "start, staged before the tail",
                    started,
                    &[format!(
                        "{error}; {:.2} GiB on disk",
                        gib(directory_bytes(&client))
                    )],
                );
                return;
            }
            Err(error) => panic!("the start failed: {error}"),
        };
        let node = NodeHost::new(Arc::clone(&engine));
        let chain = node.chain_store().unwrap();
        let snapshot = chain.recovery_snapshot_anchor().expect("it started from a package");
        let started_at = node.head().unwrap().height();
        report(
            &dir,
            &format!("start {:?}{}", storage.mode, if opened_again { ", opened again" } else { "" }),
            started,
            &[format!(
                "package of height {}, at height {started_at} when the start ended, {:.2} GiB on disk",
                snapshot.height(),
                gib(directory_bytes(&client)),
            )],
        );

        // Reopen after the first replayed cut's release record ages out of the history window.
        if storage.mode != StorageMode::Archive && started_at > snapshot.height() {
            let first = snapshot.height() + 1;
            let package = format!(
                "{} {} {}",
                snapshot.height(),
                snapshot.cut_id().to_hex(),
                snapshot.state_root().to_hex()
            );
            let released = chain.store().state_release_counts_for_measurement().unwrap();
            let found = released.iter().find(|(height, _)| *height == first).map(|(_, nodes)| *nodes);
            let recorded = std::fs::read_to_string(client.join(INSTALLED)).ok();
            match (found, recorded) {
                (Some(nodes), _) if nodes > 0 => {
                    std::fs::write(client.join(INSTALLED), format!("{package} {nodes}\n")).unwrap();
                }
                (None, Some(recorded)) if opened_again => {
                    assert!(
                        recorded.starts_with(&format!("{package} ")),
                        "the store opened again on another package: {package}, its first start found {recorded}"
                    );
                    println!("its first start found the cut at {first} released: {}", recorded.trim());
                }
                (found, recorded) => panic!(
                    "the cut at {first} released nothing: {found:?}, recorded {recorded:?}, {:?}",
                    released.iter().filter(|(height, _)| *height <= first + 4).collect::<Vec<_>>()
                ),
            }
        }
        // A node held right after the tail, for tests that go on from there.
        if std::env::var_os("TENRAI_SCALE_STOP_AFTER_START").is_some() {
            return;
        }

        // TENRAI_SCALE_SKIP_PRIVATE_CHECKS is for diagnosing sync with unrelated frames.
        // Keep these checks enabled for acceptance runs.
        if std::env::var_os("TENRAI_SCALE_SKIP_PRIVATE_CHECKS").is_none() {
            let double = std::fs::read(dir.join(DOUBLE_FRAME)).unwrap();
            let mut refused = engine.read().unwrap().admit_private_transfer(&double);
            // Reject a frame past its last valid cut before checking its spends; before its first
            // valid cut the node answers busy. Prove the same spends again against the retained state.
            if matches!(refused, Err(CutEngineError::PrivateAdmissionBusy))
                || (opened_again
                    && matches!(
                        refused,
                        Err(CutEngineError::PrivatePool(Tsp2PoolError::Expired))
                    ))
            {
                let again = proven_transfer_of(&engine.read().unwrap(), [0, 1]);
                refused = engine.read().unwrap().admit_private_transfer(&again);
            }
            assert!(
                matches!(
                    refused,
                    Err(CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal))
                ),
                "the notes spent before the package are not known as spent: {refused:?}"
            );
            assert!(
                !engine.read().unwrap().private_notes_from(0, 8).unwrap().is_empty(),
                "old compact private recovery rows survive the snapshot start",
            );
        }

        // TENRAI_SCALE_CLIENT_PACKAGES enables tenraid's default publication
        // and serving of epoch-end packages in the harness.
        // History retirement requires the store to publish a package of its own.
        let packages = std::env::var_os("TENRAI_SCALE_CLIENT_PACKAGES").map(PathBuf::from);
        let syncing = match &packages {
            Some(directory) => {
                let mut settings = config(
                    vec![listen_addr(Transport::Tcp)],
                    vec![peer.clone()],
                    "standard",
                    true,
                );
                settings.serve_snapshot_packages(directory.clone());
                let (host, home) = (node.clone(), client.clone());
                tokio::spawn(async move {
                    run_public_swarm(host, home, settings)
                        .await
                        .expect("the node's swarm with its packages starts and stays available");
                })
            }
            None => sync(&node, &client, &peer),
        };
        let following = Instant::now();
        let provider_head = || -> u64 {
            std::fs::read_to_string(dir.join(HEADS))
                .ok()
                .and_then(|heads| heads.lines().last().map(str::to_owned))
                .and_then(|line| line.split(' ').next().map(str::to_owned))
                .and_then(|height| height.parse().ok())
                .unwrap_or(0)
        };
        // Apply ordinary pruning while catching up with the provider.
        let mut lag_log = Instant::now();
        // Preserve the store for inspection if catch-up stalls.
        let stalled_after = Duration::from_secs(600);
        let mut progress = (node.head().unwrap().height(), Instant::now());
        let target = loop {
            let (here, there) = (node.head().unwrap().height(), provider_head());
            if here > progress.0 {
                progress = (here, Instant::now());
            }
            assert!(
                here >= there || progress.1.elapsed() < stalled_after,
                "no cut for {} s: the node at {here}, the provider at {there}",
                stalled_after.as_secs()
            );
            if lag_log.elapsed() > Duration::from_secs(15) {
                println!("at {here}, the provider at {there}");
                lag_log = Instant::now();
                retention_pass(&chain, storage).await;
            }
            if there >= snapshot.height() + follow && here + 2 >= there {
                break here;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let caught_up = following.elapsed();
        // Wait for the node's own epoch-end package before retiring bootstrap history.
        if packages.is_some() {
            let waiting = Instant::now();
            let published = loop {
                retention_pass(&chain, storage).await;
                let newest = chain
                    .store()
                    .retained_provider_package()
                    .unwrap()
                    .map(|(height, _)| height);
                if let Some(height) = newest.filter(|height| *height > snapshot.height()) {
                    break height;
                }
                // The first export reads the complete state. Stop the node partway through.
                assert!(
                    waiting.elapsed() < Duration::from_secs(3_600),
                    "no package of its own after {} s",
                    waiting.elapsed().as_secs()
                );
                tokio::time::sleep(Duration::from_secs(15)).await;
            };
            retention_pass(&chain, storage).await;
            println!(
                "its own package of height {published} published after {:.0} s",
                waiting.elapsed().as_secs_f64()
            );
        }
        std::fs::write(dir.join(STOP_SERVING), b"stop").unwrap();
        let final_head = loop {
            if let Ok(line) = std::fs::read_to_string(dir.join(FINAL_HEAD)) {
                let height: u64 = line.split(' ').next().unwrap().parse().unwrap();
                break height;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        assert!(reach(&node, final_head, Duration::from_secs(600)).await, "the node reaches {final_head}");
        let ended = finished(&node);
        report(
            &dir,
            &format!("follow {:?}", storage.mode),
            started,
            &[
                format!(
                    "caught up at {target} after {:.1} s, then to {final_head}, {:.2} GiB on disk",
                    caught_up.as_secs_f64(),
                    gib(directory_bytes(&client)),
                ),
                format!(
                    "floor {}, cuts retired below {}; columns: {}",
                    chain.storage_status().unwrap().body_history_floor,
                    chain.store().history_retirement_cursor().unwrap(),
                    columns_of(&chain),
                ),
            ],
        );

        // The same cut and state at every height it holds above the snapshot.
        let heads: BTreeMap<u64, (String, String)> = std::fs::read_to_string(dir.join(HEADS))
            .unwrap()
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split(' ').collect();
                (fields[0].parse().unwrap(), (fields[1].to_owned(), fields[2].to_owned()))
            })
            .collect();
        let mut compared = 0_u64;
        for (height, (cut_id, state_root)) in &heads {
            let Some(locator) = chain
                .store()
                .finalized_locator_at(chain.genesis(), chain.rules(), *height)
                .unwrap()
            else {
                continue;
            };
            assert_eq!(&locator.cut_id().to_hex(), cut_id, "the cut at {height}");
            assert_eq!(&locator.state_root().to_hex(), state_root, "the state at {height}");
            compared += 1;
        }
        assert_eq!(heads.keys().last(), Some(&ended.head.height()), "both ended at one head");

        // Compare payer balances, recent outputs and recent spends against the provider.
        let view = chain.store().finalized_state(chain.genesis(), chain.rules()).unwrap();
        let utxos = UtxoMap::from_root(view.state().utxo().root());
        let reader = view.state_nodes();
        let (mut held, mut gone) = (0_u64, 0_u64);
        for line in std::fs::read_to_string(dir.join(EXPECTED)).unwrap().lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            let outpoint = OutPoint {
                transaction_id: Hash384::from_hex(fields[1]).unwrap(),
                output_index: fields[2].parse().unwrap(),
            };
            let record = utxos.get(&reader, outpoint).unwrap();
            if fields[0] == "holds" {
                let record = record.unwrap_or_else(|| panic!("the output {line} is held"));
                assert_eq!(record.amount().to_string(), fields[3]);
                assert_eq!(hex::encode(record.lock().as_bytes()), fields[4]);
                held += 1;
            } else {
                assert!(record.is_none(), "the coin {line} is spent");
                gone += 1;
            }
        }
        // The statement anchored below the snapshot ran here too, and its note is spent.
        let digest = Hash384::from_hex(std::fs::read_to_string(dir.join(EXIT_DIGEST)).unwrap().trim()).unwrap();
        let (private_records, private_notes, ran_exit) = {
            let here = engine.read().unwrap();
            let ran = here.private_statement(digest).unwrap().expect("the EXIT ran here");
            let item = Tsp2ItemId::Statement(Tsp2StatementId { class: Tsp2StatementClass::Exit, digest });
            assert!(here.private_item(item).unwrap().is_some(), "it serves what it ran");
            let state = here.private_state().unwrap().expect("private transfers run");
            (state.record_count(), state.note_count(), ran.cut.map(|(height, _)| height))
        };
        assert!(
            ran_exit.is_some_and(|height| height > snapshot.height()),
            "the EXIT ran above the snapshot: {ran_exit:?}"
        );
        report(
            &dir,
            &format!("compare {:?}", storage.mode),
            started,
            &[format!(
                "{compared} heights equal; {held} outputs held and {gone} spent as expected; \
                 {private_records} private accounts, {private_notes} notes, the EXIT ran at {ran_exit:?}"
            )],
        );

        // Reopen and verify that the node can continue from the same state.
        stop(syncing).await;
        let state = engine.read().unwrap().private_state().unwrap();
        drop((node, engine, chain));
        let again = opened(&client, &fixture.manifest, storage).await;
        assert_eq!(finished(&again).head, ended.head);
        assert_eq!(finished(&again).roots, ended.roots);
        assert!(again.chain_store().map(|_| ()).is_ok());
        let reopened = again.shared_engine();
        assert_eq!(reopened.read().unwrap().private_state().unwrap(), state);
        drop((again, reopened));
        report(&dir, &format!("restart {:?}", storage.mode), started, &["the same head, roots and private state".to_owned()]);
        let _ = std::fs::remove_file(dir.join(STOP_SERVING));
    });
}

/// One pass of what the retention service of this kind does, with a day of `DAY_CUTS` cuts.
async fn retention_pass(chain: &ChainStore, storage: StorageConfig) {
    let Some(days) = storage.prune_days() else {
        return;
    };
    let chain = chain.clone();
    tokio::task::spawn_blocking(move || {
        let policy = tenrai_traidag_storage::PruningPolicy::new(
            days,
            u32::try_from(86_400_000 / DAY_CUTS).unwrap(),
        )
        .unwrap();
        let limits = tenrai_traidag_storage::RetentionLimits {
            keep_private_rows: storage.keeps_private_rows(),
            ..crate::chain::snapshot_limits::retention_limits().unwrap()
        };
        for _ in 0..64 {
            let outcome = chain
                .store()
                .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
                .unwrap();
            if !outcome.pruning_pending() {
                break;
            }
        }
    })
    .await
    .unwrap();
}

fn scale_dir_client() -> PathBuf {
    std::env::var_os("TENRAI_SCALE_CLIENT")
        .map_or_else(|| scale_dir().join("client"), PathBuf::from)
}
