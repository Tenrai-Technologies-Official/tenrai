use super::*;

/// What each column family holds on disk, largest first, in MiB.
pub(super) fn columns_of(chain: &ChainStore) -> String {
    let mut sizes = chain.store().column_sizes_for_measurement().unwrap();
    sizes.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
    sizes
        .iter()
        .filter(|(_, bytes)| *bytes >= 1 << 20)
        .map(|(name, bytes)| format!("{name} {}", bytes >> 20))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Blob MiB per column: total, current version, and garbage not collected yet.
pub(super) fn blobs_of(chain: &ChainStore) -> String {
    let store = chain.store();
    let property = |column: &str, name: &str| -> u64 {
        store
            .rocks_column_property(column, name)
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0)
    };
    let mut lines = Vec::new();
    for (column, _) in store.column_sizes_for_measurement().unwrap() {
        let total = property(column, "rocksdb.total-blob-file-size");
        if total < 1 << 20 {
            continue;
        }
        let live = property(column, "rocksdb.live-blob-file-size");
        let garbage = property(column, "rocksdb.live-blob-file-garbage-size");
        let files = property(column, "rocksdb.num-blob-files");
        lines.push(format!(
            "{column} {} MiB in {files} files, {} MiB in the current version, {} MiB of it garbage ({:.1} %)",
            total >> 20,
            live >> 20,
            garbage >> 20,
            100.0 * garbage as f64 / live.max(1) as f64
        ));
    }
    if lines.is_empty() {
        return "no blob files".into();
    }
    lines.join("; ")
}

#[test]
#[ignore = "measurement of the store of scale_grow or scale_serve; see the module"]
pub(super) fn scale_columns() {
    let started = Instant::now();
    let dir = scale_dir();
    let fixture = fixture();
    let path = dir.join(STORE);
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let lines = [
        format!(
            "height {}, store {:.2} GiB: {}",
            chain.finalized_head().unwrap().height(),
            gib(directory_bytes(&path)),
            columns_of(&chain)
        ),
        format!("blob files: {}", blobs_of(&chain)),
    ];
    drop(chain);
    report(&dir, "columns", started, &lines);
}

#[test]
#[ignore = "diagnosis against scale_serve"]
pub(super) fn scale_follow() {
    crate::p2p::swarm_socket_tests::trace();
    super::serve_and_start::on_a_node_stack(follow_opened);
}

fn follow_opened() {
    let dir = scale_dir();
    let fixture = fixture();
    let (_, genesis) = fixture.manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    tenrai_auth::remember_verified_signatures(
        tenrai_primitives::params::node::VERIFIED_SIGNATURE_ENTRIES,
    )
    .unwrap();
    let client = PathBuf::from(
        std::env::var_os("TENRAI_SCALE_CLIENT").expect("TENRAI_SCALE_CLIENT names the node"),
    );
    runtime().block_on(async {
        let dial: Multiaddr = std::fs::read_to_string(dir.join(SERVING))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let peer = peer_entry(&dir.join(STORE), &dial);
        let node = opened(&client, &fixture.manifest, StorageConfig::full(2).unwrap()).await;
        let start = node.head().unwrap().height();
        println!("opened at {start}, the provider {} at {dial}", peer.peer_id);
        let swarm = sync(&node, &client, &peer);
        let setting = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let (cuts, seconds) = (
            setting("TENRAI_SCALE_FOLLOW_CUTS", 300),
            setting("TENRAI_SCALE_FOLLOW_SECONDS", 600),
        );
        let began = Instant::now();
        while began.elapsed() < Duration::from_secs(seconds) {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let here = node.head().unwrap().height();
            println!("{:.0} s: at {here}", began.elapsed().as_secs_f64());
            if here >= start + cuts {
                break;
            }
        }
        println!("{}", crate::p2p::resync_tests::story(peer.peer_id));
        stop(swarm).await;
    });
}

/// The store of scale_serve served as the serve serves it, without making cuts or load, until
/// the stop file appears: what a follower takes when it has the machine to itself.
#[test]
#[ignore = "diagnosis against scale_follow"]
pub(super) fn scale_serve_idle() {
    crate::p2p::swarm_socket_tests::trace();
    super::serve_and_start::on_a_node_stack(serve_idle);
}

fn serve_idle() {
    let dir = scale_dir();
    let fixture = fixture();
    let (_, genesis) = fixture.manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());
    let path = dir.join(STORE);
    let host = NodeHost::new(Arc::new(crate::chain::engine::EngineLock::new(engine(
        &path, &fixture,
    ))));
    let _ = std::fs::remove_file(dir.join(STOP_SERVING));
    runtime().block_on(async {
        let listen = super::serve_and_start::provider_address();
        let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
        settings.serve_snapshot_packages(packages_dir(&dir));
        let (serving, store) = (host.clone(), path.clone());
        let swarm = tokio::spawn(async move {
            let _ = run_public_swarm(serving, store, settings).await;
        });
        listening(&listen).await;
        std::fs::write(dir.join(SERVING), listen.to_string()).unwrap();
        println!(
            "serving idle at {listen}, head {}",
            host.head().unwrap().height()
        );
        while !dir.join(STOP_SERVING).exists() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        stop(swarm).await;
    });
}

#[test]
#[ignore = "diagnosis of the store of scale_serve"]
pub(super) fn scale_floors() {
    let dir = scale_dir();
    let fixture = fixture();
    let path = dir.join(STORE);
    let chain = ChainStore::open(&path, &fixture.manifest).unwrap();
    let store = chain.store();
    let (genesis, rules) = (chain.genesis(), chain.rules());
    let head = chain.finalized_head().unwrap().height();
    println!(
        "head {head}; sync floor {:?}; retained body floor {:?}; serving anchor floor {:?}; state history floor {}",
        chain.sync_history_anchor_floor(),
        store.retained_body_history_floor(genesis),
        store.history_serving_anchor_floor(genesis),
        store.state_history_floor(),
    );
    let mut heights = vec![
        4095, 4096, 4097, 4098, 4100, 4200, 4606, 4607, 4608, 4609, 5119, 5120, 5121,
    ];
    heights.extend([head - 1, head]);
    for height in heights {
        let summary = match store.historical_cut(genesis, rules, height) {
            Ok(Some(cut)) => {
                let works = cut
                    .registrations
                    .iter()
                    .filter(|id| !matches!(store.retained_work(rules, **id), Ok(Some(_))))
                    .count();
                let items = cut.private.ids().count();
                let missing = cut
                    .private
                    .ids()
                    .filter(|id| !matches!(store.tsp2_item(*id), Ok(Some(_))))
                    .count();
                let admitted = cut.availability_ids().count();
                let gone = cut
                    .availability_ids()
                    .filter(|id| {
                        !matches!(store.historical_available_work(rules, *id), Ok(Some(_)))
                    })
                    .count();
                let fits = [
                    64 << 10,
                    256 << 10,
                    1 << 20,
                    crate::p2p::wire::MAX_FRAME_BYTES,
                ]
                .into_iter()
                .find(|bytes| {
                    let announcement = crate::chain::follow::CutAnnouncement {
                        candidate: cut.candidate,
                        certificate: cut.certificate.clone(),
                        parent_precommit_receipt: cut.parent_precommit_receipt.clone(),
                        transition_proof: cut.transition_proof.clone(),
                        registrations: cut.registrations.clone(),
                        availability_receipt: cut.availability_receipt.clone(),
                        private: cut.private.clone(),
                    };
                    matches!(
                        crate::p2p::wire::CutRangeBuilder::new(*bytes).try_push(announcement),
                        crate::p2p::wire::CutRangePush::Added
                    )
                });
                format!(
                    "{} registrations, {works} without their work; {items} private items, {missing} missing; \
                     {admitted} admitted, {gone} without their work; fits a frame of {fits:?} bytes",
                    cut.registrations.len()
                )
            }
            Ok(None) => "no historical cut".into(),
            Err(error) => format!("historical cut: {error}"),
        };
        let servable = match store.servable_historical_cut(genesis, rules, height) {
            Ok(Some(_)) => "servable".to_string(),
            Ok(None) => "not servable".into(),
            Err(error) => format!("error: {error}"),
        };
        println!("{height}: {servable}; {summary}");
    }
}
