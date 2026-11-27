use super::*;

const ADDRESS: &str =
    "dtrai1qyqnrfcxm4c225kdqsw9hzkp2qap0cl7lf7hw7z8xw00q9g3qz5cyn7v84zscxu0hwmsupkzfn";

fn info() -> BridgeInfo {
    BridgeInfo {
        network: "development".into(),
        chain_id: "ab".repeat(48),
        listeners: Vec::new(),
        password: false,
        tag: None,
        start_difficulty: 65_536.0,
        min_difficulty: 1.0,
        max_difficulty: None,
        share_interval: 20,
    }
}

fn login(worker: &str) -> String {
    format!("{ADDRESS}.{worker}")
}

fn found(worker: &str, marker: u8) -> FoundBlock {
    FoundBlock {
        login: login(worker),
        address: ADDRESS.into(),
        worker: worker.into(),
        id: Hash384([marker; 48]),
        height: 550,
    }
}

#[test]
fn shares_and_blocks_are_counted_per_worker() {
    let stats = Stats::new(info());
    stats.connected(
        &login("rig1"),
        ADDRESS,
        "rig1",
        "tenrai-miner/0.1.0",
        Protocol::V1,
    );
    stats.difficulty(&login("rig1"), &ShareDifficulty::from_u64(1_024), false);
    for share in [
        Share::Valid(ShareDifficulty::from_u64(600)),
        Share::Valid(ShareDifficulty::from_u64(600)),
        Share::Invalid,
        Share::Stale,
        Share::Limited,
    ] {
        stats.share(&login("rig1"), Protocol::V1, share);
    }
    stats.block(&found("rig1", 1), BlockStatus::Accepted, None);
    stats.block(
        &found("rig1", 2),
        BlockStatus::Stale,
        Some("the work pool is full".into()),
    );

    let workers = stats.workers();
    assert_eq!(workers.len(), 1);
    let worker = &workers[0];
    assert_eq!(
        (worker.worker.as_str(), worker.address.as_str()),
        ("rig1", ADDRESS)
    );
    assert!(worker.online && worker.hashrate > 0.0);
    assert_eq!(worker.difficulty, 1_024.0);
    assert_eq!(
        worker.shares,
        ShareCounts {
            valid: 2,
            invalid: 1,
            stale: 1,
            limited: 1
        }
    );
    assert_eq!((worker.blocks.accepted, worker.blocks.stale), (1, 1));

    let summary = stats.summary(3, 1);
    assert_eq!(
        (summary.workers, summary.miners, summary.connections),
        (1, 1, 3)
    );
    assert_eq!(summary.blocks.accepted, 1);
    assert_eq!(summary.last_block_seconds, Some(0));
    assert_eq!(summary.banned, 1);

    let blocks = stats.blocks(10);
    assert_eq!(blocks[0].status, BlockStatus::Stale);
    assert_eq!(blocks[0].reason.as_deref(), Some("the work pool is full"));
    assert_eq!(blocks[1].block_id, Hash384([1; 48]).to_hex());
}

#[test]
fn a_miner_view_sums_its_workers() {
    let stats = Stats::new(info());
    for worker in ["rig1", "rig2"] {
        stats.connected(&login(worker), ADDRESS, worker, "", Protocol::V1);
        stats.share(
            &login(worker),
            Protocol::V1,
            Share::Valid(ShareDifficulty::from_u64(300)),
        );
    }
    stats.block(&found("rig2", 3), BlockStatus::Accepted, None);
    stats.disconnected(&login("rig1"));

    let miner = stats.miner(ADDRESS).unwrap();
    assert_eq!(miner.workers.len(), 2);
    assert_eq!(miner.blocks.accepted, 1);
    assert_eq!(miner.recent_blocks.len(), 1);
    assert!(miner.workers.iter().any(|worker| !worker.online));
    assert!(stats.miner("dtrai1other").is_none());
    assert_eq!(stats.summary(0, 0).workers, 1);
}

#[test]
fn the_block_list_keeps_the_newest_entries() {
    let stats = Stats::new(info());
    for marker in 0..=RECENT_BLOCKS as u8 {
        stats.block(&found("rig1", marker), BlockStatus::Accepted, None);
    }
    let blocks = stats.blocks(usize::MAX);
    assert_eq!(blocks.len(), RECENT_BLOCKS);
    assert_eq!(
        blocks[0].block_id,
        Hash384([RECENT_BLOCKS as u8; 48]).to_hex()
    );
    assert_eq!(
        stats.summary(0, 0).blocks.accepted,
        RECENT_BLOCKS as u64 + 1
    );
}

#[test]
fn a_worker_offline_for_an_hour_leaves_the_list() {
    let stats = Stats::new(info());
    for worker in ["online", "recent", "gone"] {
        stats.connected(
            &login(worker),
            ADDRESS,
            worker,
            "tenrai-miner/0.1.0",
            Protocol::V1,
        );
    }
    stats.disconnected(&login("recent"));
    stats.disconnected(&login("gone"));
    let ago = |minutes: u64| {
        Instant::now()
            .checked_sub(Duration::from_secs(minutes * 60))
            .expect("an hour ago")
    };
    stats.with_worker(&login("recent"), |worker| worker.last_seen = ago(59));
    stats.with_worker(&login("gone"), |worker| worker.last_seen = ago(61));
    stats.prune();
    let mut names: Vec<String> = stats
        .workers()
        .into_iter()
        .map(|worker| worker.worker)
        .collect();
    names.sort();
    assert_eq!(names, ["online", "recent"]);
}
