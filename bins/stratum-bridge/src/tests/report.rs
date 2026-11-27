use super::*;
use crate::stats::{BlockCounts, BridgeInfo, ProtocolView, ShareCounts};

fn summary() -> Summary {
    Summary {
        version: "0.1.0",
        network: "development".into(),
        chain_id: "ab".repeat(48),
        uptime_seconds: 60,
        height: Some(550),
        network_hashrate: Some(1.23e9),
        network_difficulty: Some(16.0),
        hashrate: 1_000.0,
        hashrate_1h: 900.0,
        workers: 1,
        miners: 1,
        connections: 1,
        shares: ShareCounts {
            valid: 1,
            ..ShareCounts::default()
        },
        blocks: BlockCounts::default(),
        last_block_seconds: None,
        banned: 0,
        refused: 0,
        protocols: Vec::new(),
        stratum: BridgeInfo {
            network: "development".into(),
            chain_id: "ab".repeat(48),
            listeners: Vec::new(),
            password: false,
            tag: None,
            start_difficulty: 65_536.0,
            min_difficulty: 1.0,
            max_difficulty: None,
            share_interval: 20,
        },
    }
}

fn worker(name: &str, hashrate: f64) -> WorkerView {
    WorkerView {
        worker: name.into(),
        address: "dtrai1qyqnrfcxm4c225kdqsw9hzkp2qap0cl7lf7hw7z8xw00q9g3qz5cyn7v84zscxu0hwmsupkzfn"
            .into(),
        agent: String::new(),
        protocol: "v1",
        online: true,
        connections: 1,
        hashrate,
        hashrate_1h: hashrate,
        difficulty: 30_000.0,
        fixed_difficulty: false,
        shares: ShareCounts::default(),
        blocks: BlockCounts::default(),
        last_share_seconds: None,
        connected_seconds: Some(60),
    }
}

#[test]
fn the_report_shows_the_network_and_one_row_per_worker() {
    let lines = lines(&summary(), &[worker("rig1", 1_000.0)]);
    assert_eq!(
        lines[0],
        "height 550 | network 1.23GH/s, difficulty 16.00 | 1 workers, 1.00kH/s | shares 1/0/0/0 | 0 blocks"
    );
    assert_eq!(lines[1], HEADER);
    assert!(lines[2].contains("rig1") && lines[2].contains("dtrai1qyqnrfcxm4c225.."));
    assert!(lines[2].contains("1.00kH/s"), "{}", lines[2]);
}

#[test]
fn lost_blocks_and_bans_are_mentioned_only_when_they_happen() {
    let mut summary = summary();
    summary.blocks = BlockCounts {
        accepted: 4,
        stale: 1,
        rejected: 0,
    };
    summary.banned = 2;
    assert!(lines(&summary, &[])[0].ends_with("| 4 blocks (1 stale, 0 rejected) | 2 banned"));
}

#[test]
fn connections_are_split_by_protocol_once_v2_listens() {
    let mut summary = summary();
    let view = |protocol, connections| ProtocolView {
        protocol,
        connections,
        shares: ShareCounts::default(),
    };
    summary.protocols = vec![view("v1", 2), view("v2", 1)];
    assert!(lines(&summary, &[])[0].ends_with("| 0 blocks | connections V1 2, V2 1"));
    summary.protocols.truncate(1);
    assert!(lines(&summary, &[])[0].ends_with("| 0 blocks"));
}

#[test]
fn a_large_bridge_logs_only_its_fastest_workers() {
    let workers: Vec<_> = (0..TABLE_ROWS + 5)
        .map(|index| worker(&format!("rig{index}"), 1_000.0))
        .collect();
    let lines = lines(&summary(), &workers);
    assert_eq!(lines.len(), TABLE_ROWS + 3);
    assert_eq!(lines.last().unwrap(), "  and 5 more workers");
}

#[test]
fn an_idle_bridge_says_so() {
    let mut summary = summary();
    summary.height = None;
    summary.network_hashrate = None;
    summary.network_difficulty = None;
    summary.hashrate = 0.0;
    summary.workers = 0;
    summary.shares = ShareCounts::default();
    assert_eq!(
        lines(&summary, &[]),
        vec![
            "no work yet | network unknown, difficulty unknown | 0 workers, 0.00H/s | shares 0/0/0/0 | 0 blocks"
        ]
    );
}
