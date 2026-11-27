use super::*;
use crate::stats::{BlockStatus, BridgeInfo, FoundBlock, ListenerInfo, NetworkView, Share, Stats};
use tenrai_mining::stratum::{Protocol, ShareDifficulty};
use tenrai_primitives::Hash384;

const ADDRESS: &str =
    "dtrai1qyqnrfcxm4c225kdqsw9hzkp2qap0cl7lf7hw7z8xw00q9g3qz5cyn7v84zscxu0hwmsupkzfn";

fn stats() -> Stats {
    Stats::new(BridgeInfo {
        network: "development".into(),
        chain_id: "ab".repeat(48),
        listeners: vec![
            ListenerInfo {
                port: 28720,
                tls: false,
                protocol: "v1",
                web: false,
            },
            ListenerInfo {
                port: 28722,
                tls: true,
                protocol: "v2",
                web: false,
            },
        ],
        password: false,
        tag: None,
        start_difficulty: 65_536.0,
        min_difficulty: 1.0,
        max_difficulty: None,
        share_interval: 20,
    })
}

fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|candidate| candidate == line),
        "missing {line}\n{text}"
    );
}

#[test]
fn the_summary_and_workers_read_as_valid_prometheus_text() {
    let stats = stats();
    let login = format!("{ADDRESS}.rig\"1\"");
    stats.opened(Protocol::V2);
    stats.opened(Protocol::V2);
    stats.closed(Protocol::V2);
    stats.connected(
        &login,
        ADDRESS,
        "rig\"1\"",
        "tenrai-miner/0.1.0",
        Protocol::V2,
    );
    stats.difficulty(&login, &ShareDifficulty::from_u64(1_024), false);
    stats.share(
        &login,
        Protocol::V2,
        Share::Valid(ShareDifficulty::from_u64(600)),
    );
    stats.share(&login, Protocol::V1, Share::Stale);
    stats.block(
        &FoundBlock {
            login: login.clone(),
            address: ADDRESS.into(),
            worker: "rig\"1\"".into(),
            id: Hash384([1; 48]),
            height: 550,
        },
        BlockStatus::Accepted,
        None,
    );
    stats.set_network(NetworkView {
        height: Some(551),
        difficulty: Some(212.0),
        hashrate: Some(6_400.0),
    });
    stats.refused();

    let text = render(&stats.summary(2, 0), &stats.workers());
    let samples = tenrai_metrics::validate(&text).unwrap();
    assert!(samples > 20, "{samples}");
    has(&text, "tenrai_bridge_height 551");
    has(&text, "tenrai_bridge_connections{protocol=\"v1\"} 0");
    has(&text, "tenrai_bridge_connections{protocol=\"v2\"} 1");
    has(&text, "tenrai_bridge_refused_total 1");
    has(
        &text,
        "tenrai_bridge_shares_total{protocol=\"v2\",result=\"valid\"} 1",
    );
    has(
        &text,
        "tenrai_bridge_shares_total{protocol=\"v1\",result=\"stale\"} 1",
    );
    has(&text, "tenrai_bridge_blocks_total{result=\"accepted\"} 1");
    has(
        &text,
        &format!("tenrai_bridge_worker_online{{address=\"{ADDRESS}\",worker=\"rig\\\"1\\\"\"}} 1"),
    );
    has(
        &text,
        &format!(
            "tenrai_bridge_worker_shares_total{{address=\"{ADDRESS}\",worker=\"rig\\\"1\\\"\",result=\"stale\"}} 1"
        ),
    );
}

#[test]
fn only_the_fastest_workers_get_series_of_their_own() {
    let stats = stats();
    for index in 0..MAX_WORKER_SERIES + 5 {
        let worker = format!("rig{index}");
        stats.connected(
            &format!("{ADDRESS}.{worker}"),
            ADDRESS,
            &worker,
            "tenrai-miner/0.1.0",
            Protocol::V1,
        );
    }
    let text = render(&stats.summary(0, 0), &stats.workers());
    tenrai_metrics::validate(&text).unwrap();
    let online = text
        .lines()
        .filter(|line| line.starts_with("tenrai_bridge_worker_online{"))
        .count();
    assert_eq!(online, MAX_WORKER_SERIES);
    has(
        &text,
        &format!("tenrai_bridge_workers {}", MAX_WORKER_SERIES + 5),
    );
}
