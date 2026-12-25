use super::*;
use crate::cli::ChainArgs;
use crate::paths::Chain;
use std::time::Duration;
use tenrai_node::{CutEngine, EngineLock, StorageConfig, TraiDagNetwork, development_seats};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn scrape(address: SocketAddr) -> String {
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    body.to_owned()
}

#[tokio::test]
async fn a_development_node_serves_metrics_that_follow_its_cuts() {
    let directory = std::env::temp_dir().join(format!(
        "tenraid-metrics-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let chain = Chain::locate(&ChainArgs {
        network: Some(TraiDagNetwork::Development),
        manifest: None,
        data_dir: Some(directory.clone()),
    })
    .unwrap();
    let store = chain.open(StorageConfig::default()).unwrap();
    let seats = development_seats(&store).unwrap();
    let engine: SharedCutEngine = Arc::new(EngineLock::new(
        CutEngine::new(store.clone(), seats).unwrap(),
    ));
    let node = NodeHost::new(Arc::clone(&engine));
    let address = serve(
        "127.0.0.1:0".parse().unwrap(),
        node.clone(),
        Arc::clone(&engine),
        store,
        "development",
    )
    .await
    .unwrap();

    for _ in 0..3 {
        let producer = node.clone();
        tokio::task::spawn_blocking(move || producer.produce().unwrap())
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let text = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let text = scrape(address).await;
            if text.contains("tenrai_node_rocksdb_block_cache_capacity_bytes ") {
                break text;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("memory sampler did not publish");
    let samples = tenrai_metrics::validate(&text).unwrap();
    assert!(samples > 40, "{samples}");
    for line in [
        concat!(
            "tenrai_node_info{version=\"",
            env!("CARGO_PKG_VERSION"),
            "\",network=\"development\"} 1"
        ),
        "tenrai_node_finalized_height 3",
        "tenrai_node_cuts_total 3",
        "tenrai_node_cut_step_seconds_count{step=\"build\"} 3",
        "tenrai_node_cut_step_seconds_count{step=\"install\"} 3",
        "tenrai_node_cut_step_seconds_count{step=\"replay\"} 0",
        "tenrai_node_proposal_graces_total{end=\"given\"} 0",
        "tenrai_node_proposal_graces_total{end=\"in_vain\"} 0",
        "tenrai_node_submissions_total{kind=\"block\",result=\"accepted\"} 0",
        "tenrai_node_mempool_transactions 0",
    ] {
        assert!(
            text.lines().any(|candidate| candidate == line),
            "missing {line}\n{text}"
        );
    }
    let duration = text
        .lines()
        .find(|line| line.starts_with("tenrai_node_memory_sample_duration_seconds "))
        .unwrap();
    assert!(scrape(address).await.lines().any(|line| line == duration));
    for metric in [
        "tenrai_node_rocksdb_memtable_bytes",
        "tenrai_node_rocksdb_unflushed_memtable_bytes",
        "tenrai_node_rocksdb_active_memtable_bytes",
        "tenrai_node_rocksdb_table_reader_bytes",
        "tenrai_node_rocksdb_immutable_memtables",
    ] {
        let column = format!("{metric}{{column_family=\"");
        let samples = text
            .lines()
            .filter(|line| line.starts_with(&column))
            .count();
        assert!(samples >= 50, "{metric} has {samples} column families");
    }
}
