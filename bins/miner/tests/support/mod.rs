use serde_json::Value;
use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tenrai_node::EngineLock;
use tenrai_node::{
    CutEngine, NodeHost, ResponseSigner, RpcLimits, TraiDagChainStore, TraiDagManifest,
    development_seats, load_or_create_mldsa_identity, run_development_validator,
    serve_traidag_http_with_mining_control,
};

pub const ADDRESS: &str =
    "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";
const MANIFEST: &[u8] = include_bytes!("../../../../config/development.traidag.json");
const BLOCK_DEADLINE: Duration = Duration::from_secs(120);
const MINER_DEADLINE: Duration = Duration::from_secs(180);

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct Node {
    pub url: String,
    pub mining_url: String,
    http: reqwest::Client,
    dir: PathBuf,
}

pub fn scratch(label: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let index = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("tenrai-e2e-{label}-{stamp}-{index}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn free_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

impl Node {
    pub async fn start(label: &str) -> Self {
        let dir = scratch(label);
        let manifest = TraiDagManifest::from_json(MANIFEST).unwrap();
        let chain = TraiDagChainStore::open(dir.join("chain"), &manifest).unwrap();
        let seats = development_seats(&chain).unwrap();
        let node = NodeHost::new(Arc::new(EngineLock::new(
            CutEngine::new(chain, seats).unwrap(),
        )));
        let signer = Arc::new(ResponseSigner::new(
            load_or_create_mldsa_identity(&dir).unwrap(),
        ));
        let address = free_address();
        let mining_address = free_address();
        tokio::spawn(run_development_validator(node.clone()));
        tokio::spawn(serve_traidag_http_with_mining_control(
            node,
            address,
            mining_address,
            signer,
            RpcLimits::default(),
        ));
        let started = Self {
            url: format!("http://{address}"),
            mining_url: format!("http://{mining_address}"),
            http: tenrai_transport::http_client_builder()
                .unwrap()
                .build()
                .unwrap(),
            dir,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while started.get("/health").await.is_none() {
            assert!(Instant::now() < deadline, "the node never answered");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        started
    }

    pub async fn get(&self, path: &str) -> Option<Value> {
        let response = self
            .http
            .get(format!("{}{path}", self.url))
            .send()
            .await
            .ok()?;
        let text = response.error_for_status().ok()?.text().await.ok()?;
        Some(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    pub async fn registered_block(&self, address: &str, tag: &str) -> Value {
        let deadline = Instant::now() + BLOCK_DEADLINE;
        loop {
            assert!(Instant::now() < deadline, "no registered block for {tag}");
            let recent = self.get("/v1/blocks/recent?limit=100").await;
            let blocks = recent
                .as_ref()
                .and_then(|recent| recent["blocks"].as_array())
                .cloned()
                .unwrap_or_default();
            for block in blocks {
                if block["reward_address"] != address || block["miner_tag"] != tag {
                    continue;
                }
                let id = block["block_id"].as_str().unwrap();
                if let Some(view) = self.get(&format!("/v1/blocks/{id}")).await
                    && view["state"] != "pooled"
                {
                    return view;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub async fn mine(args: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tenrai-miner"));
    command
        .args(args)
        .args(["--once", "--no-color", "--no-api", "--report-interval", "5"])
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command.spawn().unwrap();
    let id = child.id();
    let waited = tokio::time::timeout(
        MINER_DEADLINE,
        tokio::task::spawn_blocking(move || child.wait_with_output()),
    )
    .await;
    let output: Output = match waited {
        Ok(output) => output.unwrap().unwrap(),
        Err(_) => {
            kill(id);
            panic!("the miner did not finish within {MINER_DEADLINE:?}");
        }
    };
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the miner failed:\n{log}");
    log
}

pub fn gpu_apis() -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_tenrai-miner"))
        .args(["--list-devices", "--no-color"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with("GPU"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn kill(pid: u32) {
    let _ = if cfg!(windows) {
        Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output()
    } else {
        Command::new("kill").args(["-9", &pid.to_string()]).output()
    };
}
