//! Measure REST reads during snapshot serving and load. `TENRAI_SCALE_API` sets the
//! request rate. Start after the address index catches up to the head.

use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tenrai_client_api::{AddressBatchRequest, ApiVersion, CutTransactions, NodeInfo};
use tenrai_primitives::{Address, SpendLock};

const READERS: usize = 6;
const DEFAULT_PORT: u16 = 39_811;
/// Addresses one batch asks for, as a wallet with many addresses does.
const BATCH: usize = 20;
/// Cuts below the start whose transactions are looked up as old ones.
const OLD_CUTS: u64 = 32;
const LOOK: Duration = Duration::from_secs(5);

/// What a reader asks, and how often among the others.
const KINDS: [(&str, u32); 12] = [
    ("balance of a payer", 2),
    ("balance of a recipient", 3),
    ("balance of a miner", 1),
    ("outputs of a recipient", 1),
    ("outputs of a miner", 1),
    ("history of a recipient", 1),
    ("balances of 20 addresses", 1),
    ("recent transaction", 2),
    ("old transaction", 1),
    ("recent cut", 1),
    ("old cut", 1),
    ("transactions of a cut", 1),
];

pub(super) struct ApiReads {
    stop: Arc<AtomicBool>,
    stop_api: Option<tokio::sync::oneshot::Sender<()>>,
    api: Option<std::thread::JoinHandle<()>>,
    watch: Option<std::thread::JoinHandle<Measured>>,
    started: Instant,
}

#[derive(Default)]
struct Measured {
    /// Seconds from the API's start until the index reached the head.
    indexed_after: Option<f64>,
    /// How far the index trailed the head, each look while the readers ran.
    lags: Vec<u64>,
    samples: Vec<(usize, f64, u16)>,
}

/// The pieces a reader picks from.
struct Plan {
    payers: Vec<String>,
    recipients: Vec<String>,
    miners: Vec<String>,
    recent: Vec<String>,
    old: Vec<String>,
    start: u64,
    head: Arc<AtomicU64>,
}

/// Starts the API beside the serve when TENRAI_SCALE_API asks for it.
pub(super) fn start(dir: &Path, host: &NodeHost) -> Option<ApiReads> {
    let rate: f64 = std::env::var("TENRAI_SCALE_API").ok()?.parse().unwrap();
    let port =
        std::env::var("TENRAI_SCALE_API_PORT").map_or(DEFAULT_PORT, |port| port.parse().unwrap());
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let started = Instant::now();
    let (stop_api, stopped) = tokio::sync::oneshot::channel();
    let node = host.clone();
    let limits = crate::chain::api_limits::RpcLimits::default();
    let api = std::thread::Builder::new()
        .name("tenrai-api".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(limits.worker_threads)
                .max_blocking_threads(limits.blocking_threads)
                .thread_name("tenrai-api")
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind(address).await.unwrap();
                crate::api::serve_public_until(node, listener, stopped)
                    .await
                    .unwrap();
            });
            runtime.shutdown_timeout(Duration::from_secs(30));
        })
        .unwrap();
    let network = host.rules().unwrap().network().address_network();
    let start = host.head().unwrap().height();
    let stop = Arc::new(AtomicBool::new(false));
    let (dir, watching) = (dir.to_path_buf(), Arc::clone(&stop));
    let watch =
        std::thread::spawn(move || watch(&dir, address, network, start, rate, &watching, started));
    Some(ApiReads {
        stop,
        stop_api: Some(stop_api),
        api: Some(api),
        watch: Some(watch),
        started,
    })
}

impl ApiReads {
    /// Stops the readers and the API, and reports what they measured.
    pub(super) fn finish(mut self, dir: &Path) {
        self.stop.store(true, Ordering::Release);
        let measured = self.watch.take().unwrap().join().unwrap();
        if let Some(stop) = self.stop_api.take() {
            let _ = stop.send(());
        }
        self.api.take().unwrap().join().unwrap();
        let mut lines = vec![match measured.indexed_after {
            Some(seconds) => {
                format!("address index at the head {seconds:.1} s after the API started")
            }
            None => "the address index never reached the head".to_owned(),
        }];
        if !measured.lags.is_empty() {
            let mut lags = measured.lags.clone();
            lags.sort_unstable();
            lines.push(format!(
                "index behind the head while read: median {} cuts, most {}",
                lags[lags.len() / 2],
                lags[lags.len() - 1]
            ));
        }
        for (kind, (name, _)) in KINDS.iter().enumerate() {
            let mut millis: Vec<f64> = measured
                .samples
                .iter()
                .filter(|(of, _, _)| *of == kind)
                .map(|(_, millis, _)| *millis)
                .collect();
            if millis.is_empty() {
                continue;
            }
            millis.sort_by(f64::total_cmp);
            let pick = |share: f64| millis[((millis.len() - 1) as f64 * share).round() as usize];
            let mut statuses = BTreeMap::new();
            for (_, _, status) in measured.samples.iter().filter(|(of, _, _)| *of == kind) {
                if *status != 200 {
                    *statuses.entry(*status).or_insert(0_u64) += 1;
                }
            }
            lines.push(format!(
                "{name}: {} asked, p50 {:.1} p95 {:.1} p99 {:.1} max {:.1} ms{}",
                millis.len(),
                pick(0.5),
                pick(0.95),
                pick(0.99),
                millis[millis.len() - 1],
                if statuses.is_empty() {
                    String::new()
                } else {
                    format!(", answered otherwise: {statuses:?}")
                }
            ));
        }
        report(dir, "api", self.started, &lines);
    }
}

/// Waits for the API and the index, then lets the readers ask until the serve stops them.
fn watch(
    dir: &Path,
    address: SocketAddr,
    network: tenrai_primitives::AddressNetwork,
    start: u64,
    rate: f64,
    stop: &Arc<AtomicBool>,
    started: Instant,
) -> Measured {
    let mut measured = Measured::default();
    let mut client = Client::new(address);
    let head = Arc::new(AtomicU64::new(start));
    while !stop.load(Ordering::Acquire) {
        if let Some(info) = client.node_info() {
            head.store(info.finalized.height, Ordering::Release);
            if info
                .address_index_height
                .is_some_and(|indexed| indexed + 2 >= info.finalized.height)
            {
                measured.indexed_after = Some(started.elapsed().as_secs_f64());
                break;
            }
        }
        std::thread::sleep(LOOK);
    }
    if measured.indexed_after.is_none() {
        return measured;
    }
    let plan = Arc::new(plan(dir, &mut client, network, start, Arc::clone(&head)));
    let samples = Arc::new(Mutex::new(Vec::new()));
    let readers: Vec<_> = (0..READERS)
        .map(|reader| {
            let (plan, samples, stop) = (Arc::clone(&plan), Arc::clone(&samples), Arc::clone(stop));
            let gap = Duration::from_secs_f64(READERS as f64 / rate);
            std::thread::spawn(move || read(&plan, address, reader as u64, gap, &stop, &samples))
        })
        .collect();
    while !stop.load(Ordering::Acquire) {
        if let Some(info) = client.node_info() {
            head.store(info.finalized.height, Ordering::Release);
            if let Some(indexed) = info.address_index_height {
                measured
                    .lags
                    .push(info.finalized.height.saturating_sub(indexed));
            }
        }
        std::thread::sleep(LOOK);
    }
    for reader in readers {
        reader.join().unwrap();
    }
    measured.samples = std::mem::take(&mut *samples.lock().unwrap());
    measured
}

/// The addresses of `expected.txt` (the payers' coins and the outputs paid last), the miners'
/// reward addresses, and transactions of recent and of old cuts.
fn plan(
    dir: &Path,
    client: &mut Client,
    network: tenrai_primitives::AddressNetwork,
    start: u64,
    head: Arc<AtomicU64>,
) -> Plan {
    let text_of = |lock: &[u8]| {
        let bytes: [u8; tenrai_primitives::SPEND_LOCK_BYTES] = lock.try_into().unwrap();
        Address::new(SpendLock::from_bytes(bytes).unwrap()).to_text(network)
    };
    let fixture = fixture();
    let payers: std::collections::BTreeSet<String> = fixture
        .spenders
        .iter()
        .take(SPENDERS)
        .map(|spender| Address::new(lock_of(spender)).to_text(network))
        .collect();
    let (mut recipients, mut recent) = (Vec::new(), Vec::new());
    let text = std::fs::read_to_string(dir.join(EXPECTED)).unwrap();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.first() != Some(&"holds") {
            continue;
        }
        recent.push(fields[1].to_owned());
        let address = text_of(&hex::decode(fields[4]).unwrap());
        if !payers.contains(&address) {
            recipients.push(address);
        }
    }
    let miners = (0..super::super::MINERS)
        .map(|miner| Address::new(SpendLock::key_mldsa65([miner; 40]).unwrap()).to_text(network))
        .collect();
    let mut old = Vec::new();
    for step in 1..=OLD_CUTS {
        let height = start * step / (OLD_CUTS + 1);
        if let Some((200, body)) =
            client.call("GET", &format!("/v1/cuts/{height}/transactions"), "")
            && let Ok(cut) = serde_json::from_slice::<CutTransactions>(&body)
        {
            old.extend(
                cut.transactions
                    .iter()
                    .take(4)
                    .map(|view| view.transaction_id.to_string()),
            );
        }
    }
    Plan {
        payers: payers.into_iter().collect(),
        recipients,
        miners,
        recent,
        old,
        start,
        head,
    }
}

/// One reader: a request of a kind picked by its weight, at its share of the rate.
fn read(
    plan: &Plan,
    address: SocketAddr,
    reader: u64,
    gap: Duration,
    stop: &AtomicBool,
    samples: &Mutex<Vec<(usize, f64, u16)>>,
) {
    let mut client = Client::new(address);
    let mut random = 0x9e37_79b9_7f4a_7c15_u64 ^ (reader + 1).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mut next = move |below: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random % below.max(1) as u64) as usize
    };
    let total: u32 = KINDS.iter().map(|(_, weight)| weight).sum();
    let mut mine = Vec::new();
    while !stop.load(Ordering::Acquire) {
        let began = Instant::now();
        let mut pick = next(total as usize) as u32;
        let kind = KINDS
            .iter()
            .position(|(_, weight)| {
                let hit = pick < *weight;
                pick = pick.saturating_sub(*weight);
                hit
            })
            .unwrap();
        let head = plan.head.load(Ordering::Acquire);
        let lists = [
            &plan.payers,
            &plan.recipients,
            &plan.miners,
            &plan.recipients,
            &plan.miners,
            &plan.recipients,
            &plan.recipients,
            &plan.recent,
            &plan.old,
        ];
        if lists.get(kind).is_some_and(|list| list.is_empty()) {
            continue;
        }
        let one =
            |list: &[String], next: &mut dyn FnMut(usize) -> usize| list[next(list.len())].clone();
        let (method, path, body) = match kind {
            0 => (
                "GET",
                format!("/v1/address/{}/balance", one(&plan.payers, &mut next)),
                String::new(),
            ),
            1 => (
                "GET",
                format!("/v1/address/{}/balance", one(&plan.recipients, &mut next)),
                String::new(),
            ),
            2 => (
                "GET",
                format!("/v1/address/{}/balance", one(&plan.miners, &mut next)),
                String::new(),
            ),
            3 => (
                "GET",
                format!("/v1/address/{}/utxos", one(&plan.recipients, &mut next)),
                String::new(),
            ),
            4 => (
                "GET",
                format!("/v1/address/{}/utxos", one(&plan.miners, &mut next)),
                String::new(),
            ),
            5 => (
                "GET",
                format!("/v1/address/{}/history", one(&plan.recipients, &mut next)),
                String::new(),
            ),
            6 => {
                let addresses = (0..BATCH)
                    .map(|_| one(&plan.recipients, &mut next))
                    .collect();
                let request = AddressBatchRequest {
                    api_version: ApiVersion::V1,
                    addresses,
                };
                (
                    "POST",
                    "/v1/address/balances".to_owned(),
                    serde_json::to_string(&request).unwrap(),
                )
            }
            7 => (
                "GET",
                format!("/v1/transactions/{}", one(&plan.recent, &mut next)),
                String::new(),
            ),
            8 => (
                "GET",
                format!("/v1/transactions/{}", one(&plan.old, &mut next)),
                String::new(),
            ),
            9 => (
                "GET",
                format!("/v1/cuts/{}", head.saturating_sub(next(8) as u64)),
                String::new(),
            ),
            10 => (
                "GET",
                format!("/v1/cuts/{}", 1 + next(plan.start as usize) as u64),
                String::new(),
            ),
            _ => (
                "GET",
                format!("/v1/cuts/{}/transactions", 1 + next(head as usize) as u64),
                String::new(),
            ),
        };
        let asked = Instant::now();
        let status = client
            .call(method, &path, &body)
            .map_or(0, |(status, _)| status);
        mine.push((kind, asked.elapsed().as_secs_f64() * 1000.0, status));
        if let Some(rest) = gap.checked_sub(began.elapsed()) {
            std::thread::sleep(rest);
        }
    }
    samples.lock().unwrap().extend(mine);
}

/// HTTP/1.1 on one kept connection, as a wallet's or an explorer's client holds it.
struct Client {
    address: SocketAddr,
    connection: Option<BufReader<TcpStream>>,
}

impl Client {
    fn new(address: SocketAddr) -> Self {
        Self {
            address,
            connection: None,
        }
    }

    fn node_info(&mut self) -> Option<NodeInfo> {
        match self.call("GET", "/v1/node/info", "")? {
            (200, body) => serde_json::from_slice(&body).ok(),
            _ => None,
        }
    }

    /// The status and body of one request; `None` when the connection failed twice.
    fn call(&mut self, method: &str, path: &str, body: &str) -> Option<(u16, Vec<u8>)> {
        for _ in 0..2 {
            match self.try_call(method, path, body) {
                Ok(answer) => return Some(answer),
                Err(_) => self.connection = None,
            }
        }
        None
    }

    fn try_call(
        &mut self,
        method: &str,
        path: &str,
        body: &str,
    ) -> std::io::Result<(u16, Vec<u8>)> {
        if self.connection.is_none() {
            let stream = TcpStream::connect_timeout(&self.address, Duration::from_secs(5))?;
            stream.set_read_timeout(Some(Duration::from_secs(60)))?;
            stream.set_nodelay(true)?;
            self.connection = Some(BufReader::new(stream));
        }
        let connection = self.connection.as_mut().unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        connection.get_mut().write_all(request.as_bytes())?;
        let mut line = String::new();
        connection.read_line(&mut line)?;
        let status: u16 = line
            .split(' ')
            .nth(1)
            .and_then(|status| status.parse().ok())
            .ok_or_else(|| std::io::Error::other("no status line"))?;
        let (mut length, mut chunked, mut close) = (None, false, false);
        loop {
            line.clear();
            connection.read_line(&mut line)?;
            let header = line.trim_end();
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(':').unwrap_or((header, ""));
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.parse().ok(),
                "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
                "connection" => close = value.eq_ignore_ascii_case("close"),
                _ => {}
            }
        }
        let mut answer = Vec::new();
        if chunked {
            loop {
                line.clear();
                connection.read_line(&mut line)?;
                let size = usize::from_str_radix(line.trim(), 16).map_err(std::io::Error::other)?;
                let mut chunk = vec![0; size + 2];
                connection.read_exact(&mut chunk)?;
                if size == 0 {
                    break;
                }
                answer.extend_from_slice(&chunk[..size]);
            }
        } else if let Some(length) = length {
            answer.resize(length, 0);
            connection.read_exact(&mut answer)?;
        }
        if close {
            self.connection = None;
        }
        Ok((status, answer))
    }
}
