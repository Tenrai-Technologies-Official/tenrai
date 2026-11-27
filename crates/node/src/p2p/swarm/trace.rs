use libp2p::PeerId;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const MAX_EVENTS_PER_NODE: usize = 4_096;
const PAUSE_CONTEXT: usize = 10;
const HEARTBEAT: &str = "Tick";
const MAX_VERDICTS: usize = 64;
const ROUTINE: [&str; 9] = [
    "Tick",
    "WorkValidated",
    "WorkResponse",
    "GetWorkSent",
    "CutApplied",
    "CutsReceived",
    "SyncRequestSent",
    "ServeWork",
    "ServeDone",
];

#[derive(Clone)]
struct Entry {
    at: f64,
    peer: Option<PeerId>,
    event: String,
    state: String,
}

#[derive(Default)]
struct Node {
    entries: Vec<Entry>,
    progress: Vec<Entry>,
    verdicts: Vec<Entry>,
    last_progress: Option<f64>,
    widest: f64,
    pause: Vec<Entry>,
}

struct Log {
    started: Instant,
    nodes: HashMap<PeerId, Node>,
}

fn log() -> &'static Mutex<Log> {
    static LOG: OnceLock<Mutex<Log>> = OnceLock::new();
    LOG.get_or_init(|| {
        Mutex::new(Log {
            started: Instant::now(),
            nodes: HashMap::new(),
        })
    })
}

pub(crate) fn reset() {
    if let Ok(mut log) = log().lock() {
        log.started = Instant::now();
        log.nodes.clear();
    }
}

pub(crate) fn record(local: PeerId, peer: Option<PeerId>, event: &str, state: String) {
    let Ok(mut log) = log().lock() else {
        return;
    };
    let at = log.started.elapsed().as_secs_f64();
    let node = log.nodes.entry(local).or_default();
    let entry = Entry {
        at,
        peer,
        event: event.to_string(),
        state,
    };
    if event != HEARTBEAT {
        if at - node.last_progress.unwrap_or(at) > node.widest {
            node.widest = at - node.last_progress.unwrap_or(at);
            node.pause = node
                .progress
                .iter()
                .rev()
                .take(PAUSE_CONTEXT)
                .rev()
                .cloned()
                .chain(std::iter::once(entry.clone()))
                .collect();
        }
        node.last_progress = Some(at);
        if node.progress.len() == PAUSE_CONTEXT {
            node.progress.remove(0);
        }
        node.progress.push(entry.clone());
    }
    if !ROUTINE.contains(&event) && node.verdicts.len() < MAX_VERDICTS {
        node.verdicts.push(entry.clone());
    }
    if node.entries.len() == MAX_EVENTS_PER_NODE {
        node.entries.remove(0);
    }
    node.entries.push(entry);
}

#[cfg(test)]
pub(crate) fn tail(local: PeerId, count: usize) -> Vec<String> {
    with(local, |node| {
        node.entries[node.entries.len().saturating_sub(count)..].to_vec()
    })
}

pub(crate) fn verdicts(local: PeerId) -> Vec<String> {
    with(local, |node| node.verdicts.clone())
}

pub(crate) fn longest_pause(local: PeerId) -> Vec<String> {
    with(local, |node| node.pause.clone())
}

fn with(local: PeerId, pick: impl Fn(&Node) -> Vec<Entry>) -> Vec<String> {
    let Ok(log) = log().lock() else {
        return Vec::new();
    };
    let Some(node) = log.nodes.get(&local) else {
        return Vec::new();
    };
    pick(node)
        .iter()
        .map(|entry| {
            let peer = entry
                .peer
                .map(|peer| format!(" {}", &peer.to_base58()[..8]))
                .unwrap_or_default();
            format!(
                "{:>7.3}{peer} {:<24} {}",
                entry.at, entry.event, entry.state
            )
        })
        .collect()
}
