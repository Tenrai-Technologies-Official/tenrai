use super::super::super::node_auth::{NODE_ID_BYTES, NodeIdentityId};
use super::HistoryCapability;
use crate::{StorageCapability, StorageMode};
use libp2p::{Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const FORMAT_VERSION: u16 = 2;
const MAX_PEERBOOK_BYTES: u64 = 512 * 1024;
pub(super) const MAX_PERSISTED_PEERS: usize = 256;
const MAX_PERSISTED_ADDRESSES: usize = 4;
const MAX_PEER_ID_TEXT_BYTES: usize = 128;
const MAX_MULTIADDR_TEXT_BYTES: usize = 1_024;
const MAX_MULTIADDR_BYTES: usize = 256;
const MAX_PERSISTED_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
pub(super) const MAX_FUTURE_SKEW: Duration = Duration::from_secs(24 * 60 * 60);

static TEMPORARY_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub(in crate::p2p::swarm) struct PersistedPeer {
    pub(in crate::p2p::swarm) peer_id: PeerId,
    pub(in crate::p2p::swarm) node_identity: Option<NodeIdentityId>,
    pub(in crate::p2p::swarm) addresses: Vec<Multiaddr>,
    pub(in crate::p2p::swarm) authenticated_at: u64,
    pub(in crate::p2p::swarm) history: Option<HistoryCapability>,
}

pub(in crate::p2p::swarm) struct PeerBookSnapshot {
    path: PathBuf,
    chain_id: String,
    peers: Vec<PersistedPeer>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PeerBookDocument {
    version: u16,
    chain_id: String,
    peers: Vec<PeerDocument>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PeerDocument {
    peer_id: String,
    #[serde(default)]
    node_identity: Option<String>,
    addresses: Vec<String>,
    authenticated_at: u64,
    #[serde(default)]
    history: Option<HistoryCapabilityDocument>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HistoryCapabilityDocument {
    height: u64,
    history_floor: u64,
    mode: StorageMode,
    prune_days: Option<u16>,
    archive_capable: bool,
    observed_at: u64,
}

impl PeerBookSnapshot {
    pub(in crate::p2p::swarm) fn new(
        path: PathBuf,
        chain_id: String,
        peers: Vec<PersistedPeer>,
    ) -> Self {
        Self {
            path,
            chain_id,
            peers,
        }
    }

    pub(in crate::p2p::swarm) fn write(self) -> io::Result<()> {
        let document = PeerBookDocument {
            version: FORMAT_VERSION,
            chain_id: self.chain_id,
            peers: self
                .peers
                .into_iter()
                .take(MAX_PERSISTED_PEERS)
                .map(|peer| PeerDocument {
                    peer_id: peer.peer_id.to_string(),
                    node_identity: peer
                        .node_identity
                        .map(|identity| hex::encode(identity.as_bytes())),
                    addresses: peer
                        .addresses
                        .into_iter()
                        .take(MAX_PERSISTED_ADDRESSES)
                        .map(|address| address.to_string())
                        .collect(),
                    authenticated_at: peer.authenticated_at,
                    history: peer.history.map(|history| HistoryCapabilityDocument {
                        height: history.height,
                        history_floor: history.history_floor,
                        mode: history.storage.mode,
                        prune_days: history.storage.prune_days,
                        archive_capable: history.storage.archive_capable,
                        observed_at: history.observed_at,
                    }),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&document)
            .map_err(|error| invalid_data(format!("could not encode peerbook: {error}")))?;
        if bytes.len() as u64 > MAX_PEERBOOK_BYTES {
            return Err(invalid_data(
                "peerbook serialization exceeded its size limit",
            ));
        }
        atomic_write(&self.path, &bytes)
    }
}

pub(in crate::p2p::swarm) fn load(path: &Path, chain_id: &str) -> io::Result<Vec<PersistedPeer>> {
    let bytes = read_bounded(path)?;
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let document: PeerBookDocument = serde_json::from_slice(&bytes)
        .map_err(|error| invalid_data(format!("peerbook is malformed: {error}")))?;
    if document.version != FORMAT_VERSION {
        return Err(invalid_data("peerbook format version is unsupported"));
    }
    if document.chain_id != chain_id {
        return Err(invalid_data("peerbook belongs to another chain"));
    }
    if document.peers.len() > MAX_PERSISTED_PEERS {
        return Err(invalid_data("peerbook contains too many peers"));
    }

    let now = unix_seconds();
    let mut peer_ids = BTreeSet::new();
    let mut peers = Vec::with_capacity(document.peers.len());
    for peer in document.peers {
        let Some(peer) = parse_peer(peer, now)? else {
            continue;
        };
        if !peer_ids.insert(peer.peer_id) {
            return Err(invalid_data("peerbook contains a duplicate peer"));
        }
        peers.push(peer);
    }
    Ok(peers)
}

pub(super) fn unix_seconds() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

fn parse_peer(peer: PeerDocument, now: Option<u64>) -> io::Result<Option<PersistedPeer>> {
    if peer.peer_id.is_empty() || peer.peer_id.len() > MAX_PEER_ID_TEXT_BYTES {
        return Err(invalid_data("peerbook contains an invalid peer identity"));
    }
    if peer.addresses.is_empty() || peer.addresses.len() > MAX_PERSISTED_ADDRESSES {
        return Err(invalid_data("peerbook contains an invalid address set"));
    }
    if let Some(now) = now {
        if peer.authenticated_at > now.saturating_add(MAX_FUTURE_SKEW.as_secs()) {
            return Err(invalid_data(
                "peerbook has a future authentication timestamp",
            ));
        }
        if now.saturating_sub(peer.authenticated_at) > MAX_PERSISTED_AGE.as_secs() {
            return Ok(None);
        }
    }
    let history = match peer.history {
        Some(history) => {
            let Some(history) = HistoryCapability::new(
                history.height,
                history.history_floor,
                StorageCapability {
                    mode: history.mode,
                    prune_days: history.prune_days,
                    archive_capable: history.archive_capable,
                },
                history.observed_at,
            ) else {
                return Err(invalid_data(
                    "peerbook contains an invalid history capability",
                ));
            };
            if !history.is_fresh_at(now) {
                None
            } else {
                Some(history)
            }
        }
        None => None,
    };
    let peer_id = peer
        .peer_id
        .parse()
        .map_err(|_| invalid_data("peerbook contains a malformed peer identity"))?;
    let node_identity = peer
        .node_identity
        .as_deref()
        .map(parse_node_identity)
        .transpose()?;
    let mut addresses = Vec::with_capacity(peer.addresses.len());
    for text in peer.addresses {
        if text.is_empty() || text.len() > MAX_MULTIADDR_TEXT_BYTES {
            return Err(invalid_data("peerbook contains an oversized address"));
        }
        let address = text
            .parse::<Multiaddr>()
            .map_err(|_| invalid_data("peerbook contains a malformed address"))?;
        if address.len() > MAX_MULTIADDR_BYTES || addresses.contains(&address) {
            return Err(invalid_data("peerbook contains an invalid address"));
        }
        addresses.push(address);
    }
    Ok(Some(PersistedPeer {
        peer_id,
        node_identity,
        addresses,
        authenticated_at: peer.authenticated_at,
        history,
    }))
}

fn parse_node_identity(value: &str) -> io::Result<NodeIdentityId> {
    if value.len() != NODE_ID_BYTES * 2 {
        return Err(invalid_data("peerbook contains a malformed node identity"));
    }
    let bytes = hex::decode(value)
        .map_err(|_| invalid_data("peerbook contains a malformed node identity"))?;
    let bytes = bytes
        .try_into()
        .map_err(|_| invalid_data("peerbook contains a malformed node identity"))?;
    Ok(NodeIdentityId::from_bytes(bytes))
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file() {
        return Err(invalid_data("peerbook is not a regular file"));
    }
    if metadata.len() == 0 || metadata.len() > MAX_PEERBOOK_BYTES {
        return Err(invalid_data("peerbook has an invalid size"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?
        .take(MAX_PEERBOOK_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PEERBOOK_BYTES {
        return Err(invalid_data(
            "peerbook exceeded its size limit while reading",
        ));
    }
    Ok(bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_data("peerbook path has no parent directory"))?;
    fs::create_dir_all(parent)?;
    ensure_regular_destination(path)?;

    for _ in 0..16 {
        let temporary = temporary_path(path)?;
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let write_result = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            ensure_regular_destination(path)?;
            fs::rename(&temporary, path)
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return write_result;
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a peerbook temporary file",
    ))
}

fn ensure_regular_destination(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(invalid_data("peerbook destination is not a regular file"));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(())
}

fn temporary_path(path: &Path) -> io::Result<PathBuf> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_data("peerbook path has no parent directory"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| invalid_data("peerbook path has no valid filename"))?;
    let sequence = TEMPORARY_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence)))
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
#[path = "tests/persistence.rs"]
mod tests;
