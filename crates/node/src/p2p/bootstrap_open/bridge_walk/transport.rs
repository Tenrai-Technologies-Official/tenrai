use super::patience::Cooldowns;
use super::*;
use crate::p2p::bootstrap_sync::{BootstrapTransport, BootstrapTransportError};
use crate::p2p::bootstrap_wire::{BootstrapRequest, BootstrapResponse};
use futures_util::future::BoxFuture;
use libp2p::PeerId;
use std::{collections::BTreeMap, sync::Mutex, time::Instant};

/// One bounded set of authenticated pinned transports for a single recovery session.
/// Package downloads still select at most eight peers and one candidate at a time.
pub(super) struct PinnedBootstrapTransport {
    clients: Vec<BootstrapClient>,
    routes: BTreeMap<PeerId, usize>,
    tasks: Vec<OwnedClientTask>,
    cooldowns: Mutex<Cooldowns>,
    // Covers bounded raw/decoded replies and connection/command overhead through task teardown.
    _memory: Option<std::sync::Arc<tenrai_traidag_storage::BootstrapMetadataReservation>>,
}

impl PinnedBootstrapTransport {
    pub(super) fn spawn(store: &RecoveryStore<'_>, peers: &[SwarmPeer]) -> io::Result<Self> {
        if peers.is_empty() || peers.len() > MAX_PINNED_SNAPSHOT_PEERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid pinned bootstrap peer count",
            ));
        }
        let host_key = identity::load_or_create_host_key(store.data_dir)?;
        let memory = tenrai_traidag_storage::BootstrapMetadataReservation::try_reserve(
            transport_memory_bytes(peers.len())?,
        )
        .map_err(io::Error::other)?;
        let mut pool = Self {
            clients: Vec::new(),
            routes: BTreeMap::new(),
            tasks: Vec::new(),
            cooldowns: Mutex::default(),
            _memory: Some(std::sync::Arc::new(memory)),
        };
        let mut identities = HashSet::new();
        for (index, peer) in peers.iter().enumerate() {
            if pool
                .routes
                .insert(peer.peer_id, index / MAX_BOOTSTRAP_PEERS)
                .is_some()
                || !identities.insert(peer.node_identity)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "duplicate pinned bootstrap peer identity",
                ));
            }
        }
        for peers in peers.chunks(MAX_BOOTSTRAP_PEERS) {
            let (client, task) = BootstrapClient::spawn_owned(
                store.genesis.descriptor().chain_id(),
                host_key.clone(),
                load_or_create_mldsa_identity(store.data_dir)?,
                peers.to_vec(),
                std::sync::Arc::clone(
                    pool._memory
                        .as_ref()
                        .expect("pool admission exists before transport spawn"),
                ),
            )?;
            pool.clients.push(client);
            pool.tasks.push(OwnedClientTask(task));
        }
        Ok(pool)
    }

    pub(super) async fn close(&mut self) {
        self.clients.clear();
        for mut task in self.tasks.drain(..) {
            if tokio::time::timeout(Duration::from_secs(2), &mut task.0)
                .await
                .is_err()
            {
                task.0.abort();
                let _ = (&mut task.0).await;
            }
        }
    }
}

fn transport_memory_bytes(peers: usize) -> io::Result<u64> {
    let overflow =
        || io::Error::other(tenrai_traidag_storage::BootstrapMetadataAdmissionError::Overflow);
    u64::try_from(crate::p2p::bootstrap_wire::MAX_BOOTSTRAP_RESPONSE_BYTES)
        .map_err(|_| overflow())?
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(1 << 20))
        .and_then(|bytes| bytes.checked_mul(peers as u64))
        .and_then(|bytes| bytes.checked_add(8 << 20))
        .ok_or_else(overflow)
}

struct OwnedClientTask(tokio::task::JoinHandle<()>);

impl Drop for OwnedClientTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl BootstrapTransport for PinnedBootstrapTransport {
    fn request<'a>(
        &'a self,
        peer: PeerId,
        request: BootstrapRequest,
    ) -> BoxFuture<'a, Result<BootstrapResponse, BootstrapTransportError>> {
        if self
            .cooldowns
            .lock()
            .map_or(true, |cooldowns| cooldowns.waiting(&peer, Instant::now()))
        {
            return Box::pin(async { Err(BootstrapTransportError::Unavailable) });
        }
        match self
            .routes
            .get(&peer)
            .and_then(|index| self.clients.get(*index))
        {
            Some(client) => Box::pin(async move {
                let result = client.request(peer, request).await;
                if let Ok(mut cooldowns) = self.cooldowns.lock() {
                    cooldowns.note(peer, &result, Instant::now());
                }
                result
            }),
            None => Box::pin(async { Err(BootstrapTransportError::Unavailable) }),
        }
    }

    fn ready_in(&self, peers: &[PeerId]) -> Duration {
        self.cooldowns.lock().map_or(Duration::ZERO, |cooldowns| {
            cooldowns.ready_in(peers, Instant::now())
        })
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
