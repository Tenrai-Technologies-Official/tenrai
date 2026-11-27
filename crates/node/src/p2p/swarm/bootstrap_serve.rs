use super::{
    behaviour::{Behaviour, bootstrap_lane},
    serve_budget::{ByteBudget, REFILL_WINDOW},
    session::PeerSession,
    sync_serve::SyncServeBudget,
};
use crate::p2p::{
    bootstrap_server::{BootstrapPackageResponder, TransferProgress},
    bootstrap_wire::{BootstrapReject, BootstrapResponse, MAX_BOOTSTRAP_RESPONSE_BYTES},
    codec::BootstrapCodecResponse,
    node_auth::NodeIdentityId,
};
use libp2p::{PeerId, Swarm, request_response::ResponseChannel};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
#[path = "bootstrap_serve/uploads.rs"]
mod uploads;
use uploads::PhysicalUploads;

const MAX_BOOTSTRAP_SERVE_WORK: usize = 1;
const MAX_BOOTSTRAP_COMPLETIONS: usize = MAX_BOOTSTRAP_SERVE_WORK;
const BOOTSTRAP_RESPONSE_BURST_BYTES: usize = 16 * MAX_BOOTSTRAP_RESPONSE_BYTES;
/// 32 MiB/s for all peers of a provider: any number of identities draws no more from it, and a
/// package of 100 GiB leaves it within an hour.
const BOOTSTRAP_RESPONSE_REFILL_BYTES: usize = 480 * MAX_BOOTSTRAP_RESPONSE_BYTES;
const BOOTSTRAP_IDENTITY_RESPONSE_BURST_BYTES: usize = 2 * MAX_BOOTSTRAP_RESPONSE_BYTES;
/// 8 MiB/s for one peer, so that several download at once and eight providers serve one node
/// about 64 MiB/s.
const BOOTSTRAP_IDENTITY_RESPONSE_REFILL_BYTES: usize = 120 * MAX_BOOTSTRAP_RESPONSE_BYTES;
const BOOTSTRAP_IDENTITY_REQUEST_BURST: u32 = 64;

/// How long a peer that spent its budget waits until a provider serves it one more full chunk.
pub(crate) const BOOTSTRAP_CHUNK_REFILL: Duration = Duration::from_nanos(
    (REFILL_WINDOW.as_nanos() * MAX_BOOTSTRAP_RESPONSE_BYTES as u128
        / BOOTSTRAP_IDENTITY_RESPONSE_REFILL_BYTES as u128) as u64,
);

struct ActiveBootstrapResponse {
    identity: NodeIdentityId,
    session_generation: u64,
    reserved_bytes: usize,
}

struct BootstrapResponseBudgets {
    global: ByteBudget,
    identities: SyncServeBudget,
}

impl BootstrapResponseBudgets {
    fn new() -> Self {
        Self {
            global: ByteBudget::with_refill(
                BOOTSTRAP_RESPONSE_BURST_BYTES,
                BOOTSTRAP_RESPONSE_REFILL_BYTES,
            ),
            identities: SyncServeBudget::with_response_refill(
                BOOTSTRAP_IDENTITY_RESPONSE_BURST_BYTES,
                BOOTSTRAP_IDENTITY_RESPONSE_REFILL_BYTES,
                BOOTSTRAP_IDENTITY_REQUEST_BURST,
            ),
        }
    }

    fn admit_at(&mut self, identity: NodeIdentityId, now: Instant) -> bool {
        self.identities.admit_at(identity, now)
    }

    fn reserve_at(&mut self, identity: NodeIdentityId, now: Instant, bytes: usize) -> bool {
        if !self.identities.reserve_at(identity, now, bytes) {
            return false;
        }
        if self.global.reserve_at(now, bytes) {
            return true;
        }
        let released = self.identities.release_at(identity, now, bytes);
        debug_assert!(released, "bootstrap identity reservation must be owned");
        false
    }

    fn release_at(&mut self, identity: NodeIdentityId, now: Instant, bytes: usize) -> bool {
        let global = self.global.release_at(now, bytes);
        let identity = self.identities.release_at(identity, now, bytes);
        global && identity
    }

    fn settle_at(
        &mut self,
        identity: NodeIdentityId,
        now: Instant,
        reserved: usize,
        actual: usize,
    ) -> bool {
        let global = self.global.settle_at(now, reserved, actual);
        let identity = self.identities.settle_at(identity, now, reserved, actual);
        global && identity
    }
}

/// Static package reads share the background history lane.
pub(super) struct BootstrapServeState {
    responder: Arc<BootstrapPackageResponder>,
    active: HashMap<PeerId, ActiveBootstrapResponse>,
    budgets: BootstrapResponseBudgets,
    bootstrap_permits: Arc<Semaphore>,
    completions: mpsc::Sender<BootstrapServeCompletion>,
    uploads: PhysicalUploads<(PeerId, libp2p::request_response::InboundRequestId)>,
}

pub(super) struct BootstrapServeCompletion {
    peer: PeerId,
    identity: NodeIdentityId,
    session_generation: u64,
    request_id: libp2p::request_response::InboundRequestId,
    channel: ResponseChannel<BootstrapCodecResponse>,
    response: BootstrapResponse,
    transfer: Option<TransferProgress>,
    // Declared after the payload so every dropped completion frees bytes before its credit.
    upload_permit: OwnedSemaphorePermit,
}

impl BootstrapServeState {
    pub(super) fn new(
        responder: Arc<BootstrapPackageResponder>,
    ) -> (Self, mpsc::Receiver<BootstrapServeCompletion>) {
        let (completions, receiver) = mpsc::channel(MAX_BOOTSTRAP_COMPLETIONS);
        (
            Self {
                responder,
                active: HashMap::new(),
                budgets: BootstrapResponseBudgets::new(),
                bootstrap_permits: Arc::new(Semaphore::new(MAX_BOOTSTRAP_SERVE_WORK)),
                completions,
                uploads: PhysicalUploads::global(),
            },
            receiver,
        )
    }

    /// Serves a newer set of packages and bridges; answers already under way finish from the
    /// responder they started with.
    pub(super) fn replace_responder(&mut self, responder: Arc<BootstrapPackageResponder>) {
        self.responder = responder;
    }

    /// ResponseSent/InboundFailure is emitted after the codec write future has finished.
    pub(super) fn upload_finished(
        &mut self,
        peer: PeerId,
        request_id: libp2p::request_response::InboundRequestId,
        delivered: bool,
    ) {
        self.uploads.finished(&(peer, request_id), delivered);
    }

    /// Charges an authenticated request before a busy response is returned.
    pub(super) fn admit(&mut self, identity: NodeIdentityId) -> bool {
        self.budgets.admit_at(identity, Instant::now())
    }

    pub(super) fn start(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        inbound: bootstrap_lane::BootstrapInbound,
        identity: NodeIdentityId,
        session_generation: u64,
        history_serve: Arc<Semaphore>,
        allow_new_transfer: bool,
    ) {
        let bootstrap_lane::BootstrapInbound {
            peer,
            request_id,
            request,
            channel,
        } = inbound;
        if self.active.contains_key(&peer) || self.uploads.any_key(|(sending, _)| *sending == peer)
        {
            bootstrap_lane::send_reject(swarm, peer, channel, BootstrapReject::Busy);
            return;
        }
        let Some(upload_permit) = self.uploads.reserve() else {
            bootstrap_lane::send_reject(swarm, peer, channel, BootstrapReject::Busy);
            return;
        };
        let now = Instant::now();
        if !self
            .budgets
            .reserve_at(identity, now, MAX_BOOTSTRAP_RESPONSE_BYTES)
        {
            bootstrap_lane::send_reject(swarm, peer, channel, BootstrapReject::Busy);
            return;
        }
        let Some((bootstrap_permit, history_permit)) =
            try_acquire_worker_permits(Arc::clone(&self.bootstrap_permits), history_serve)
        else {
            let released = self
                .budgets
                .release_at(identity, now, MAX_BOOTSTRAP_RESPONSE_BYTES);
            debug_assert!(released, "bootstrap response reservation must be owned");
            bootstrap_lane::send_reject(swarm, peer, channel, BootstrapReject::Busy);
            return;
        };
        self.active.insert(
            peer,
            ActiveBootstrapResponse {
                identity,
                session_generation,
                reserved_bytes: MAX_BOOTSTRAP_RESPONSE_BYTES,
            },
        );
        let responder = Arc::clone(&self.responder);
        let completions = self.completions.clone();
        tokio::task::spawn_blocking(move || {
            let response = responder.respond_authenticated(request, identity, allow_new_transfer);
            let transfer = responder.transfer_progress(identity, &response);
            let _ = completions.blocking_send(BootstrapServeCompletion {
                peer,
                identity,
                session_generation,
                request_id,
                channel,
                response,
                transfer,
                upload_permit,
            });
            drop(history_permit);
            drop(bootstrap_permit);
        });
    }

    pub(super) fn complete(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        sessions: &HashMap<PeerId, PeerSession>,
        completion: BootstrapServeCompletion,
    ) {
        let peer = completion.peer;
        let Some(active) = take_matching_active(
            &mut self.active,
            peer,
            completion.identity,
            completion.session_generation,
        ) else {
            return;
        };
        let now = Instant::now();
        let encoded_bytes = completion.response.encode().len();
        let current = session_is_current(sessions, peer, completion.session_generation);
        if encoded_bytes > active.reserved_bytes {
            let released = self
                .budgets
                .release_at(active.identity, now, active.reserved_bytes);
            debug_assert!(released, "bootstrap response reservation must be owned");
            if current {
                bootstrap_lane::send_reject(swarm, peer, completion.channel, BootstrapReject::Busy);
            }
            return;
        }
        if !self
            .budgets
            .settle_at(active.identity, now, active.reserved_bytes, encoded_bytes)
        {
            if current {
                bootstrap_lane::send_reject(swarm, peer, completion.channel, BootstrapReject::Busy);
            }
            return;
        }
        if !current {
            return;
        }
        let BootstrapServeCompletion {
            peer,
            request_id,
            channel,
            response,
            transfer,
            upload_permit,
            ..
        } = completion;
        let key = (peer, request_id);
        if !self.uploads.sending(key, transfer) {
            drop(response);
            drop(upload_permit);
            return;
        }
        let response = BootstrapCodecResponse::admitted(response, upload_permit);
        if !bootstrap_lane::send_response(swarm, peer, channel, response) {
            self.uploads.finished(&key, false);
        }
    }
}

fn take_matching_active(
    active: &mut HashMap<PeerId, ActiveBootstrapResponse>,
    peer: PeerId,
    identity: NodeIdentityId,
    session_generation: u64,
) -> Option<ActiveBootstrapResponse> {
    let response = active.get(&peer)?;
    if response.identity != identity || response.session_generation != session_generation {
        return None;
    }
    active.remove(&peer)
}

fn try_acquire_worker_permits(
    bootstrap: Arc<Semaphore>,
    history_serve: Arc<Semaphore>,
) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    let bootstrap_permit = bootstrap.try_acquire_owned().ok()?;
    let history_permit = history_serve.try_acquire_owned().ok()?;
    Some((bootstrap_permit, history_permit))
}

pub(super) fn session_is_current(
    sessions: &HashMap<PeerId, PeerSession>,
    peer: PeerId,
    session_generation: u64,
) -> bool {
    sessions.get(&peer).is_some_and(|session| {
        session.node_authenticated() && session.matches_generation(session_generation)
    })
}

#[cfg(test)]
#[path = "tests/sync/bootstrap_serve.rs"]
mod tests;
