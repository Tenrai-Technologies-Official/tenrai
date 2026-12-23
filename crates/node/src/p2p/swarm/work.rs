use super::{
    super::{
        codec::WireResponse,
        wire::{
            BlockTransactions, CutRangeBuilder, CutRangePush, MAX_CUTS, MAX_FRAME_BYTES,
            MAX_LIVE_WORK_IDS, MAX_TRANSACTION_FETCH_IDS, MAX_WORK_IDS, PeerMessage, WorkPositions,
        },
    },
    session::{CutPlanTicket, ResponseClass, WorkTicket},
};
use crate::chain::bootstrap::ChainStore;
use crate::chain::follow::{CutAnnouncement, RawWorkPayload};
use crate::chain::private_stage::PrivateItemAdmission;
use crate::chain::snapshot_packages::{SnapshotPackageExportError, export_snapshot_package};
use crate::p2p::bootstrap_server::BootstrapPackageResponder;
use crate::p2p::{
    compact_work::{CompactWork, LiveWork},
    host::{
        Acceptance, AheadCut, HostError, LiveWorkAdmission, NodeHost, SyncCutPlan, SyncWorkTimes,
    },
    node_auth::NodeIdentityId,
    snapshot_bridge_relay::{BridgeStep, SnapshotBridgeHub, SnapshotBridgeRelayError},
};
use libp2p::{PeerId, request_response::ResponseChannel};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, SnapshotBridgeCertificate};
use tokio::sync::mpsc;

mod responses;
use responses::*;

pub(super) type LiveTransactionResult = (Hash384, Result<Hash384, HostError>);

/// One checked transaction batch, ready for stateful mempool admission.
pub(super) struct LiveTransactionsOutcome {
    pub(super) missing: Vec<Hash384>,
    pub(super) results: Vec<LiveTransactionResult>,
    /// How long admitting the batch took, for the logs.
    pub(super) took: Duration,
}

/// A response channel is bound to the request-response behaviour that created it.
pub(super) enum ResponseRoute {
    Sync(ResponseChannel<WireResponse>),
    Relay(ResponseChannel<WireResponse>),
}

impl ResponseRoute {
    pub(super) const fn is_sync(&self) -> bool {
        matches!(self, Self::Sync(_))
    }
}

/// Per-peer serving slot released when a response finishes.
#[derive(Clone, Copy)]
pub(super) enum ResponseServe {
    Range,
    Body,
    HistoryBody,
}

/// A best-effort history read either yields or tells the peer to retry later.
#[derive(Debug)]
pub(super) enum ResponseError {
    Busy,
    Unavailable(String),
}

impl From<HostError> for ResponseError {
    fn from(error: HostError) -> Self {
        if matches!(error, HostError::Busy) {
            Self::Busy
        } else {
            Self::Unavailable(error.to_string())
        }
    }
}

/// Budget held before a blocking response lookup starts.
#[derive(Clone, Copy)]
pub(super) struct ResponseReservation {
    bytes: usize,
    session_generation: u64,
    sync_identity: Option<NodeIdentityId>,
    holds_historical_worker: bool,
    class: ResponseClass,
}

impl ResponseReservation {
    pub(super) const fn new(bytes: usize, session_generation: u64) -> Self {
        Self {
            bytes,
            session_generation,
            sync_identity: None,
            holds_historical_worker: false,
            class: ResponseClass::Relay,
        }
    }

    pub(super) const fn for_sync_identity(mut self, identity: NodeIdentityId) -> Self {
        self.sync_identity = Some(identity);
        self.class = ResponseClass::HistoricalSync;
        self
    }

    pub(super) const fn with_historical_worker(mut self) -> Self {
        self.holds_historical_worker = true;
        self
    }

    pub(super) const fn bytes(self) -> usize {
        self.bytes
    }

    pub(super) const fn session_generation(self) -> u64 {
        self.session_generation
    }

    pub(super) const fn sync_identity(self) -> Option<NodeIdentityId> {
        self.sync_identity
    }

    pub(super) const fn holds_historical_worker(self) -> bool {
        self.holds_historical_worker
    }

    pub(super) const fn class(self) -> ResponseClass {
        self.class
    }
}

pub(super) enum Work {
    Cuts {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        from_height: u64,
        from_cut_id: Hash384,
        maximum: u16,
    },
    Bodies {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        ids: Vec<Hash384>,
    },
    CompactBodies {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        ids: Vec<Hash384>,
    },
    BlockTransactions {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        blocks: Vec<WorkPositions>,
    },
    Transactions {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        ids: Vec<Hash384>,
    },
    PrivateItems {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        ids: Vec<tenrai_traidag::tsp2::cut_items::Tsp2ItemId>,
    },
    AdmitPrivateItems {
        source: super::private_relay::PrivateItemSource,
        items: Vec<crate::p2p::wire::PrivateItem>,
        /// Only this exact fetch may be ended by the worker's eventual completion.
        fetch: Option<super::private_relay::PrivateFetchTicket>,
        check_started: Instant,
    },
    Sync {
        peer: PeerId,
        session_generation: u64,
        raw: Box<RawWorkPayload>,
        ticket: WorkTicket,
    },
    SyncCutPlan {
        peer: PeerId,
        ticket: CutPlanTicket,
        cut: Box<CutAnnouncement>,
        /// The private items of the cuts queued after it, with their heights.
        ahead: Vec<(tenrai_traidag::tsp2::cut_items::Tsp2CutItems, u64)>,
    },
    DiscardSyncStage {
        ticket: CutPlanTicket,
    },
    LiveRaw {
        peer: PeerId,
        session_generation: u64,
        work: Box<LiveWork>,
        expected_id: Hash384,
    },
    LiveCut {
        peer: PeerId,
        cut: Box<CutAnnouncement>,
        expected_id: Hash384,
        ticket: CutPlanTicket,
    },
    LiveTransactions {
        peer: PeerId,
        session_generation: u64,
        expected_ids: Vec<Hash384>,
        transactions: Vec<Vec<u8>>,
    },
    SnapshotBridgeVotes {
        peer: PeerId,
        votes: Box<SnapshotBridgeCertificate>,
    },
    /// Works on the first bridge this node lacks and signs it with the node's seats.
    SnapshotBridgeCheck,
    SnapshotBridgeProbe,
    PulledSnapshotBridge {
        peer: PeerId,
        source: FinalizedHead,
        bytes: Vec<u8>,
    },
    SnapshotBridge {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        source: FinalizedHead,
    },
    ExportSnapshotPackage {
        head: FinalizedHead,
        root: PathBuf,
    },
    LoadBootstrapResponder {
        root: PathBuf,
    },
    CheckSnapshotPackage {
        root: PathBuf,
        path: PathBuf,
    },
    ReleaseExportCheckpoint {
        height: u64,
        yields: Arc<std::sync::atomic::AtomicBool>,
    },
    AheadCheck {
        peer: PeerId,
        probe: u64,
        cut: Box<CutAnnouncement>,
    },
}

pub(super) enum WorkCompletion {
    Response {
        peer: PeerId,
        channel: ResponseRoute,
        reservation: ResponseReservation,
        response: Box<Result<PeerMessage, ResponseError>>,
        served: Option<ResponseServe>,
        /// When the answer was ready, so the logs can tell how long it waited to be sent.
        ready: Instant,
    },
    SyncWork {
        peer: PeerId,
        session_generation: u64,
        ticket: WorkTicket,
        result: Result<Acceptance, HostError>,
        took: Duration,
        times: SyncWorkTimes,
    },
    SyncCutPlan {
        peer: PeerId,
        ticket: CutPlanTicket,
        result: Result<SyncCutPlan, HostError>,
        took: Duration,
    },
    SyncStageDiscarded {
        ticket: CutPlanTicket,
        result: Result<(), HostError>,
    },
    LiveRawWork {
        peer: PeerId,
        session_generation: u64,
        expected_id: Hash384,
        result: LiveWorkAdmission,
    },
    LiveCut {
        peer: PeerId,
        expected_id: Hash384,
        ticket: CutPlanTicket,
        result: Result<Acceptance, HostError>,
        took: Duration,
    },
    LiveTransactions {
        peer: PeerId,
        session_generation: u64,
        requested: Vec<Hash384>,
        result: Result<LiveTransactionsOutcome, HostError>,
    },
    /// The items from `source` went through their checks: `invalid` when one of them failed, `early`
    /// what a cut further ahead names and this node cannot check yet, `busy` what found another
    /// check under way, `checked` the IDs of all.
    PrivateItemsAdmitted {
        source: super::private_relay::PrivateItemSource,
        invalid: bool,
        early: Vec<crate::p2p::wire::PrivateItem>,
        busy: Vec<tenrai_traidag::tsp2::cut_items::Tsp2ItemId>,
        checked: Vec<tenrai_traidag::tsp2::cut_items::Tsp2ItemId>,
        fetch: Option<super::private_relay::PrivateFetchTicket>,
        check_started: Instant,
    },
    /// `peer` sent the signatures or the bridge; `None` for the node's own check.
    SnapshotBridge {
        peer: Option<PeerId>,
        result: Result<BridgeStep, SnapshotBridgeRelayError>,
    },
    SnapshotPackageExported {
        height: u64,
        result: Result<Option<PathBuf>, ExportFailure>,
    },
    BootstrapResponderLoaded {
        result: std::io::Result<Arc<BootstrapPackageResponder>>,
    },
    SnapshotPackageChecked {
        path: PathBuf,
        result: std::io::Result<crate::p2p::bootstrap_server::PackageCheck>,
    },
    /// `true` once nothing of the checkpoint is left.
    ExportCheckpointReleased {
        height: u64,
        result: std::io::Result<bool>,
    },
    AheadCheck {
        peer: PeerId,
        probe: u64,
        result: Result<AheadCut, HostError>,
    },
}

pub(super) fn start_work<P>(
    node: NodeHost,
    work: Work,
    permit: P,
    completions: mpsc::Sender<WorkCompletion>,
) where
    P: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let mut completion = match work {
            Work::Cuts {
                peer,
                channel,
                reservation,
                from_height,
                from_cut_id,
                maximum,
            } => WorkCompletion::Response {
                ready: Instant::now(),
                peer,
                channel,
                reservation,
                response: Box::new(cuts_response(&node, from_height, from_cut_id, maximum)),
                served: Some(ResponseServe::Range),
            },
            Work::Bodies {
                peer,
                channel,
                reservation,
                ids,
            } => {
                let bodies = ids.len();
                let response = work_response(&node, ids, channel.is_sync());
                if channel.is_sync() {
                    tracing::debug!(
                        peer = %peer,
                        bodies,
                        millis = started.elapsed().as_millis(),
                        "public swarm read history bodies"
                    );
                }
                WorkCompletion::Response {
                    ready: Instant::now(),
                    peer,
                    response: Box::new(response),
                    served: Some(if channel.is_sync() {
                        ResponseServe::HistoryBody
                    } else {
                        ResponseServe::Body
                    }),
                    channel,
                    reservation,
                }
            }
            Work::CompactBodies {
                peer,
                channel,
                reservation,
                ids,
            } => WorkCompletion::Response {
                ready: Instant::now(),
                peer,
                channel,
                reservation,
                served: Some(ResponseServe::Body),
                response: Box::new(compact_work_response(&node, ids)),
            },
            Work::BlockTransactions {
                peer,
                channel,
                reservation,
                blocks,
            } => WorkCompletion::Response {
                ready: Instant::now(),
                peer,
                channel,
                reservation,
                served: Some(ResponseServe::Body),
                response: Box::new(work_transactions_response(&node, &blocks)),
            },
            Work::PrivateItems {
                peer,
                channel,
                reservation,
                ids,
            } => WorkCompletion::Response {
                ready: Instant::now(),
                peer,
                // Each lane frees the serve slot it took, as for bodies.
                served: Some(if channel.is_sync() {
                    ResponseServe::HistoryBody
                } else {
                    ResponseServe::Body
                }),
                channel,
                reservation,
                response: Box::new(private_items_response(&node, &ids)),
            },
            Work::AdmitPrivateItems {
                source,
                items,
                fetch,
                check_started,
            } => {
                let peer = source.peer;
                let checked: Vec<_> = items.iter().map(|item| item.id).collect();
                let (mut admitted, mut invalid, mut early, mut busy) =
                    (0, false, Vec::new(), Vec::new());
                for item in items {
                    let admission = node.admit_private_item(item.id, &item.bytes);
                    admitted +=
                        usize::from(matches!(admission, Ok(PrivateItemAdmission::Admitted)));
                    invalid |= matches!(admission, Ok(PrivateItemAdmission::Invalid));
                    match admission {
                        Ok(PrivateItemAdmission::Early) => early.push(item),
                        Ok(PrivateItemAdmission::Busy) => busy.push(item.id),
                        _ => {}
                    }
                }
                tracing::debug!(
                    peer = %peer,
                    items = checked.len(),
                    admitted,
                    early = early.len(),
                    busy = busy.len(),
                    invalid,
                    millis = started.elapsed().as_millis(),
                    "public swarm checked private items"
                );
                WorkCompletion::PrivateItemsAdmitted {
                    source,
                    invalid,
                    early,
                    busy,
                    checked,
                    fetch,
                    check_started,
                }
            }
            Work::Transactions {
                peer,
                channel,
                reservation,
                ids,
            } => WorkCompletion::Response {
                ready: Instant::now(),
                peer,
                channel,
                reservation,
                served: None,
                response: Box::new(transactions_response(&node, ids)),
            },
            Work::Sync {
                peer,
                session_generation,
                raw,
                ticket,
            } => {
                let mut times = SyncWorkTimes::default();
                let result = node.submit_owned_sync_work(
                    ticket.cut_id,
                    raw.header,
                    raw.body,
                    ticket.cut_height,
                    ticket.owner,
                    &mut times,
                );
                WorkCompletion::SyncWork {
                    peer,
                    session_generation,
                    ticket,
                    result,
                    took: started.elapsed(),
                    times,
                }
            }
            Work::SyncCutPlan {
                peer,
                ticket,
                cut,
                ahead,
            } => WorkCompletion::SyncCutPlan {
                peer,
                ticket,
                result: node.plan_sync_cut(&cut, &ahead, ticket.owner),
                took: started.elapsed(),
            },
            Work::DiscardSyncStage { ticket } => WorkCompletion::SyncStageDiscarded {
                ticket,
                result: node.discard_owned_sync_stage(ticket.cut_id, ticket.owner),
            },
            Work::LiveRaw {
                peer,
                session_generation,
                work,
                expected_id,
            } => WorkCompletion::LiveRawWork {
                peer,
                session_generation,
                expected_id,
                result: node.try_submit_live_work(*work),
            },
            Work::LiveCut {
                peer,
                cut,
                expected_id,
                ticket,
            } => WorkCompletion::LiveCut {
                peer,
                expected_id,
                ticket,
                result: node.submit_owned_sync_cut(*cut, ticket.owner),
                took: started.elapsed(),
            },
            Work::LiveTransactions {
                peer,
                session_generation,
                expected_ids,
                transactions,
            } => WorkCompletion::LiveTransactions {
                peer,
                session_generation,
                requested: expected_ids.clone(),
                result: submit_live_transactions(&node, expected_ids, transactions),
            },
            Work::SnapshotBridgeVotes { peer, votes } => WorkCompletion::SnapshotBridge {
                peer: Some(peer),
                result: snapshot_bridge_step(&node, |hub, chain| hub.offer(chain, *votes)),
            },
            Work::SnapshotBridgeCheck => WorkCompletion::SnapshotBridge {
                peer: None,
                result: snapshot_bridge_step(&node, |hub, chain| {
                    hub.check(chain, |body, committee| {
                        node.sign_snapshot_bridge(body, committee)
                    })
                }),
            },
            Work::SnapshotBridgeProbe => WorkCompletion::SnapshotBridge {
                peer: None,
                result: snapshot_bridge_step(&node, |hub, chain| hub.probe_ahead(chain)),
            },
            Work::PulledSnapshotBridge {
                peer,
                source,
                bytes,
            } => WorkCompletion::SnapshotBridge {
                peer: Some(peer),
                result: snapshot_bridge_step(&node, |hub, chain| hub.pulled(chain, source, &bytes)),
            },
            Work::SnapshotBridge {
                peer,
                channel,
                reservation,
                source,
            } => WorkCompletion::Response {
                ready: Instant::now(),
                peer,
                channel,
                reservation,
                served: Some(ResponseServe::Body),
                response: Box::new(snapshot_bridge_response(&node, source)),
            },
            Work::ExportSnapshotPackage { head, root } => WorkCompletion::SnapshotPackageExported {
                height: head.height(),
                result: node
                    .chain_store()
                    .map_err(|error| ExportFailure::Retry(error.to_string()))
                    .and_then(|chain| {
                        export_snapshot_package(&chain, head, &root, &|| {
                            node.export_short_of_room()
                        })
                        .map_err(ExportFailure::from)
                    }),
            },
            Work::LoadBootstrapResponder { root } => WorkCompletion::BootstrapResponderLoaded {
                result: super::load_bootstrap_responder(&node, &root),
            },
            Work::CheckSnapshotPackage { root, path } => WorkCompletion::SnapshotPackageChecked {
                result: super::check_snapshot_package(&node, &root, &path),
                path,
            },
            Work::ReleaseExportCheckpoint { height, yields } => {
                WorkCompletion::ExportCheckpointReleased {
                    height,
                    result: super::release_export_checkpoint(&node, height, &yields),
                }
            }
            Work::AheadCheck { peer, probe, cut } => WorkCompletion::AheadCheck {
                peer,
                probe,
                result: node.check_ahead_cut(&cut),
            },
        };
        if let WorkCompletion::Response { ready, .. } = &mut completion {
            *ready = Instant::now();
        }
        let _ = completions.blocking_send(completion);
        drop(permit);
    });
}

#[derive(Debug)]
pub(super) enum ExportFailure {
    ContinuationRejected(String),
    Retry(String),
}

impl From<SnapshotPackageExportError> for ExportFailure {
    fn from(error: SnapshotPackageExportError) -> Self {
        use tenrai_traidag_storage::{BootstrapContinuationExportError, SnapshotPackageWriteError};
        match error {
            SnapshotPackageExportError::Package(SnapshotPackageWriteError::Continuation(
                BootstrapContinuationExportError::Continuation(reason),
            )) => Self::ContinuationRejected(reason.to_string()),
            other => Self::Retry(other.to_string()),
        }
    }
}

#[cfg(test)]
#[path = "tests/work/work.rs"]
mod tests;
