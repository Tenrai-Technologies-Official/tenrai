use super::{availability::AvailabilityMessage, consensus::ConsensusMessage, wire::PeerMessage};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageClass {
    Status,
    CutRange,
    CutAnnounce,
    WorkRequest,
    WorkBody,
    CompactWork,
    Inventory,
    TransactionRequest,
    Transactions,
    WorkTransactions,
    PeerExchange,
    Control,
    Auth,
    ConsensusProposal,
    ConsensusVote,
    ConsensusCertificate,
    AvailabilityProposal,
    AvailabilityVote,
    AvailabilityReceipt,
    SnapshotBridge,
}

const CLASSES: usize = MessageClass::ALL.len();

impl MessageClass {
    pub const ALL: [Self; 20] = [
        Self::Status,
        Self::CutRange,
        Self::CutAnnounce,
        Self::WorkRequest,
        Self::WorkBody,
        Self::CompactWork,
        Self::Inventory,
        Self::TransactionRequest,
        Self::Transactions,
        Self::WorkTransactions,
        Self::PeerExchange,
        Self::Control,
        Self::Auth,
        Self::ConsensusProposal,
        Self::ConsensusVote,
        Self::ConsensusCertificate,
        Self::AvailabilityProposal,
        Self::AvailabilityVote,
        Self::AvailabilityReceipt,
        Self::SnapshotBridge,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::CutRange => "cut range",
            Self::CutAnnounce => "cut announce",
            Self::WorkRequest => "work request",
            Self::WorkBody => "work body",
            Self::CompactWork => "compact work",
            Self::Inventory => "inventory",
            Self::TransactionRequest => "transaction request",
            Self::Transactions => "transactions",
            Self::WorkTransactions => "work transactions",
            Self::PeerExchange => "peer exchange",
            Self::Control => "control",
            Self::Auth => "auth",
            Self::ConsensusProposal => "consensus proposal",
            Self::ConsensusVote => "consensus vote",
            Self::ConsensusCertificate => "consensus certificate",
            Self::AvailabilityProposal => "availability proposal",
            Self::AvailabilityVote => "availability vote",
            Self::AvailabilityReceipt => "availability receipt",
            Self::SnapshotBridge => "snapshot bridge",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Status => 0,
            Self::CutRange => 1,
            Self::CutAnnounce => 2,
            Self::WorkRequest => 3,
            Self::WorkBody => 4,
            Self::CompactWork => 5,
            Self::Inventory => 6,
            Self::TransactionRequest => 7,
            Self::Transactions => 8,
            Self::WorkTransactions => 9,
            Self::PeerExchange => 10,
            Self::Control => 11,
            Self::Auth => 12,
            Self::ConsensusProposal => 13,
            Self::ConsensusVote => 14,
            Self::ConsensusCertificate => 15,
            Self::AvailabilityProposal => 16,
            Self::AvailabilityVote => 17,
            Self::AvailabilityReceipt => 18,
            Self::SnapshotBridge => 19,
        }
    }

    pub(super) const fn of(message: &PeerMessage) -> Self {
        match message {
            PeerMessage::Hello(_) => Self::Status,
            PeerMessage::GetCuts { .. } | PeerMessage::Cuts { .. } => Self::CutRange,
            PeerMessage::Cut(_) => Self::CutAnnounce,
            PeerMessage::GetWork { .. } | PeerMessage::GetCompactWork { .. } => Self::WorkRequest,
            PeerMessage::Work(_) => Self::WorkBody,
            PeerMessage::CompactWork(_) => Self::CompactWork,
            PeerMessage::CutInventory(_)
            | PeerMessage::WorkInventory(_)
            | PeerMessage::TransactionInventory(_)
            | PeerMessage::PrivateInventory(_) => Self::Inventory,
            PeerMessage::GetTransactions { .. }
            | PeerMessage::GetWorkTransactions(_)
            | PeerMessage::GetPrivateItems { .. } => Self::TransactionRequest,
            PeerMessage::Transactions(_) | PeerMessage::PrivateItems(_) => Self::Transactions,
            PeerMessage::WorkTransactions(_) => Self::WorkTransactions,
            PeerMessage::GetPeers | PeerMessage::Peers(_) => Self::PeerExchange,
            PeerMessage::SnapshotBridgeVotes(_)
            | PeerMessage::GetSnapshotBridge { .. }
            | PeerMessage::SnapshotBridge(_) => Self::SnapshotBridge,
            PeerMessage::Ping(_)
            | PeerMessage::Pong(_)
            | PeerMessage::Ack
            | PeerMessage::Reject(_) => Self::Control,
        }
    }

    pub(super) const fn of_consensus(message: &ConsensusMessage) -> Self {
        match message {
            ConsensusMessage::Proposal(_) => Self::ConsensusProposal,
            ConsensusMessage::Vote(_) | ConsensusMessage::HandoffVote(_) => Self::ConsensusVote,
            ConsensusMessage::Certificate(_) | ConsensusMessage::HandoffCertificate(_) => {
                Self::ConsensusCertificate
            }
        }
    }

    pub(super) const fn of_availability(message: &AvailabilityMessage) -> Self {
        match message {
            AvailabilityMessage::Proposal(_) => Self::AvailabilityProposal,
            AvailabilityMessage::Vote(_) => Self::AvailabilityVote,
            AvailabilityMessage::Receipt(_) => Self::AvailabilityReceipt,
        }
    }
}

#[derive(Debug, Default)]
struct Counter {
    rx_bytes: AtomicU64,
    rx_frames: AtomicU64,
    tx_bytes: AtomicU64,
    tx_frames: AtomicU64,
}

#[derive(Debug, Default)]
pub struct SwarmMetrics {
    classes: [Counter; CLASSES],
    unique_work: AtomicU64,
    duplicate_work: AtomicU64,
    unique_cuts: AtomicU64,
    duplicate_cuts: AtomicU64,
    unique_transactions: AtomicU64,
    duplicate_transactions: AtomicU64,
    pressure: Pressure,
    deferred: [AtomicU64; CLASSES],
    rejected_busy: [AtomicU64; CLASSES],
    suppressed: AtomicU64,
    disconnects: AtomicU64,
    violations: AtomicU64,
}

#[derive(Debug, Default)]
struct Pressure {
    sessions: AtomicU64,
    pending_sync: AtomicU64,
    pending_relay: AtomicU64,
    pending_cuts: AtomicU64,
    queued_work: AtomicU64,
    inflight_work: AtomicU64,
    validation_active: AtomicU64,
    validation_capacity: AtomicU64,
    serve_active: AtomicU64,
    serve_capacity: AtomicU64,
    peak_pending_cuts: AtomicU64,
    peak_queued_work: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PressureSample {
    pub sessions: u64,
    pub pending_sync: u64,
    pub pending_relay: u64,
    pub pending_cuts: u64,
    pub queued_work: u64,
    pub inflight_work: u64,
    pub validation_active: u64,
    pub validation_capacity: u64,
    pub serve_active: u64,
    pub serve_capacity: u64,
    pub peak_pending_cuts: u64,
    pub peak_queued_work: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ClassTotals {
    pub rx_bytes: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub tx_frames: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ObjectTotals {
    pub unique: u64,
    pub duplicate: u64,
}

impl ObjectTotals {
    /// Received per useful object; 1.0 means no echo.
    pub fn amplification(self) -> f64 {
        if self.unique == 0 {
            return 0.0;
        }
        (self.unique + self.duplicate) as f64 / self.unique as f64
    }
}

impl SwarmMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(super) fn record_rx(&self, class: MessageClass, bytes: usize) {
        let counter = &self.classes[class.index()];
        counter.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        counter.rx_frames.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_tx(&self, class: MessageClass, bytes: usize) {
        let counter = &self.classes[class.index()];
        counter.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        counter.tx_frames.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_work(&self, accepted: bool) {
        let counter = if accepted {
            &self.unique_work
        } else {
            &self.duplicate_work
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_cut(&self, accepted: bool) {
        let counter = if accepted {
            &self.unique_cuts
        } else {
            &self.duplicate_cuts
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_transaction(&self, accepted: bool) {
        let counter = if accepted {
            &self.unique_transactions
        } else {
            &self.duplicate_transactions
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn class(&self, class: MessageClass) -> ClassTotals {
        let counter = &self.classes[class.index()];
        ClassTotals {
            rx_bytes: counter.rx_bytes.load(Ordering::Relaxed),
            rx_frames: counter.rx_frames.load(Ordering::Relaxed),
            tx_bytes: counter.tx_bytes.load(Ordering::Relaxed),
            tx_frames: counter.tx_frames.load(Ordering::Relaxed),
        }
    }

    /// Traffic of every message class, named as in reports.
    pub fn traffic(&self) -> impl Iterator<Item = (&'static str, ClassTotals)> + '_ {
        MessageClass::ALL
            .into_iter()
            .map(|class| (class.name(), self.class(class)))
    }

    pub fn ingress_bytes(&self) -> u64 {
        MessageClass::ALL
            .iter()
            .map(|class| self.class(*class).rx_bytes)
            .sum()
    }

    pub fn egress_bytes(&self) -> u64 {
        MessageClass::ALL
            .iter()
            .map(|class| self.class(*class).tx_bytes)
            .sum()
    }

    pub fn work(&self) -> ObjectTotals {
        ObjectTotals {
            unique: self.unique_work.load(Ordering::Relaxed),
            duplicate: self.duplicate_work.load(Ordering::Relaxed),
        }
    }

    pub fn cuts(&self) -> ObjectTotals {
        ObjectTotals {
            unique: self.unique_cuts.load(Ordering::Relaxed),
            duplicate: self.duplicate_cuts.load(Ordering::Relaxed),
        }
    }

    pub fn transactions(&self) -> ObjectTotals {
        ObjectTotals {
            unique: self.unique_transactions.load(Ordering::Relaxed),
            duplicate: self.duplicate_transactions.load(Ordering::Relaxed),
        }
    }

    pub(super) fn record_deferred(&self, class: MessageClass) {
        self.deferred[class.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_rejected_busy(&self, class: MessageClass) {
        self.rejected_busy[class.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_suppressed(&self) {
        self.suppressed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_disconnect(&self, violation: bool) {
        self.disconnects.fetch_add(1, Ordering::Relaxed);
        if violation {
            self.violations.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_pressure(&self, sample: PressureSample) {
        let pressure = &self.pressure;
        pressure.sessions.store(sample.sessions, Ordering::Relaxed);
        pressure
            .pending_sync
            .store(sample.pending_sync, Ordering::Relaxed);
        pressure
            .pending_relay
            .store(sample.pending_relay, Ordering::Relaxed);
        pressure
            .pending_cuts
            .store(sample.pending_cuts, Ordering::Relaxed);
        pressure
            .queued_work
            .store(sample.queued_work, Ordering::Relaxed);
        pressure
            .inflight_work
            .store(sample.inflight_work, Ordering::Relaxed);
        pressure
            .validation_active
            .store(sample.validation_active, Ordering::Relaxed);
        pressure
            .validation_capacity
            .store(sample.validation_capacity, Ordering::Relaxed);
        pressure
            .serve_active
            .store(sample.serve_active, Ordering::Relaxed);
        pressure
            .serve_capacity
            .store(sample.serve_capacity, Ordering::Relaxed);
        pressure
            .peak_pending_cuts
            .fetch_max(sample.pending_cuts, Ordering::Relaxed);
        pressure
            .peak_queued_work
            .fetch_max(sample.queued_work, Ordering::Relaxed);
    }

    pub fn pressure(&self) -> PressureSample {
        let pressure = &self.pressure;
        PressureSample {
            sessions: pressure.sessions.load(Ordering::Relaxed),
            pending_sync: pressure.pending_sync.load(Ordering::Relaxed),
            pending_relay: pressure.pending_relay.load(Ordering::Relaxed),
            pending_cuts: pressure.pending_cuts.load(Ordering::Relaxed),
            queued_work: pressure.queued_work.load(Ordering::Relaxed),
            inflight_work: pressure.inflight_work.load(Ordering::Relaxed),
            validation_active: pressure.validation_active.load(Ordering::Relaxed),
            validation_capacity: pressure.validation_capacity.load(Ordering::Relaxed),
            serve_active: pressure.serve_active.load(Ordering::Relaxed),
            serve_capacity: pressure.serve_capacity.load(Ordering::Relaxed),
            peak_pending_cuts: pressure.peak_pending_cuts.load(Ordering::Relaxed),
            peak_queued_work: pressure.peak_queued_work.load(Ordering::Relaxed),
        }
    }

    pub fn deferred(&self, class: MessageClass) -> u64 {
        self.deferred[class.index()].load(Ordering::Relaxed)
    }

    pub fn rejected_busy(&self, class: MessageClass) -> u64 {
        self.rejected_busy[class.index()].load(Ordering::Relaxed)
    }

    pub fn suppressed(&self) -> u64 {
        self.suppressed.load(Ordering::Relaxed)
    }

    pub fn disconnects(&self) -> (u64, u64) {
        (
            self.disconnects.load(Ordering::Relaxed),
            self.violations.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
#[path = "tests/load/metrics.rs"]
mod tests;
