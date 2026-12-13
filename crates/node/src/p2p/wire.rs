use super::compact_work::{CompactTransaction, CompactWork};
use super::node_auth::{
    NODE_AUTH_NONCE_BYTES, NODE_ID_BYTES, NodeAuthAck, NodeAuthChallenge, NodeAuthFinish,
    NodeAuthInit, NodeIdentityId,
};
use crate::chain::follow::{CutAnnouncement, RawWorkPayload};
use crate::{StorageCapability, StorageMode};
use libp2p::{Multiaddr, PeerId};
use std::{collections::BTreeSet, io};
use tenrai_auth::{ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES};
use tenrai_primitives::{
    DecodeError, Hash384,
    codec::{Reader, Writer},
    params::consensus::{MAX_REGISTRATION_BLOCK_CAP, MAX_WIRE_BYTES},
};
use tenrai_traidag::{
    AvailabilityBatchLimits, AvailabilityReceipt, CUT_COMMITMENT_BYTES, Certificate, CutCandidate,
    CutCommitment, CutTransitionProof, FINALIZED_HEAD_RECORD_BYTES, FinalizedHead,
    MAX_CUT_TRANSITION_PROOF_BYTES, ParentPrecommitReceipt, ParentSet, RuleSchedule,
    RulesAnnouncement, SNAPSHOT_BRIDGE_BODY_BYTES, SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES,
    STATE_COMMITMENT_BYTES, SnapshotBridgeCertificate, StateCommitment, WORK_HEADER_BYTES,
    WorkBody, WorkBodyLimits, WorkHeader, work::MAX_PARENTS,
};

/// The largest work body any profile admits, so one frame can carry it.
use tenrai_traidag::tsp2::cut_items::{TSP2_CUT_ITEMS_MAX_BYTES, Tsp2CutItems, Tsp2ItemId};

mod messages;
use messages::*;
mod codec;
pub(in crate::p2p) use codec::*;

const MAX_WORK_BODY_BYTES: usize = 64 * 1024;
const MAX_CERTIFICATE_SIGNERS: u32 = tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS;
const MAX_CERTIFICATE_BYTES: usize = 1 << 20;
const MAX_TRANSACTION_BYTES: usize = MAX_WIRE_BYTES;

// Cut responses can include availability, precommit, transition and lock certificates.
pub(super) const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_WORK_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// One bridge range signed by at most every member of the widest committee.
pub(super) const MAX_SNAPSHOT_BRIDGE_VOTE_BYTES: usize = SNAPSHOT_BRIDGE_BODY_BYTES
    + 4
    + MAX_CERTIFICATE_SIGNERS as usize * SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES;
/// A stored one-link bridge: the target certificate, the range certificate and the committee
/// they are checked against, all inside one frame.
pub(super) const MAX_SNAPSHOT_BRIDGE_BYTES: usize = 3 * 1024 * 1024;
pub(super) const MAX_CUTS: u16 = 4;
const CUT_RANGE_HEADER_BYTES: usize = 1 + size_of::<u16>();
// Sized by the largest registration cap, not the queue.
pub(super) const MAX_CUT_REGISTRATIONS: usize = MAX_REGISTRATION_BLOCK_CAP as usize;
const WORK_RESPONSE_HEADER_BYTES: usize = 1 + size_of::<u16>();
pub(super) const MAX_WORK_ITEM_BYTES: usize =
    WORK_HEADER_BYTES + size_of::<u32>() + MAX_WORK_BODY_BYTES;
// As many blocks as one frame holds at the largest body; today's 46 KiB blocks stay under 1.4 MiB.
pub(super) const MAX_WORK_RESPONSE_ITEMS: usize =
    (MAX_WORK_FRAME_BYTES - WORK_RESPONSE_HEADER_BYTES) / MAX_WORK_ITEM_BYTES;
const _: () = assert!(
    WORK_RESPONSE_HEADER_BYTES + MAX_WORK_RESPONSE_ITEMS * MAX_WORK_ITEM_BYTES
        <= MAX_WORK_FRAME_BYTES
);
// A GetWork request must fit in one Work response.
pub(super) const MAX_WORK_IDS: usize = MAX_WORK_RESPONSE_ITEMS;
// Live relay keeps small batches so a fresh block never waits behind a long read.
pub(super) const MAX_LIVE_WORK_IDS: usize = 8;
pub(super) const MAX_CUT_INVENTORY_IDS: usize = 32;
pub(super) const MAX_WORK_INVENTORY_IDS: usize = 64;
pub(super) const MAX_TRANSACTION_INVENTORY_IDS: usize = 256;
pub(super) const MAX_TRANSACTION_RESPONSE_ITEMS: usize = 32;
pub(super) const MAX_TRANSACTION_FETCH_IDS: usize = MAX_TRANSACTION_RESPONSE_ITEMS;
const TRANSACTION_RESPONSE_HEADER_BYTES: usize = 3;
const TRANSACTION_RESPONSE_ITEM_LENGTH_BYTES: usize = 4;
pub(super) const MAX_TRANSACTION_RESPONSE_BYTES: usize = TRANSACTION_RESPONSE_HEADER_BYTES
    + MAX_TRANSACTION_RESPONSE_ITEMS
        * (TRANSACTION_RESPONSE_ITEM_LENGTH_BYTES + MAX_TRANSACTION_BYTES);
const _: () = assert!(MAX_TRANSACTION_RESPONSE_BYTES <= MAX_FRAME_BYTES);
/// Private items one announcement names, and one request asks for.
pub(super) const MAX_PRIVATE_INVENTORY_IDS: usize = 64;
pub(super) const MAX_PRIVATE_FETCH_IDS: usize = 8;
/// One answer holds what fits one frame, at least one statement of the release profile.
pub(super) const MAX_PRIVATE_ITEMS_BYTES: usize =
    MAX_WORK_FRAME_BYTES - (3 + MAX_PRIVATE_FETCH_IDS * (Tsp2ItemId::BYTES + size_of::<u32>()));
pub(super) const MAX_PEER_ADVERTISEMENTS: usize = 16;
pub(crate) const MAX_PEER_ADDRESSES: usize = 4;
pub(super) const MAX_AUTH_FRAME_BYTES: usize =
    1 + ML_DSA65_PUBLIC_KEY_BYTES + 2 * NODE_AUTH_NONCE_BYTES + ML_DSA65_SIGNATURE_BYTES;
const MAX_PEER_ID_BYTES: usize = 64;
const MAX_MULTIADDR_BYTES: usize = 256;

#[derive(Clone, Copy)]
pub(super) enum PeerLane {
    Sync,
    Relay,
}

/// Decoder bounds derived from the active profile.
#[derive(Clone, Copy)]
pub(crate) struct WireLimits {
    work_body: WorkBodyLimits,
    transaction_max_wire_bytes: usize,
    availability_batch: AvailabilityBatchLimits,
    max_availability_signers: u32,
    max_availability_receipt_bytes: usize,
    max_parent_precommit_receipt_bytes: usize,
}

impl WireLimits {
    fn max_bridge_vote_bytes(self) -> usize {
        (SNAPSHOT_BRIDGE_BODY_BYTES
            + 4
            + self.max_availability_signers as usize * SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES)
            .min(MAX_SNAPSHOT_BRIDGE_VOTE_BYTES)
    }

    #[cfg(test)]
    pub(crate) const fn work_body(self) -> WorkBodyLimits {
        self.work_body
    }

    fn max_work_transactions(self) -> usize {
        usize::try_from(self.work_body.max_transactions).unwrap_or(usize::MAX)
    }

    /// Decoder bounds for every rule set of the chain. Blocks, transactions and cuts only grow
    /// with an upgrade; committees may change size either way.
    pub(crate) fn for_rules(rules: RuleSchedule) -> Self {
        let widest = rules.widest();
        let execution = widest.execution_rules();
        let availability_batch = widest.availability_batch_limits();
        let max_availability_signers = rules.widest_committee_limits().max_active_validators;
        let max_availability_receipt_bytes = usize::try_from(
            AvailabilityReceipt::max_encoded_bytes(availability_batch, max_availability_signers)
                .expect("validated consensus profiles bound availability receipts"),
        )
        .expect("validated consensus profiles fit local frame lengths");
        let max_parent_precommit_receipt_bytes =
            ParentPrecommitReceipt::maximum_encoded_bytes(max_availability_signers)
                .expect("validated consensus profiles bound parent precommit receipts");
        Self {
            work_body: execution.work_body(),
            transaction_max_wire_bytes: execution.ledger().transaction_limits().max_wire_bytes,
            availability_batch,
            max_availability_signers,
            max_availability_receipt_bytes,
            max_parent_precommit_receipt_bytes,
        }
    }
}

/// The largest encoded response for a bounded transaction request.
pub(super) const fn transaction_response_bytes(items: usize) -> Option<u64> {
    if items > MAX_TRANSACTION_RESPONSE_ITEMS {
        return None;
    }
    Some(
        (TRANSACTION_RESPONSE_HEADER_BYTES
            + items * (TRANSACTION_RESPONSE_ITEM_LENGTH_BYTES + MAX_TRANSACTION_BYTES))
            as u64,
    )
}

/// Rules for status messages in tests that do not look at them.
#[cfg(test)]
pub(crate) const TEST_RULES: RulesAnnouncement = RulesAnnouncement {
    digest: Hash384([0; 48]),
    last_height: 0,
    last_version: 1,
};

#[derive(Clone, Copy)]
pub(super) struct Hello {
    pub(super) version: u16,
    pub(super) chain_id: Hash384,
    pub(super) height: u64,
    pub(super) tip: Hash384,
    /// Lowest finalized head that can anchor a direct certified range.
    pub(super) history_floor: u64,
    /// Local retention configuration and archive verification status.
    pub(super) storage: StorageCapability,
    /// True while this peer is catching up.
    pub(super) catching_up: bool,
    /// The rules the peer's release knows, so releases that differ find out before they part.
    pub(super) rules: RulesAnnouncement,
}

impl Hello {
    /// Whether this peer can continue a range anchored at `height`.
    pub(super) const fn can_serve_after(&self, height: u64) -> bool {
        self.height > height && self.history_floor <= height
    }

    /// Archive mode is only advertised after the complete history was checked.
    pub(super) const fn has_consistent_history_capability(&self) -> bool {
        self.storage
            .is_consistent_for_history(self.height, self.history_floor)
    }
}

/// A bounded, untrusted dial hint exchanged only between authenticated peers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PeerAdvertisement {
    pub(super) peer_id: PeerId,
    pub(super) node_identity: NodeIdentityId,
    pub(super) addresses: Vec<Multiaddr>,
}

pub(super) enum PeerMessage {
    Hello(Hello),
    GetCuts {
        from_height: u64,
        from_cut_id: Hash384,
        maximum: u16,
    },
    Cuts {
        cuts: Vec<CutAnnouncement>,
    },
    Cut(Box<CutAnnouncement>),
    GetWork {
        ids: Vec<Hash384>,
    },
    Work(Vec<RawWorkPayload>),
    Ping(u64),
    Pong(u64),
    Ack,
    Reject(u8),
    GetPeers,
    Peers(Vec<PeerAdvertisement>),
    CutInventory(Vec<Hash384>),
    WorkInventory(Vec<Hash384>),
    TransactionInventory(Vec<Hash384>),
    GetTransactions {
        ids: Vec<Hash384>,
    },
    Transactions(Vec<Vec<u8>>),
    GetCompactWork {
        ids: Vec<Hash384>,
    },
    CompactWork(Vec<CompactWork>),
    /// Asks the sender of compact blocks for the transactions at these positions, for up to
    /// `MAX_LIVE_WORK_IDS` blocks at once.
    GetWorkTransactions(Vec<WorkPositions>),
    WorkTransactions(Vec<BlockTransactions>),
    /// Signatures of one snapshot bridge range, passed on until the range has a quorum.
    SnapshotBridgeVotes(Box<SnapshotBridgeCertificate>),
    /// Asks for the stored bridge that continues from `source`.
    GetSnapshotBridge {
        source: FinalizedHead,
    },
    /// The encoded bridge after the asked source, if this node stores one; the asker checks it
    /// against its own chain.
    SnapshotBridge(Option<Vec<u8>>),
    /// Private statements and registrations the sender holds.
    PrivateInventory(Vec<Tsp2ItemId>),
    GetPrivateItems {
        ids: Vec<Tsp2ItemId>,
    },
    /// Requested items available within one frame's limits.
    PrivateItems(Vec<PrivateItem>),
}

/// One private statement or registration with the identifier it was asked for by.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PrivateItem {
    pub(super) id: Tsp2ItemId,
    pub(super) bytes: Vec<u8>,
}

/// The positions one compact block still lacks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct WorkPositions {
    pub(super) block_id: Hash384,
    pub(super) indexes: Vec<u16>,
}

/// What a peer sent for one block of a transaction request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct BlockTransactions {
    pub(super) block_id: Hash384,
    pub(super) transactions: Vec<Vec<u8>>,
}

/// Builds a certified-cut prefix that is safe to place in one sync frame.
pub(super) struct CutRangeBuilder {
    maximum_bytes: usize,
    encoded_bytes: usize,
    cuts: Vec<CutAnnouncement>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CutRangePush {
    Added,
    Full,
    Oversized,
    Invalid,
}

impl CutRangeBuilder {
    pub(super) fn new(maximum_bytes: usize) -> Self {
        Self {
            maximum_bytes,
            encoded_bytes: CUT_RANGE_HEADER_BYTES,
            cuts: Vec::with_capacity(usize::from(MAX_CUTS)),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.cuts.is_empty()
    }

    pub(super) fn try_push(&mut self, cut: CutAnnouncement) -> CutRangePush {
        if self.cuts.len() == usize::from(MAX_CUTS) {
            return CutRangePush::Full;
        }
        let Some(cut_bytes) = cut_announcement_encoded_bytes(&cut) else {
            return CutRangePush::Invalid;
        };
        let Some(next) = self.encoded_bytes.checked_add(cut_bytes) else {
            return CutRangePush::Oversized;
        };
        if next > self.maximum_bytes {
            return if self.cuts.is_empty() {
                CutRangePush::Oversized
            } else {
                CutRangePush::Full
            };
        }
        self.encoded_bytes = next;
        self.cuts.push(cut);
        CutRangePush::Added
    }

    pub(super) fn finish(self) -> Vec<CutAnnouncement> {
        self.cuts
    }
}

/// Messages accepted only on the small, pre-sync node-authentication lane.
pub(super) enum NodeAuthMessage {
    Init(NodeAuthInit),
    Challenge(NodeAuthChallenge),
    Finish(NodeAuthFinish),
    Ack(NodeAuthAck),
}

#[cfg(test)]
#[path = "tests/transport/wire.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/bootstrap/snapshot_bridge_wire.rs"]
pub(crate) mod snapshot_bridge_tests;
