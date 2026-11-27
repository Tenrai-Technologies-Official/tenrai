use super::*;
use crate::chain::engine::tests::{advance_with_receipt, directory, engine, mine_to};
use crate::chain::follow::RawWorkPayload;
use crate::{StorageCapability, StorageMode};
use tenrai_primitives::params::consensus::MAX_WIRE_BYTES;
use tenrai_traidag::tsp2::cut_items::{Tsp2StatementClass, Tsp2StatementId};
use tenrai_traidag::{
    AVAILABILITY_OUTCOME_HEADER_BYTES, MAX_CUT_TRANSITION_PROOF_BYTES, OperatingWorkProfile,
    ParentPrecommitReceipt,
};

#[path = "wire/availability.rs"]
mod availability;
#[path = "wire/bounds.rs"]
mod bounds;

/// One cut that registered work, plus the bodies that work consists of.
fn fixture(label: &str) -> (CutAnnouncement, Vec<RawWorkPayload>) {
    let path = directory(label);
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    mine_to(&mut node, 2, [7; 40], 0);
    let produced = advance_with_receipt(&mut node);
    let payload = produced.payload;
    let announcement = payload.announcement();
    assert!(
        announcement
            .parent_precommit_receipt
            .certificate()
            .is_some(),
        "the cut carries the precommits of its predecessor"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    (announcement, payload.registrations)
}

fn limits() -> WireLimits {
    test_wire_limits()
}

fn round_trip(message: &PeerMessage) -> PeerMessage {
    PeerMessage::decode(&message.encode(), limits()).expect("the frame decodes")
}
