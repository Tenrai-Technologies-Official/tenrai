//! Test fixtures for peer status and private relay, using normal authentication and QC checks.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrivateLie {
    SendNothing,
    Refuse,
    NeverAnswer,
}

/// Each peer in the group offers the shared items and the supplied `names`.
#[derive(Clone, Debug)]
pub(crate) struct PrivateLies {
    pub(crate) answer: PrivateLie,
    pub(crate) group: u8,
    pub(crate) names: Vec<tenrai_traidag::tsp2::cut_items::Tsp2ItemId>,
}

impl NodeHost {
    pub(crate) fn lie_about_private_items_for_test(&self, lies: PrivateLies) {
        *self.test_private_lies.lock().unwrap() = Some(lies);
    }
    pub(in crate::p2p) fn private_lies_for_test(&self) -> Option<PrivateLies> {
        self.test_private_lies.lock().unwrap().clone()
    }
    pub(in crate::p2p) fn record_private_offers_for_test(&self, offers: usize) {
        self.test_private_offers.store(offers, Ordering::Release);
    }
    pub(crate) fn private_offers_for_test(&self) -> usize {
        self.test_private_offers.load(Ordering::Acquire)
    }
    pub(crate) fn pause_history_work_for_test(&self, paused: bool) {
        self.test_history_work_paused
            .store(paused, Ordering::Release);
    }
    pub(in crate::p2p) fn record_verified_backlog_for_test(&self, active: bool) {
        self.test_verified_backlog.store(active, Ordering::Release);
    }
    pub(crate) fn has_verified_backlog_for_test(&self) -> bool {
        self.test_verified_backlog.load(Ordering::Acquire)
    }
    pub(crate) fn claim_hello_for_test(&self, height: u64, floor: u64) {
        *self.test_status_claim.lock().unwrap() = Some((height, floor));
    }
    pub(in crate::p2p) fn rewrite_claimed_hello_for_test(
        &self,
        hello: &mut crate::p2p::wire::Hello,
    ) {
        if let Some((height, floor)) = *self.test_status_claim.lock().unwrap() {
            hello.height = height;
            hello.history_floor = floor;
            hello.tip = Hash384([0xee; 48]);
            hello.storage = StorageCapability {
                mode: crate::StorageMode::Pruned,
                prune_days: Some(2),
                archive_capable: false,
            };
        }
    }
}
