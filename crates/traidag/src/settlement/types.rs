use super::{PaidWorkReceipt, SettlementStateRecord, SlashForfeitureRecord};
use crate::EmissionAccounting;
use crate::ordered_index::OrderedIndexUpdate;
use crate::patricia::StateUpdate;
use tenrai_primitives::Hash384;

/// Opaque, root-bound writes produced by one settlement operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementUpdate {
    base: SettlementStateRecord,
    next: SettlementStateRecord,
    anchor_update: Option<StateUpdate>,
    member_update: Option<OrderedIndexUpdate>,
    ready_update: Option<OrderedIndexUpdate>,
    stake_pool_update: Option<StateUpdate>,
    slash_forfeiture_update: Option<StateUpdate>,
    slash_forfeiture_expiry_update: Option<OrderedIndexUpdate>,
    paid_work_receipt_ids: Option<Vec<Hash384>>,
}

/// One block's exact work-subsidy claim after a closed anchor is divided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkSubsidyClaim {
    block_id: Hash384,
    subsidy_atoms: u128,
}

/// Results that must be committed with the matching block-status updates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosedAnchorSettlement {
    update: SettlementUpdate,
    closed_bucket_index: u32,
    claims: Vec<WorkSubsidyClaim>,
    accounting: EmissionAccounting,
}

/// A ready queue entry selected in canonical payment order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadyPayment {
    pub(crate) readiness_height: u64,
    pub(crate) block_id: Hash384,
}

/// A bounded ready-payment dequeue. An empty batch has no state update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadyPaymentBatch {
    pub(crate) update: Option<SettlementUpdate>,
    pub(crate) payments: Vec<ReadyPayment>,
}

/// A bounded, canonical removal of expired slash-forfeiture state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlashForfeitureRetirement {
    pub(crate) update: Option<SettlementUpdate>,
    pub(crate) records: Vec<SlashForfeitureRecord>,
}

impl SettlementUpdate {
    pub(crate) fn new(
        base: SettlementStateRecord,
        next: SettlementStateRecord,
        anchor_update: Option<StateUpdate>,
        member_update: Option<OrderedIndexUpdate>,
        ready_update: Option<OrderedIndexUpdate>,
    ) -> Self {
        Self {
            base,
            next,
            anchor_update,
            member_update,
            ready_update,
            stake_pool_update: None,
            slash_forfeiture_update: None,
            slash_forfeiture_expiry_update: None,
            paid_work_receipt_ids: None,
        }
    }

    /// A transition that only moves the stake accounting pools.
    pub(crate) fn stake_pools(
        base: SettlementStateRecord,
        next: SettlementStateRecord,
        stake_pool_update: StateUpdate,
    ) -> Self {
        Self {
            base,
            next,
            anchor_update: None,
            member_update: None,
            ready_update: None,
            stake_pool_update: Some(stake_pool_update),
            slash_forfeiture_update: None,
            slash_forfeiture_expiry_update: None,
            paid_work_receipt_ids: None,
        }
    }

    /// A transition that only moves the slash-forfeiture map and expiry queue.
    pub(crate) fn slash_forfeitures(
        base: SettlementStateRecord,
        next: SettlementStateRecord,
        slash_forfeiture_update: StateUpdate,
        slash_forfeiture_expiry_update: OrderedIndexUpdate,
    ) -> Self {
        Self {
            base,
            next,
            anchor_update: None,
            member_update: None,
            ready_update: None,
            stake_pool_update: None,
            slash_forfeiture_update: Some(slash_forfeiture_update),
            slash_forfeiture_expiry_update: Some(slash_forfeiture_expiry_update),
            paid_work_receipt_ids: None,
        }
    }

    /// A transition that advances the compact work-reward receipt accumulator.
    pub(crate) fn paid_work_receipts(
        base: SettlementStateRecord,
        next: SettlementStateRecord,
        receipts: &[PaidWorkReceipt],
        chain_id: Hash384,
    ) -> Self {
        Self {
            base,
            next,
            anchor_update: None,
            member_update: None,
            ready_update: None,
            stake_pool_update: None,
            slash_forfeiture_update: None,
            slash_forfeiture_expiry_update: None,
            paid_work_receipt_ids: Some(
                receipts
                    .iter()
                    .map(|receipt| receipt.id(chain_id))
                    .collect(),
            ),
        }
    }

    pub(crate) fn stake_pool_update(&self) -> Option<&StateUpdate> {
        self.stake_pool_update.as_ref()
    }

    pub(crate) fn slash_forfeiture_update(&self) -> Option<&StateUpdate> {
        self.slash_forfeiture_update.as_ref()
    }

    pub(crate) fn slash_forfeiture_expiry_update(&self) -> Option<&OrderedIndexUpdate> {
        self.slash_forfeiture_expiry_update.as_ref()
    }

    pub(crate) fn paid_work_receipt_ids(&self) -> Option<&[Hash384]> {
        self.paid_work_receipt_ids.as_deref()
    }

    pub const fn base_record(&self) -> SettlementStateRecord {
        self.base
    }

    pub const fn record(&self) -> SettlementStateRecord {
        self.next
    }

    pub fn root(&self) -> Hash384 {
        self.next.commitment()
    }

    pub fn anchor_node_count(&self) -> usize {
        self.anchor_update
            .as_ref()
            .map_or(0, StateUpdate::node_count)
    }

    pub fn member_node_count(&self) -> usize {
        self.member_update
            .as_ref()
            .map_or(0, OrderedIndexUpdate::node_count)
    }

    /// Every authenticated node staged by this update.
    pub fn nodes(&self) -> Vec<(Hash384, Vec<u8>)> {
        let mut nodes: std::collections::BTreeMap<Hash384, Vec<u8>> =
            std::collections::BTreeMap::new();
        if let Some(update) = self.anchor_update() {
            nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        }
        if let Some(update) = self.member_update() {
            nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        }
        if let Some(update) = self.ready_update() {
            nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        }
        if let Some(update) = self.stake_pool_update() {
            nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        }
        if let Some(update) = self.slash_forfeiture_update() {
            nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        }
        if let Some(update) = self.slash_forfeiture_expiry_update() {
            nodes.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
        }
        nodes.into_iter().collect()
    }

    pub fn ready_node_count(&self) -> usize {
        self.ready_update
            .as_ref()
            .map_or(0, OrderedIndexUpdate::node_count)
    }

    pub(crate) fn anchor_update(&self) -> Option<&StateUpdate> {
        self.anchor_update.as_ref()
    }

    pub(crate) fn member_update(&self) -> Option<&OrderedIndexUpdate> {
        self.member_update.as_ref()
    }

    pub(crate) fn ready_update(&self) -> Option<&OrderedIndexUpdate> {
        self.ready_update.as_ref()
    }
}

impl WorkSubsidyClaim {
    pub(crate) const fn new(block_id: Hash384, subsidy_atoms: u128) -> Self {
        Self {
            block_id,
            subsidy_atoms,
        }
    }

    pub const fn block_id(self) -> Hash384 {
        self.block_id
    }

    pub const fn subsidy_atoms(self) -> u128 {
        self.subsidy_atoms
    }
}

impl ClosedAnchorSettlement {
    pub(crate) fn new(
        update: SettlementUpdate,
        closed_bucket_index: u32,
        claims: Vec<WorkSubsidyClaim>,
        accounting: EmissionAccounting,
    ) -> Self {
        Self {
            update,
            closed_bucket_index,
            claims,
            accounting,
        }
    }

    pub fn update(&self) -> &SettlementUpdate {
        &self.update
    }

    pub const fn closed_bucket_index(&self) -> u32 {
        self.closed_bucket_index
    }

    pub fn claims(&self) -> &[WorkSubsidyClaim] {
        &self.claims
    }

    /// Exact emission-accounting successor coupled to this anchor closure.
    pub fn accounting(&self) -> &EmissionAccounting {
        &self.accounting
    }

    pub fn into_parts(
        self,
    ) -> (
        SettlementUpdate,
        u32,
        Vec<WorkSubsidyClaim>,
        EmissionAccounting,
    ) {
        (
            self.update,
            self.closed_bucket_index,
            self.claims,
            self.accounting,
        )
    }
}

impl ReadyPayment {
    pub const fn readiness_height(self) -> u64 {
        self.readiness_height
    }

    pub const fn block_id(self) -> Hash384 {
        self.block_id
    }
}

impl ReadyPaymentBatch {
    pub fn update(&self) -> Option<&SettlementUpdate> {
        self.update.as_ref()
    }

    pub fn payments(&self) -> &[ReadyPayment] {
        &self.payments
    }

    pub fn into_parts(self) -> (Option<SettlementUpdate>, Vec<ReadyPayment>) {
        (self.update, self.payments)
    }
}

impl SlashForfeitureRetirement {
    pub fn update(&self) -> Option<&SettlementUpdate> {
        self.update.as_ref()
    }

    pub fn records(&self) -> &[SlashForfeitureRecord] {
        &self.records
    }

    pub fn into_parts(self) -> (Option<SettlementUpdate>, Vec<SlashForfeitureRecord>) {
        (self.update, self.records)
    }
}
