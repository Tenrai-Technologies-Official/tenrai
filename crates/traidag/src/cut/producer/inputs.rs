use super::PrefixExecution;
use crate::tsp2::chain::{Tsp2AdmittedTransfer, Tsp2ChainState};
use crate::tsp2::class_admission::{Tsp2AdmittedEnter, Tsp2AdmittedExit};
use crate::tsp2::cut_items::{
    Tsp2CutItems, Tsp2CutItemsError, Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId,
};
use crate::{
    ActiveCommittee, AvailabilityQueue, AvailabilityQueueEntry, CutTransitionProof,
    DaaControllerStateRecord, EmissionAccountingRecord, EmissionStateRecord, EpochState,
    FinalizedAnchorIndex, ParentPrecommitReceipt, PosState, ProposerPriorityState, RegisteredWork,
    RegistrationQueue, ResolvedFinalizedState, RuleSchedule, SettlementStateRecord, StakeShare,
    WorkHeader,
};
use tenrai_primitives::{Hash384, params::rule_set::RuleSetParameters};

/// Finalized state one cut is produced from. The cut follows the rules of its own height; when an
/// upgrade activates with it, the records below are still what the rules before committed.
pub struct CutInputs<'a, R>
where
    R: crate::patricia::NodeReader,
{
    pub rules: RuleSchedule,
    pub predecessor: ResolvedFinalizedState,
    pub predecessor_daa: DaaControllerStateRecord,
    pub predecessor_emission: EmissionStateRecord,
    pub predecessor_accounting: EmissionAccountingRecord,
    pub predecessor_settlement: SettlementStateRecord,
    pub predecessor_epoch_state: EpochState,
    pub predecessor_stake: PosState,
    pub predecessor_priority: ProposerPriorityState,
    pub outgoing_committee: &'a ActiveCommittee,
    pub incoming_committee: &'a ActiveCommittee,
    /// Precommits of `predecessor` from members its attendance slot has not credited yet; the
    /// cut credits exactly these, so no node's own certificate of that height decides anything.
    pub parent_precommit_receipt: ParentPrecommitReceipt,
    pub transition_proof: CutTransitionProof,
    pub availability_outcome_id: Hash384,
    pub availability_certificate_id: Hash384,
    pub queue: &'a RegistrationQueue,
    pub predecessor_availability_queue: &'a AvailabilityQueue,
    /// The work the certified availability outcome of this height admits; it may be registered
    /// in this cut and then never enters the queue below.
    pub availability_admitted: &'a [AvailabilityQueueEntry],
    pub availability_queue: &'a AvailabilityQueue,
    pub anchors: &'a FinalizedAnchorIndex,
    pub execution: PrefixExecution<'a, R>,
    pub registrations: Vec<WorkRegistration>,
    pub stake_payouts: StakePayouts,
    /// The private stage, exactly when the rules of this cut run private transfers.
    pub private: Option<PrivateCutInputs<'a>>,
    pub reader: &'a R,
}

pub struct PrivateCutInputs<'a> {
    /// The TSP-2 state of the predecessor; none at the cut that starts private transfers.
    pub predecessor: Option<&'a Tsp2ChainState>,
    /// The batch the proposal names, already verified by this node.
    pub transfers: Vec<&'a Tsp2AdmittedTransfer>,
    pub enters: Vec<&'a Tsp2AdmittedEnter>,
    pub exits: Vec<&'a Tsp2AdmittedExit>,
    /// The recipient registrations, each verified by this node; they run by ascending identifier.
    pub registrations: Vec<&'a crate::tsp2::class_admission::Tsp2AdmittedRegistration>,
}

impl PrivateCutInputs<'_> {
    /// The canonical bytes of every item, as a node keeps and serves them.
    pub fn item_bytes(&self) -> Vec<(Tsp2ItemId, Vec<u8>)> {
        let statement = |class, digest| Tsp2ItemId::Statement(Tsp2StatementId { class, digest });
        self.registrations
            .iter()
            .map(|registration| {
                (
                    Tsp2ItemId::Registration(registration.id()),
                    registration.encode(),
                )
            })
            .chain(self.transfers.iter().map(|transfer| {
                (
                    statement(Tsp2StatementClass::Transfer, transfer.statement_digest()),
                    transfer.artifact_bytes(),
                )
            }))
            .chain(self.enters.iter().map(|enter| {
                (
                    statement(Tsp2StatementClass::Enter, enter.statement_digest()),
                    enter.frame_bytes(),
                )
            }))
            .chain(self.exits.iter().map(|exit| {
                (
                    statement(Tsp2StatementClass::Exit, exit.statement_digest()),
                    exit.frame_bytes(),
                )
            }))
            .collect()
    }

    /// The items as the proposal of this cut names them.
    pub fn items(&self) -> Result<Tsp2CutItems, Tsp2CutItemsError> {
        let id = |class, digest| Tsp2StatementId { class, digest };
        let mut statements: Vec<Tsp2StatementId> = self
            .transfers
            .iter()
            .map(|transfer| id(Tsp2StatementClass::Transfer, transfer.statement_digest()))
            .chain(
                self.enters
                    .iter()
                    .map(|enter| id(Tsp2StatementClass::Enter, enter.statement_digest())),
            )
            .chain(
                self.exits
                    .iter()
                    .map(|exit| id(Tsp2StatementClass::Exit, exit.statement_digest())),
            )
            .collect();
        statements.sort_unstable();
        let mut registrations: Vec<_> = self
            .registrations
            .iter()
            .map(|registration| registration.id())
            .collect();
        registrations.sort_unstable();
        Tsp2CutItems::new(registrations, statements)
    }
}

/// Work entering the queue in this cut, with the header its status record needs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkRegistration {
    pub registered: RegisteredWork,
    pub header: WorkHeader,
}

/// The pool closure bound to one finalized cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakePoolClosure {
    pub interval: u64,
    pub total_weight: u128,
    pub position_count: u32,
}

/// The stake settlement step of this cut, reproducible by every validator from committed state.
#[derive(Clone, Debug, Default)]
pub struct StakePayouts {
    /// Set on the final cut of an accounting interval.
    pub closing: Option<StakePoolClosure>,
    /// The frozen pool this cut pays, if any.
    pub payout_interval: Option<u64>,
    /// Rules frozen with the pool source for this payout.
    pub payout_rule_set: Option<RuleSetParameters>,
    pub shares: Vec<StakeShare>,
    /// Source positions consumed by this payout step, including zero shares.
    pub payout_positions: u32,
    /// The interval these shares finish, if they finish one.
    pub settles_pool: Option<u64>,
}
