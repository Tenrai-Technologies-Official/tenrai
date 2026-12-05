use super::super::{
    engine::CutEngineError,
    holdings::{HoldingsBook, SilentMembers},
};
use super::{FinalityActor, FinalityError};
use crate::p2p::{
    availability::{AvailabilityChannelError, AvailabilityMessage, AvailabilityOutbound},
    host::NodeHost,
};
use rand_core::{OsRng, RngCore};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, AvailabilityCertificate, AvailabilityOutcome, AvailabilityOutcomeContext,
    AvailabilityProposal, AvailabilityProposalBody, AvailabilityReceipt, AvailabilityVote,
    AvailabilityVoteBody, AvailabilityVotePhase, FinalizedHead, RoundState,
};
use tenrai_traidag_storage::{AvailabilityProposalIntentSlot, AvailabilitySignerSafetyStoreError};

mod votes;
pub(in crate::chain::finality) use votes::*;

pub(super) const MAX_PENDING_OUTBOUND: usize = 128;
const MAX_DEFERRED_VOTES: usize = 128;
// Deduplication hints only: the durable voted-work store retains every custody obligation.
const MAX_KEPT_WORK_HINTS: usize = 4_096;

/// Committee successors that send the proposer receipts before it asks.
/// Other nodes can answer when a proposal requests a receipt.
pub(super) const RECEIPT_HELPERS: u32 = 3;

/// Validator-local certification state kept outside the canonical cut state.
pub(super) struct AvailabilityActor {
    pub(super) head: Option<FinalizedHead>,
    context: Option<AvailabilityOutcomeContext>,
    committee: Option<ActiveCommittee>,
    view: Option<u64>,
    pub(super) proposal: Option<AvailabilityProposal>,
    deferred_proposal: Option<AvailabilityProposal>,
    deferred_receipt: Option<AvailabilityReceipt>,
    pub(super) proposal_conflicted: bool,
    pub(super) votes: BTreeMap<u32, AvailabilityVote>,
    pub(super) deferred_votes: BTreeMap<u32, AvailabilityVote>,
    certified: bool,
    pub(super) pending_outbound: VecDeque<AvailabilityOutbound>,
    outbound_ids: BTreeSet<Hash384>,
    /// Members that have this node's receipt for the open height.
    pub(super) receipt_sent: BTreeSet<u32>,
    /// Proposers that asked for a receipt by proposing availability, by view.
    pub(super) receipt_asked: BTreeSet<(u32, u64)>,
    /// The pool keeps the blocks of a waiting proposal; this frees them once none waits.
    wants_work: bool,
    /// Blocks whose work went to disk with a vote at the open height.
    pub(super) kept_work: BTreeSet<Hash384>,
    /// Member reports used to select work already held by a quorum.
    holdings: Arc<Mutex<HoldingsBook>>,
    /// Members whose missing votes let a local proposal fail, chosen last for a while.
    silent: SilentMembers,
    /// The members the local proposal of the open view was built on.
    own_proposal: Option<BTreeSet<u32>>,
}

impl AvailabilityActor {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_holdings(Arc::default())
    }

    pub(super) fn with_holdings(holdings: Arc<Mutex<HoldingsBook>>) -> Self {
        Self {
            head: None,
            context: None,
            committee: None,
            view: None,
            proposal: None,
            deferred_proposal: None,
            deferred_receipt: None,
            proposal_conflicted: false,
            votes: BTreeMap::new(),
            deferred_votes: BTreeMap::new(),
            certified: false,
            pending_outbound: VecDeque::new(),
            outbound_ids: BTreeSet::new(),
            receipt_sent: BTreeSet::new(),
            receipt_asked: BTreeSet::new(),
            wants_work: false,
            kept_work: BTreeSet::new(),
            holdings,
            silent: SilentMembers::default(),
            own_proposal: None,
        }
    }

    pub(super) fn is_active(&self) -> bool {
        self.context.is_some()
    }

    /// Work the waiting availability and finality proposals name and this node does not hold,
    /// and the members that hold it: each proposer, and every signer of a receipt.
    pub(super) fn missing_work(
        &mut self,
        finality: &FinalityActor,
    ) -> Result<(Vec<Hash384>, Vec<Hash384>), FinalityError> {
        let holders = self.missing_work_holders(finality);
        let named = self
            .deferred_proposal
            .iter()
            .map(AvailabilityProposal::outcome)
            .chain(
                self.deferred_receipt
                    .iter()
                    .map(AvailabilityReceipt::outcome),
            )
            .flat_map(|outcome| outcome.descriptors())
            .map(|descriptor| descriptor.block_id())
            .chain(finality.deferred_proposal_work())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        if named.is_empty() {
            if std::mem::take(&mut self.wants_work) {
                finality.want_work(Vec::new())?;
            }
            return Ok((Vec::new(), Vec::new()));
        }
        self.wants_work = true;
        Ok((finality.want_work(named)?, holders))
    }

    fn missing_work_holders(&self, finality: &FinalityActor) -> Vec<Hash384> {
        let Some(committee) = self.committee.as_ref() else {
            return Vec::new();
        };
        let receipts = self
            .deferred_receipt
            .iter()
            .chain(finality.deferred_proposal_receipts());
        self.deferred_proposal
            .iter()
            .map(AvailabilityProposal::proposer_index)
            .chain(receipts.flat_map(|receipt| {
                std::iter::once(receipt.proposal().proposer_index()).chain(
                    receipt
                        .certificate()
                        .signatures()
                        .iter()
                        .map(|signed| signed.signer_index),
                )
            }))
            .filter_map(|index| Some(committee.validator(index)?.validator_id))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub(super) fn summary(&self) -> String {
        format!(
            "proposal={} waiting_for_data={} votes={} deferred_votes={} certified={}",
            self.proposal.is_some(),
            self.deferred_proposal.is_some() || self.deferred_receipt.is_some(),
            self.votes.len(),
            self.deferred_votes.len(),
            self.certified,
        )
    }

    /// Drives the elected leader and votes only for its signed proposal.
    pub(super) fn drive(&mut self, finality: &mut FinalityActor) -> Result<(), FinalityError> {
        self.reconcile(finality)?;
        if !finality.is_active() {
            return Ok(());
        }
        if finality.availability_receipt.is_some() {
            return self.deliver_receipt(finality);
        }
        if let Some(receipt) = self.deferred_receipt.take()
            && let Err(error) = self.admit_receipt(finality, receipt)
        {
            tracing::debug!(%error, "a waiting availability receipt was dropped");
        }
        if self.proposal_conflicted || finality.availability_receipt.is_some() {
            return Ok(());
        }

        self.certify_pending(finality)?;
        if finality.availability_receipt.is_some() {
            return Ok(());
        }

        let deferred = self.retry_deferred_proposal(finality)?;
        self.enqueue_all(deferred)?;
        if self.proposal.is_none()
            && self.deferred_proposal.is_none()
            && self.local_is_elected(finality)?
        {
            // Reserve room for the proposal, vote, and a one-member quorum receipt.
            if !self.has_outbound_capacity(3) {
                return Ok(());
            }
            let started = std::time::Instant::now();
            let (proposal, relied_on) = self.sign_local_proposal(finality)?;
            self.own_proposal = Some(relied_on);
            tracing::debug!(
                view = proposal.view(),
                blocks = proposal.outcome().descriptors().len(),
                millis = started.elapsed().as_millis(),
                "availability proposal signed"
            );
            // The next pass persists its work and casts the vote.
            let outbound = self.admit_proposal(finality, proposal.clone(), false)?;
            if self
                .proposal
                .as_ref()
                .is_some_and(|accepted| same_proposal_slot(accepted, &proposal))
            {
                self.enqueue_outbound(AvailabilityMessage::Proposal(proposal))?;
            }
            self.enqueue_all(outbound)?;
        } else if self.owes_own_vote(finality)
            && let Some(proposal) = self.proposal.clone()
        {
            let outbound = self.admit_proposal(finality, proposal, true)?;
            self.enqueue_all(outbound)?;
        }
        Ok(())
    }

    /// The held proposal still waits for this node's vote. Once the vote is cast the proposal is
    /// not checked again: a new head or view clears it in `reconcile`.
    pub(super) fn owes_own_vote(&self, finality: &FinalityActor) -> bool {
        self.proposal
            .as_ref()
            .is_some_and(|proposal| proposal.view() == finality.round().view())
            && !self.votes.contains_key(&finality.seat.signer_index)
    }

    pub(super) fn admit(
        &mut self,
        finality: &mut FinalityActor,
        message: AvailabilityMessage,
        allow_local_vote: bool,
    ) -> Result<(), FinalityError> {
        self.reconcile(finality)?;
        if !finality.is_active() {
            return Ok(());
        }
        if finality.availability_receipt.is_some() {
            // Deliver the first receipt to the proposer.
            if let AvailabilityMessage::Proposal(proposal) = &message {
                self.answer_proposer(finality, proposal)?;
            }
            return Ok(());
        }

        let outbound = match message {
            AvailabilityMessage::Proposal(proposal) => {
                self.admit_proposal(finality, proposal, allow_local_vote)?
            }
            AvailabilityMessage::Vote(vote) => self.admit_vote(finality, vote, allow_local_vote)?,
            AvailabilityMessage::Receipt(receipt) => {
                self.admit_receipt(finality, *receipt)?;
                Vec::new()
            }
        };
        self.enqueue_all(outbound)
    }

    /// The context of one head never changes, so it is read again only for a new head. Reading
    /// it waits for any cut install, and that wait used to hold the engine lock.
    fn receipt_context(
        &self,
        finality: &FinalityActor,
    ) -> Result<(FinalizedHead, AvailabilityOutcomeContext, ActiveCommittee), FinalityError> {
        let current = finality.checked_head()?;
        if let (Some(head), Some(context), Some(committee)) =
            (self.head, self.context, self.committee.as_ref())
            && head == current
        {
            return Ok((head, context, committee.clone()));
        }
        finality.with_engine_read(|engine| engine.availability_receipt_context())
    }

    pub(super) fn reconcile(&mut self, finality: &FinalityActor) -> Result<(), FinalityError> {
        if !finality.is_active() {
            self.clear();
            return Ok(());
        }

        let (head, context, committee) = self.receipt_context(finality)?;
        let round = finality.round();
        // Public sync can install a cut independently.
        // Reconcile the round before using its proposer or view.
        if round.context().height() != context.target_height() {
            self.clear();
            return Err(CutEngineError::HeadMoved.into());
        }
        if round.validator_set_id() != context.validator_set_id()
            || round.committee().validator_set_id() != committee.validator_set_id()
        {
            return Err(FinalityError::AvailabilityContext);
        }

        if self.head != Some(head) {
            self.head = Some(head);
            self.context = Some(context);
            self.committee = Some(committee);
            self.view = Some(round.view());
            self.clear_head_state();
            return Ok(());
        }
        if self.context != Some(context)
            || self
                .committee
                .as_ref()
                .is_none_or(|saved| saved != &committee)
        {
            return Err(FinalityError::AvailabilityContext);
        }
        // A height can stay open across many failed leaders.
        // Retry a receipt only within the view window for its signed request.
        self.receipt_asked
            .retain(|(_, view)| round.retains_view(*view));
        if self.view != Some(round.view()) {
            self.view = Some(round.view());
            self.clear_uncertified_view();
        }
        Ok(())
    }

    fn local_is_elected(&self, finality: &FinalityActor) -> Result<bool, FinalityError> {
        let round = finality.round();
        let local = round
            .committee()
            .validator(finality.seat.signer_index)
            .ok_or(FinalityError::AvailabilityContext)?;
        let abstained = self
            .holdings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .abstains_at(round.context().height());
        Ok(!abstained && round.expected_proposer(round.view())? == local.validator_id)
    }

    /// The proposal and the members besides this node whose holdings it was built on.
    fn sign_local_proposal(
        &self,
        finality: &FinalityActor,
    ) -> Result<(AvailabilityProposal, BTreeSet<u32>), FinalityError> {
        let context = self.context.ok_or(FinalityError::AvailabilityContext)?;
        let view = finality.round().view();
        let slot = AvailabilityProposalIntentSlot::from_context(context, view);
        let chain = finality.chain()?;
        let store = chain.store();
        let height = context.target_height();
        let (rules, limits) = (
            chain.rules().id_at(height),
            chain.rules().at(height).availability_batch_limits(),
        );
        let relied_on = std::cell::Cell::new(BTreeSet::new());
        let body =
            match store.availability_proposal_intent(rules, finality.seat.signer_index, slot)? {
                Some(intent) => AvailabilityProposalBody::from_bytes(intent.payload(), limits)?,
                None => {
                    let (local, now) = (finality.seat.signer_index, std::time::Instant::now());
                    let predecessor = context.predecessor_height();
                    // A predecessor precommit can count toward readiness
                    // while the member's height report is still in flight.
                    let signers = finality.finalized_signers(predecessor);
                    let can_vote = |member: u32, finalized: u64| {
                        finalized >= predecessor
                            || signers.is_some_and(|signers| signers.contains(&member))
                    };
                    let quorum = |committee: &ActiveCommittee, candidates: &[Hash384]| {
                        let held = self
                            .holdings
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .quorum_held(
                                committee,
                                local,
                                candidates,
                                can_vote,
                                &self.silent,
                                now,
                            )?;
                        relied_on.set(held.members);
                        Some(held.blocks)
                    };
                    let outcome = finality.with_engine_read(|engine| {
                        engine.build_local_availability_outcome(view, &quorum)
                    })?;
                    let body = AvailabilityProposalBody::new(outcome, view)?;
                    let intent = store.reserve_availability_proposal(
                        rules,
                        finality.seat.signer_index,
                        slot,
                        &body.encode(),
                    )?;
                    AvailabilityProposalBody::from_bytes(intent.payload(), limits)?
                }
            };
        if body.view() != view || body.outcome().context() != context {
            return Err(FinalityError::AvailabilityContext);
        }
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| FinalityError::Randomness)?;
        let proposal = AvailabilityProposal::sign_body(
            body,
            finality.seat.signer_index,
            &finality.seat.seed,
            randomness,
        )?;
        Ok((proposal, relied_on.take()))
    }

    fn admit_proposal(
        &mut self,
        finality: &mut FinalityActor,
        proposal: AvailabilityProposal,
        allow_local_vote: bool,
    ) -> Result<Vec<AvailabilityMessage>, FinalityError> {
        self.validate_current_proposal_identity(finality, &proposal)?;
        if self.proposal_conflicted {
            return Err(FinalityError::AvailabilityContext);
        }
        if self
            .proposal
            .as_ref()
            .is_some_and(|current| !same_proposal_slot(current, &proposal))
            || self
                .deferred_proposal
                .as_ref()
                .is_some_and(|current| !same_proposal_slot(current, &proposal))
        {
            self.abstain_from_conflicted_proposal();
            return Err(FinalityError::AvailabilityContext);
        }
        if let Err(error) = finality
            .with_engine_read(|engine| engine.validate_availability_outcome(proposal.outcome()))
        {
            if error.is_recoverable_availability_fault() {
                // Defer a proposal until its predecessor is installed.
                if self.deferred_proposal.is_none() && error.is_missing_work() {
                    tracing::debug!(%error, "availability proposal waits for local data");
                }
                self.deferred_proposal = Some(proposal);
                return Ok(Vec::new());
            }
            return Err(error);
        }
        let inserted = match self.proposal.as_ref() {
            Some(current) if same_proposal_slot(current, &proposal) => false,
            Some(_) => unreachable!("conflicting proposal slots were rejected above"),
            None => {
                tracing::debug!(
                    view = proposal.view(),
                    proposer = proposal.proposer_index(),
                    blocks = proposal.outcome().descriptors().len(),
                    "availability proposal accepted"
                );
                self.proposal = Some(proposal);
                self.deferred_proposal = None;
                true
            }
        };

        if inserted {
            self.admit_deferred_votes(finality, allow_local_vote)?;
        }
        if allow_local_vote {
            return self.vote_for_current_proposal(finality);
        }
        Ok(Vec::new())
    }
}
