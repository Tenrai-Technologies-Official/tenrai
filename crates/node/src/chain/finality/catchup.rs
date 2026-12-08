use super::super::{
    engine::{CutCandidateBuild, CutEngineError, PreparedProposalCandidate},
    work_pool::WorkPoolError,
};
use super::proposal_checks::CheckFailure;
use super::{
    FinalityActor, FinalityError, MAX_CERTIFIED_CATCHUP_CERTIFICATES, MAX_FAILED_CHECKS,
    MAX_PREPARED_PROPOSALS, MAX_STALE_PROPOSAL_CACHE,
};
use crate::p2p::consensus::ConsensusMessage;
use std::cmp::Ordering;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    Certificate, ProposalEnvelope, ProposalEnvelopeLimits, RoundError, VotePhase, nil_value,
};

impl FinalityActor {
    pub(super) fn admit_proposal(
        &mut self,
        envelope: ProposalEnvelope,
    ) -> Result<(), FinalityError> {
        self.admit_proposal_with(envelope, None)
    }

    /// `built` is the cut the local proposer just produced for this envelope.
    pub(super) fn admit_proposal_with(
        &mut self,
        envelope: ProposalEnvelope,
        built: Option<CutCandidateBuild>,
    ) -> Result<(), FinalityError> {
        let started = std::time::Instant::now();
        let cpu_started = tenrai_platform::thread_cpu_time();
        let mut timing = tracing::enabled!(
            target: "tenrai_node::finality_timing",
            tracing::Level::DEBUG
        )
        .then(|| super::super::engine::StepClock::new(started));
        let candidate_id = envelope.candidate().id();
        if let Some(certificate) =
            self.certified_catchup_certificate(candidate_id, envelope.proposal().body().view())
        {
            return self.admit_certified_catchup_proposal(envelope, certificate);
        }
        match self
            .round()
            .validate_proposal(envelope.proposal(), envelope.polc())
        {
            Ok(()) => {}
            Err(RoundError::FutureView) => {
                self.round()
                    .validate_future_proposal(envelope.proposal(), envelope.polc())?;
                self.validate_certified_availability_receipt(envelope.availability_receipt())?;
                self.defer_message(ConsensusMessage::Proposal(Box::new(envelope)))?;
                return Ok(());
            }
            Err(RoundError::StaleView) => return self.retain_stale_proposal(envelope),
            Err(error) => return Err(error.into()),
        }
        match self.round().validate_proposal_slot(envelope.proposal()) {
            Ok(()) | Err(RoundError::DuplicateProposal) => {}
            Err(error) => return Err(error.into()),
        }
        self.validate_certified_availability_receipt(envelope.availability_receipt())?;
        if let Some(timing) = &mut timing {
            timing.done("verify");
        }

        if !self.prepared.contains_key(&candidate_id)
            && self.prepared.len() >= MAX_PREPARED_PROPOSALS
        {
            return Err(FinalityError::ProposalCacheFull);
        }
        let mut ran = false;
        let fresh = if self.holds_cut_of(&envelope)? {
            None
        } else {
            let prepared = match built {
                Some(build) => build.into_prepared(envelope.clone())?,
                None => {
                    if self.check_elsewhere(&envelope)? {
                        return Ok(());
                    }
                    ran = true;
                    match self.run_proposed_cut(&envelope)? {
                        Some(prepared) => prepared,
                        None => return Ok(()),
                    }
                }
            };
            if prepared.candidate().id() != candidate_id {
                return Err(FinalityError::MissingPreparedProposal);
            }
            Some(prepared)
        };

        if let Some(timing) = &mut timing {
            timing.done("prepare");
        }
        let chain = self.chain()?;
        let limits = ProposalEnvelopeLimits::for_rules(chain.rules())?;
        chain.store().record_prepared_proposal(&envelope, limits)?;

        let previous_valid = self.round().valid_value();
        let mut next_round = self.round().clone();
        match next_round.admit_validated_proposal(envelope.proposal().clone(), envelope.polc()) {
            Ok(()) => {}
            Err(RoundError::DuplicateProposal) => {
                // A retry may need work that was unavailable on the first attempt.
                if let Some(prepared) = fresh {
                    self.prepared.entry(candidate_id).or_insert(prepared);
                }
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
        self.round = Some(next_round);
        match fresh {
            Some(prepared) => {
                self.prepared.insert(candidate_id, prepared);
            }
            None => {
                if let Some(held) = self.prepared.get_mut(&candidate_id) {
                    held.replace_envelope(envelope.clone());
                }
            }
        }
        if self.round().valid_value() != previous_valid {
            self.persist_view_recovery()?;
        }
        self.blocked_certificates.remove(&candidate_id);
        let body = envelope.proposal().body();
        if let Some(timing) = &mut timing {
            timing.done("journal_and_admit");
            tracing::debug!(
                target: "tenrai_node::finality_timing",
                height = body.height(),
                view = body.view(),
                candidate = %candidate_id,
                ran,
                phases_ms = %timing.report(),
                "finality proposal admitted"
            );
        }
        tracing::debug!(
            height = body.height(),
            view = body.view(),
            ran,
            millis = started.elapsed().as_millis(),
            cpu = crate::chain::engine::cpu_millis_since(cpu_started),
            "finality proposal accepted"
        );
        Ok(())
    }

    /// A cut this validator already ran on the current head serves every proposal that names it.
    fn holds_cut_of(&self, envelope: &ProposalEnvelope) -> Result<bool, FinalityError> {
        match self.prepared.get(&envelope.candidate().id()) {
            Some(held) if held.carries(envelope) => Ok(!self.head_changed(held.predecessor())?),
            _ => Ok(false),
        }
    }

    /// Asks the node's relay for the private items a proposal at this round's height names.
    fn want_private_items(&self, error: &FinalityError) {
        let Some(items) = error.missing_private_items() else {
            return;
        };
        let height = self.round().context().height();
        let noted = self.with_engine_read(|engine| {
            engine.want_private_items(items, height);
            Ok(())
        });
        if let Err(error) = noted {
            tracing::debug!(%error, "the wanted private items could not be noted");
        }
    }

    /// Hands the replay of a proposal to the proposal thread and defers the proposal until it
    /// is done; true when it waits there. False only for an actor without proposal checks, as
    /// tests drive one alone: the caller then replays the proposal itself. A proposal that finds
    /// no thread or no room waits deferred until a check ends or a new thread takes the checks;
    /// the service never replays it itself, so a replay that hangs cannot hold finality.
    fn check_elsewhere(&mut self, envelope: &ProposalEnvelope) -> Result<bool, FinalityError> {
        if self.proposal_checks.is_none() {
            return Ok(false);
        }
        self.watch_proposal_checks();
        let head = self.observed_head;
        let key = (envelope.candidate().id(), head.cut_id());
        if let Some(reason) = self.failed_checks.get(&key) {
            return Err(FinalityError::ProposalReplayFailed(reason.clone()));
        }
        if !self.checking.contains(&key) {
            let room = self
                .proposal_checks
                .as_mut()
                .is_some_and(|checks| checks.has_room(head));
            let submitted = room && {
                let (at, asked) = (std::panic::Location::caller(), std::time::Instant::now());
                let builder = {
                    let engine = self
                        .engine
                        .read()
                        .map_err(|_| FinalityError::LockPoisoned)?;
                    let granted = std::time::Instant::now();
                    let builder = engine.builder();
                    drop(engine);
                    super::super::engine::note_engine_lock(at, asked, granted);
                    builder?
                };
                let check = super::proposal_checks::Check {
                    builder,
                    envelope: envelope.clone(),
                    head,
                };
                self.proposal_checks
                    .as_mut()
                    .is_some_and(|checks| checks.submit(check))
            };
            if submitted {
                self.checking.insert(key);
            } else {
                self.checks_waiting = true;
            }
        }
        self.defer_message(ConsensusMessage::Proposal(Box::new(envelope.clone())))?;
        Ok(true)
    }

    /// Gives up a proposal thread whose check hangs. The checks it held are asked for again on
    /// the new thread, from the proposals still deferred. When a second thread hangs as well
    /// while the first one still does, no thread is added and proposals wait: the watchdog, which
    /// reads the threads on its own, stops the node for a restart once that lasts.
    pub(super) fn watch_proposal_checks(&mut self) {
        use super::proposal_checks::Watched;
        let Some(checks) = self.proposal_checks.as_mut() else {
            return;
        };
        match checks.watch() {
            Watched::Fine | Watched::Stalled => {}
            Watched::MovedToNewThread => {
                self.checking.clear();
                self.checks_waiting = false;
                self.retry_deferred();
            }
        }
    }

    /// Takes the replay of a proposal from the proposal thread. Only a check this actor still
    /// waits for, on the head it still has, counts: a late one changes nothing. A cut that ran
    /// is kept as if the service had run it and the deferred proposal is admitted again, so the
    /// round votes only after the full replay; one that failed is rejected as the service would
    /// have rejected it, and not replayed again on this head.
    pub(super) fn finish_proposal_check(
        &mut self,
        checked: super::proposal_checks::CheckedProposal,
    ) -> Result<(), FinalityError> {
        // A thread given up on may still end its check; only the current thread's results count.
        if !self
            .proposal_checks
            .as_ref()
            .is_some_and(|checks| checks.ran(checked.generation))
        {
            return Ok(());
        }
        // A check ended, so a proposal that found no room may find it now.
        if std::mem::take(&mut self.checks_waiting) {
            self.retry_deferred();
        }
        let key = checked.key();
        if !self.checking.remove(&key) || self.head_changed(checked.head)? {
            return Ok(());
        }
        let candidate_id = key.0;
        match checked.result {
            Ok(prepared) => {
                if prepared.candidate().id() != candidate_id {
                    return Err(FinalityError::MissingPreparedProposal);
                }
                // A certified cut is installed from its replay, so it takes the place of others.
                if self.certified_catchup.contains_key(&candidate_id)
                    && !self.prepared.contains_key(&candidate_id)
                    && self.prepared.len() >= MAX_PREPARED_PROPOSALS
                {
                    self.prepared.clear();
                    self.blocked_certificates.clear();
                }
                if self.prepared.contains_key(&candidate_id)
                    || self.prepared.len() < MAX_PREPARED_PROPOSALS
                {
                    self.prepared.entry(candidate_id).or_insert(prepared);
                }
                self.retry_deferred();
            }
            // A newer head was asked for meanwhile; its own checks follow.
            Err(CheckFailure::Skipped) => {}
            // The proposal stays deferred until its work arrives, as in the service's replay.
            Err(CheckFailure::Engine(CutEngineError::Pool(WorkPoolError::MissingArtifact))) => {}
            Err(CheckFailure::Engine(CutEngineError::HeadMoved)) => self.rebase()?,
            Err(CheckFailure::Engine(error)) => {
                let error = FinalityError::from(error);
                if error.missing_private_items().is_some() {
                    self.want_private_items(&error);
                    return Ok(());
                }
                if error.requires_finality_halt() {
                    return Err(error);
                }
                self.reject_checked(key, &checked.envelope, error.to_string());
            }
            Err(CheckFailure::Panicked) => {
                let reason = "the replay of the proposed cut panicked".to_owned();
                self.reject_checked(key, &checked.envelope, reason);
            }
        }
        Ok(())
    }

    /// Drops the deferred proposal and remembers why, so a repeated delivery on this head is
    /// rejected without another replay.
    fn reject_checked(
        &mut self,
        key: (Hash384, Hash384),
        envelope: &ProposalEnvelope,
        reason: String,
    ) {
        if self.failed_checks.len() >= MAX_FAILED_CHECKS {
            self.failed_checks.clear();
        }
        tracing::debug!(candidate = %key.0, %reason, "proposed cut rejected");
        self.failed_checks.insert(key, reason);
        self.forget_deferred(&ConsensusMessage::Proposal(Box::new(envelope.clone())));
    }

    /// Runs a proposed cut on a copy of the engine; `None` when it has to wait or the head moved.
    pub(super) fn run_proposed_cut(
        &mut self,
        envelope: &ProposalEnvelope,
    ) -> Result<Option<PreparedProposalCandidate>, FinalityError> {
        // Use the head on which this round opened.
        // Sync may already have installed the cut being considered here.
        let expected_head = self.observed_head;
        match self.with_engine_copy(|engine| engine.prepare_proposal_candidate(envelope.clone())) {
            Ok(prepared) => Ok(Some(prepared)),
            Err(FinalityError::Engine(CutEngineError::Pool(WorkPoolError::MissingArtifact))) => {
                self.defer_message(ConsensusMessage::Proposal(Box::new(envelope.clone())))?;
                Ok(None)
            }
            Err(FinalityError::Engine(CutEngineError::HeadMoved)) => {
                self.rebase()?;
                Ok(None)
            }
            Err(error) if error.missing_private_items().is_some() => {
                // Fetch the missing work before retrying the proposal.
                self.want_private_items(&error);
                self.defer_message(ConsensusMessage::Proposal(Box::new(envelope.clone())))?;
                Ok(None)
            }
            Err(error) => {
                if self.head_changed(expected_head)? {
                    self.rebase()?;
                    return Ok(None);
                }
                Err(error)
            }
        }
    }

    pub(super) fn admit_certificate(
        &mut self,
        certificate: Certificate,
    ) -> Result<(), FinalityError> {
        match self.round().validate_certificate(&certificate) {
            Ok(()) => {
                for (held, certified) in self.round().contradicted_by(&certificate) {
                    self.note_equivocation(&held, &certified);
                }
                self.ensure_active_certificate_matches_catchup(&certificate)?;
                let previous_valid = self.round().valid_value();
                self.round
                    .as_mut()
                    .expect("active finality round")
                    .admit_certificate(certificate)?;
                if self.round().valid_value() != previous_valid {
                    self.persist_view_recovery()?;
                }
                Ok(())
            }
            Err(RoundError::FutureView) => {
                self.round().validate_stale_certificate(&certificate)?;
                self.ensure_active_certificate_matches_catchup(&certificate)?;
                let body = certificate.body();
                self.certified_future_view = Some(
                    self.certified_future_view
                        .map_or(body.view(), |view| view.max(body.view())),
                );
                for signed in certificate.signatures() {
                    if signed.signer_index != self.seat.signer_index {
                        self.future_view_progress
                            .entry(signed.signer_index)
                            .and_modify(|view| *view = (*view).max(body.view()))
                            .or_insert(body.view());
                    }
                }
                if self.round().retains_view(body.view()) {
                    self.defer_message(ConsensusMessage::Certificate(certificate))?;
                } else {
                    self.ingress_needs_retry = true;
                }
                Ok(())
            }
            Err(RoundError::StaleView) => self.admit_certified_catchup(certificate),
            Err(error) => Err(error.into()),
        }
    }

    fn admit_certified_catchup(&mut self, certificate: Certificate) -> Result<(), FinalityError> {
        self.round().validate_stale_certificate(&certificate)?;
        let body = certificate.body();
        if body.phase() != VotePhase::Precommit || body.value_digest() == nil_value() {
            return Ok(());
        }
        let candidate_id = body.value_digest();
        if self
            .round()
            .certified_precommit_value()
            .is_some_and(|active| active != candidate_id)
        {
            return Err(FinalityError::ConflictingCertifiedCut);
        }
        if !self.certified_catchup.is_empty() && !self.certified_catchup.contains_key(&candidate_id)
        {
            return Err(FinalityError::ConflictingCertifiedCut);
        }
        let view = body.view();
        let key = (candidate_id, view);
        let pairs_with_proposal = self.stale_proposals.contains_key(&key);
        let certificates = self.certified_catchup.entry(candidate_id).or_default();
        match certificates.get(&view) {
            Some(existing) if existing == &certificate => {}
            Some(existing) if certificate_precedes(&certificate, existing) => {
                certificates.insert(view, certificate);
            }
            Some(_) => {}
            None if certificates.len() < MAX_CERTIFIED_CATCHUP_CERTIFICATES => {
                certificates.insert(view, certificate);
            }
            None if pairs_with_proposal => {
                let discard = certificates
                    .iter()
                    .max_by(|(_, left), (_, right)| certificate_order(left, right))
                    .map(|(view, _)| *view)
                    .expect("full catch-up certificate set has an entry");
                certificates.remove(&discard);
                certificates.insert(view, certificate);
            }
            None => {
                self.ingress_needs_retry = true;
                return Ok(());
            }
        }
        let certificate = self
            .certified_catchup_certificate(candidate_id, view)
            .expect("accepted certified catch-up entry");
        if let Some(envelope) = self.stale_proposals.remove(&key)
            && let Err(error) = self.admit_certified_catchup_proposal(envelope, certificate)
        {
            if error.requires_finality_halt() {
                return Err(error);
            }
            tracing::debug!(%error, "cached proposal rejected during certified catch-up");
        }
        Ok(())
    }

    fn ensure_active_certificate_matches_catchup(
        &self,
        certificate: &Certificate,
    ) -> Result<(), FinalityError> {
        let body = certificate.body();
        if body.phase() != VotePhase::Precommit || body.value_digest() == nil_value() {
            return Ok(());
        }
        if self
            .round()
            .certified_precommit_value()
            .is_some_and(|value| value != body.value_digest())
        {
            return Err(FinalityError::ConflictingCertifiedCut);
        }
        if !self.certified_catchup.is_empty()
            && !self.certified_catchup.contains_key(&body.value_digest())
        {
            return Err(FinalityError::ConflictingCertifiedCut);
        }
        Ok(())
    }

    fn retain_stale_proposal(&mut self, envelope: ProposalEnvelope) -> Result<(), FinalityError> {
        self.round()
            .validate_stale_proposal_context(envelope.proposal(), envelope.polc())?;
        let candidate_id = envelope.candidate().id();
        let view = envelope.proposal().body().view();
        if let Some(certificate) = self.certified_catchup_certificate(candidate_id, view) {
            return self.admit_certified_catchup_proposal(envelope, certificate);
        }
        self.validate_certified_availability_receipt(envelope.availability_receipt())?;
        let key = (candidate_id, view);
        if let Some(existing) = self.stale_proposals.get(&key) {
            // The relay must be able to redeliver a different envelope once the proof arrives.
            self.ingress_needs_retry |= existing != &envelope;
            return Ok(());
        }
        if self.stale_proposals.len() >= MAX_STALE_PROPOSAL_CACHE {
            self.ingress_needs_retry = true;
            return Ok(());
        }
        self.stale_proposals.insert(key, envelope);
        Ok(())
    }

    fn admit_certified_catchup_proposal(
        &mut self,
        envelope: ProposalEnvelope,
        certificate: Certificate,
    ) -> Result<(), FinalityError> {
        let body = certificate.body();
        if body.height() != envelope.candidate().commitment().height()
            || body.value_digest() != envelope.candidate().id()
        {
            return Err(FinalityError::ConflictingCertifiedCut);
        }
        self.round().validate_certified_stale_proposal(
            envelope.proposal(),
            envelope.polc(),
            &certificate,
        )?;
        self.validate_certified_availability_receipt(envelope.availability_receipt())?;
        if self.holds_cut_of(&envelope)? {
            if let Some(held) = self.prepared.get_mut(&body.value_digest()) {
                held.replace_envelope(envelope);
            }
            return Ok(());
        }
        if self.check_elsewhere(&envelope)? {
            return Ok(());
        }
        let expected_head = self.observed_head;
        let copy = envelope.clone();
        let prepared = match self.with_engine_copy(|engine| engine.prepare_proposal_candidate(copy))
        {
            Ok(prepared) => prepared,
            Err(FinalityError::Engine(CutEngineError::HeadMoved)) => {
                self.rebase()?;
                return Ok(());
            }
            Err(error) if error.is_missing_work() => {
                self.defer_message(ConsensusMessage::Proposal(Box::new(envelope)))?;
                return Ok(());
            }
            Err(error) if error.missing_private_items().is_some() => {
                // A certified proposal can still be missing local items.
                // Fetch them from peers before retrying it.
                self.want_private_items(&error);
                self.defer_message(ConsensusMessage::Proposal(Box::new(envelope)))?;
                return Ok(());
            }
            Err(error) => {
                if self.head_changed(expected_head)? {
                    self.rebase()?;
                    return Ok(());
                }
                return Err(error);
            }
        };
        let candidate_id = prepared.candidate().id();
        if candidate_id != body.value_digest() {
            return Err(FinalityError::MissingPreparedProposal);
        }
        if !self.prepared.contains_key(&candidate_id)
            && self.prepared.len() >= MAX_PREPARED_PROPOSALS
        {
            self.prepared.clear();
            self.blocked_certificates.clear();
        }
        self.prepared.insert(candidate_id, prepared);
        Ok(())
    }

    pub(super) fn ready_certified_catchup(&self) -> Option<Certificate> {
        let (candidate_id, certificates) = self.certified_catchup.iter().next()?;
        self.prepared.contains_key(candidate_id).then(|| {
            certificates
                .values()
                .min_by(|left, right| certificate_order(left, right))
                .expect("nonempty catch-up certificate map")
                .clone()
        })
    }

    fn certified_catchup_certificate(
        &self,
        candidate_id: Hash384,
        view: u64,
    ) -> Option<Certificate> {
        self.certified_catchup
            .get(&candidate_id)
            .and_then(|certificates| certificates.get(&view))
            .cloned()
    }
}

fn certificate_order(left: &Certificate, right: &Certificate) -> Ordering {
    if certificate_precedes(left, right) {
        Ordering::Less
    } else if certificate_precedes(right, left) {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

fn certificate_precedes(candidate: &Certificate, current: &Certificate) -> bool {
    candidate.body().view() < current.body().view()
        || (candidate.body().view() == current.body().view()
            && candidate.encode() < current.encode())
}

#[cfg(test)]
#[path = "catchup_tests.rs"]
mod tests;
