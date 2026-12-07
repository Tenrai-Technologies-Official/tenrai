use super::*;
use crate::p2p::timings::ProposalGrace;

impl AttachedFinalityService {
    pub(super) fn drive_availability(
        &mut self,
        allow_local_vote: bool,
    ) -> Result<(), FinalityError> {
        if self.actor.is_installing() {
            return Ok(());
        }
        // Public sync can install a cut before its feed event arrives.
        // Reconcile both rounds with the durable head first.
        self.actor.reconcile_head()?;
        if !allow_local_vote || self.follows_sync() {
            return self.reconcile_availability();
        }
        // A proposal signed in the first pass is out before the second pass votes on it.
        for _ in 0..2 {
            match self.availability.drive(&mut self.actor) {
                Ok(()) => self.availability.flush_outbound(&self.actor, &self.node)?,
                Err(error) if error.is_recoverable_availability_fault() => {
                    tracing::debug!(%error, "availability round will retry");
                    return self.reconcile_availability();
                }
                Err(error) => return Err(error),
            }
            if !self.availability.owes_own_vote(&self.actor) {
                break;
            }
        }
        Ok(())
    }

    /// Brings the availability round to the head. A head the sync moved again in that moment is
    /// no fault: the next step follows it.
    pub(super) fn reconcile_availability(&mut self) -> Result<(), FinalityError> {
        match self.availability.reconcile(&self.actor) {
            Err(error) if error.is_recoverable_availability_fault() => Ok(()),
            result => result,
        }
    }

    pub(super) fn advance_timeout_if_storage_ready(
        &mut self,
        pacemaker: &mut Pacemaker,
        storage_paused: &mut bool,
    ) -> Result<bool, FinalityError> {
        match self.local_actions_readiness(pacemaker, storage_paused)? {
            LocalActionReadiness::Paused | LocalActionReadiness::Resumed => Ok(false),
            LocalActionReadiness::Ready => {
                if pacemaker.follow_height(self.actor.position().0) {
                    return Ok(true);
                }
                if self.actor.is_installing() {
                    pacemaker.rearm_current_phase();
                    return Ok(true);
                }
                if self.follows_sync() {
                    pacemaker.rearm_current_phase();
                    return Ok(true);
                }
                if self.extend_proposal_wait(pacemaker)? {
                    return Ok(true);
                }
                tracing::debug!(
                    round = %self.actor.summary(),
                    availability = %self.availability.summary(),
                    "finality state at the timeout"
                );
                self.release_interval(pacemaker);
                let since = Instant::now();
                let progress = pacemaker.elapsed(&mut self.actor)?;
                self.handle_progress(progress, since, pacemaker)?;
                if self.actor.view_join_target()?.is_some() {
                    self.drive_if_storage_ready(pacemaker, storage_paused)?;
                }
                Ok(true)
            }
        }
    }

    /// Extend the proposal timer once per height after availability is certified.
    pub(super) fn extend_proposal_wait(
        &mut self,
        pacemaker: &mut Pacemaker,
    ) -> Result<bool, FinalityError> {
        if !self.actor.is_active() {
            return Ok(false);
        }
        let (height, view) = self.actor.position();
        let round = self.actor.round();
        if round.has_proposal_at(view) {
            return Ok(false);
        }
        let timings = self.node.cut_timings();
        if pacemaker.grace_ran_out() {
            timings.note_grace(ProposalGrace::InVain);
            tracing::debug!(
                height,
                view,
                "finality proposal did not come within the grace"
            );
            return Ok(false);
        }
        if !pacemaker.grace_left() || !self.actor.holds_availability_receipt() {
            return Ok(false);
        }
        if self.node.abstained_at(
            round.validator_set_id(),
            round.expected_proposer(view)?,
            height,
        ) {
            return Ok(false);
        }
        let Some(grace) = pacemaker.extend_proposal_wait() else {
            return Ok(false);
        };
        timings.note_grace(ProposalGrace::Given);
        tracing::debug!(
            height,
            view,
            millis = grace.as_millis(),
            "finality proposal wait goes on for the certified availability"
        );
        Ok(true)
    }

    /// A validator behind the network only follows: the sync collects the open height's
    /// certified cut, or the sync that installed the head still holds certified cuts above it.
    pub(super) fn follows_sync(&self) -> bool {
        let open = self.actor.position().0;
        (open > 1 && self.node.sync_continues_after(open - 1)) || self.actor.follows_sync()
    }

    pub(super) fn local_actions_readiness(
        &self,
        pacemaker: &mut Pacemaker,
        storage_paused: &mut bool,
    ) -> Result<LocalActionReadiness, FinalityError> {
        match self.node.require_durable_commit_headroom() {
            Ok(()) => {
                if std::mem::replace(storage_paused, false) {
                    pacemaker.rearm_current_phase();
                    tracing::info!("validator finality resumed after local storage recovered");
                    return Ok(LocalActionReadiness::Resumed);
                }
                Ok(LocalActionReadiness::Ready)
            }
            Err(HostError::StoragePressure) => {
                if !std::mem::replace(storage_paused, true) {
                    tracing::warn!(
                        "validator finality paused while local storage is under pressure"
                    );
                }
                Ok(LocalActionReadiness::Paused)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn report_ingress(
        &self,
        ticket: ConsensusIngressTicket,
        disposition: ConsensusIngressDisposition,
    ) {
        let result = ConsensusIngressResult::new(ticket, disposition);
        let _ = self.node.report_consensus_ingress(result);
    }

    pub(super) fn report_availability_ingress(
        &mut self,
        ticket: AvailabilityIngressTicket,
        disposition: AvailabilityIngressDisposition,
    ) -> Result<bool, FinalityError> {
        if self.pending_availability_result.is_some() {
            return Err(FinalityError::AvailabilityIngressResultPending);
        }
        self.pending_availability_result =
            Some(AvailabilityIngressResult::new(ticket, disposition));
        self.flush_availability_ingress_result()
    }

    pub(super) fn flush_availability_ingress_result(&mut self) -> Result<bool, FinalityError> {
        let Some(result) = self.pending_availability_result else {
            return Ok(true);
        };
        match self.node.report_availability_ingress(result) {
            Ok(()) => {
                self.pending_availability_result = None;
                Ok(true)
            }
            Err(AvailabilityChannelError::Full) => Ok(false),
            Err(AvailabilityChannelError::Unavailable) => {
                self.pending_availability_result = None;
                Err(FinalityError::AvailabilityIngressResultUnavailable)
            }
            Err(AvailabilityChannelError::Invalid) => {
                self.pending_availability_result = None;
                Err(FinalityError::AvailabilityIngressResultInvalid)
            }
        }
    }

    pub(super) fn ingress_disposition(&self) -> ConsensusIngressDisposition {
        if self.actor.is_active() {
            ConsensusIngressDisposition::AcceptedForLocalProcessing
        } else {
            ConsensusIngressDisposition::IgnoredInactive
        }
    }

    pub(super) fn availability_disposition(&self) -> AvailabilityIngressDisposition {
        if self.availability.is_active() {
            AvailabilityIngressDisposition::AcceptedForLocalProcessing
        } else {
            AvailabilityIngressDisposition::IgnoredInactive
        }
    }

    pub(super) fn handle_progress(
        &mut self,
        progress: FinalityProgress,
        since: Instant,
        pacemaker: &mut Pacemaker,
    ) -> Result<(), FinalityError> {
        if let FinalityProgress::Finalized(head) = progress {
            let started = Instant::now();
            self.run_prefix_ahead();
            note_slow_step("next cut prefix request", started);
            self.run_install_precheck();
            let started = Instant::now();
            match self.actor.take_installed_cut(head) {
                Some(cut) => self.node.announce_installed_cut(cut),
                None => self.node.announce_finalized_cut(head)?,
            }
            note_slow_step("cut announcement", started);
            pacemaker.finalized(since, head.height().saturating_add(1));
        }
        Ok(())
    }

    /// Checks the new state of the newest proposal while the votes on it are collected, and runs
    /// the next cut's prefix on it.
    pub(super) fn run_install_precheck(&mut self) {
        let Some(worker) = &self.prefixes else {
            return;
        };
        if let Some((precheck, next_prefix)) = self.actor.next_install_precheck() {
            worker.request_precheck(precheck, next_prefix);
        }
    }

    /// Starts the next cut's prefix once per height, while the height's availability is settled.
    /// A prefix that already ran before the install only has the cut's paths loaded.
    pub(super) fn run_prefix_ahead(&mut self) {
        let Some(worker) = &self.prefixes else {
            return;
        };
        let height = self.actor.position().0;
        if height == 0 || height == self.prefix_height {
            return;
        }
        self.prefix_height = height;
        match self.actor.next_prefix_run() {
            Ok(Some(run)) => worker.request(run),
            Ok(None) => {
                if let Ok(paths) = self.actor.next_cut_paths() {
                    worker.request_paths(paths);
                }
            }
            Err(error) => tracing::debug!(height, %error, "cut prefix could not run ahead"),
        }
    }

    pub(super) fn reconcile_cut_feed(
        &mut self,
        pacemaker: &mut Pacemaker,
        reset_when_unchanged: bool,
    ) -> Result<(), FinalityError> {
        self.actor.reconcile_head()?;
        if !pacemaker.follow_height(self.actor.position().0) && reset_when_unchanged {
            pacemaker.reset();
        }
        self.reconcile_availability()
    }
}

/// Ends the service thread when its task goes and waits a moment for the step it is in, so a
/// node that shuts down leaves none half done.
pub(super) struct StopService {
    pub(super) stop: Option<tokio::sync::oneshot::Sender<()>>,
    pub(super) ended: std::sync::mpsc::Receiver<()>,
}

impl Drop for StopService {
    fn drop(&mut self) {
        drop(self.stop.take());
        let _ = self.ended.recv_timeout(SERVICE_STOP_WAIT);
    }
}

/// Every message waiting for this service waits as long as one step of it takes.
pub(super) fn note_slow_step(step: &'static str, started: Instant) {
    let elapsed = started.elapsed();
    if elapsed >= Duration::from_millis(100) {
        tracing::debug!(
            target: "tenrai_node::finality_timing",
            step,
            millis = elapsed.as_millis(),
            "finality service step took long"
        );
    }
    if elapsed >= SLOW_STEP {
        tracing::debug!(
            step,
            millis = elapsed.as_millis(),
            "finality service step took long"
        );
    }
}
