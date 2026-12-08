use super::*;

impl AttachedFinalityService {
    /// Run the service on its own thread so cut checks and disk writes leave the
    /// network runtime free. The returned task stops the service when aborted
    /// and propagates panics.
    pub fn spawn(self) -> Result<JoinHandle<Result<(), FinalityError>>, FinalityError> {
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| FinalityError::RuntimeUnavailable)?;
        let service_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| FinalityError::ServiceThread)?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (done, outcome) = tokio::sync::oneshot::channel();
        let (finished, ended) = std::sync::mpsc::channel::<()>();
        let node = self.node.clone();
        std::thread::Builder::new()
            .name("finality".to_owned())
            .stack_size(SERVICE_THREAD_STACK_BYTES)
            .spawn(move || {
                // The last favored thread to start; the prefix worker starts from this one.
                tenrai_platform::favor_this_thread();
                tenrai_platform::others_step_back();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // On the heap like a spawned task: `block_on` would keep the whole service
                    // state on this thread's stack.
                    service_runtime.block_on(Box::pin(async move {
                        tokio::select! {
                            result = self.run() => result,
                            _ = stopped => Ok(()),
                        }
                    }))
                }));
                drop(service_runtime);
                match &result {
                    Ok(Err(error)) if node.is_stopping() => {
                        tracing::info!(%error, "the finality service stopped with the node");
                    }
                    Ok(Err(error)) => {
                        tracing::error!(%error, detail = ?error, "the finality service ended");
                    }
                    _ => {}
                }
                let _ = done.send(result);
                drop(finished);
            })
            .map_err(|_| FinalityError::ServiceThread)?;
        let stop = StopService {
            stop: Some(stop),
            ended,
        };
        Ok(runtime.spawn(async move {
            let _stop = stop;
            match outcome.await {
                Ok(Ok(result)) => result,
                Ok(Err(panic)) => std::panic::resume_unwind(panic),
                Err(_) => Err(FinalityError::ServiceThread),
            }
        }))
    }

    /// Runs the attached actor until node shutdown or a local fatal error.
    pub async fn run(mut self) -> Result<(), FinalityError> {
        let mut pacemaker = Pacemaker::new(self.config, self.actor.position().0);
        let mut cuts = self.node.subscribe_cuts();
        let mut storage_paused = false;
        let mut storage_retry_at = Instant::now();
        self.prefixes = Some(PrefixWorker::start());
        let (installed, mut installs) = tokio::sync::mpsc::unbounded_channel();
        self.actor.attach_installer(installed);
        let (checked, mut checks) = tokio::sync::mpsc::unbounded_channel();
        self.actor.attach_proposal_checks(checked);
        // Watched from a thread of its own, so a hang here or in the checks still ends the process.
        let heartbeat = std::sync::Arc::new(crate::chain::finality::watchdog::Heartbeat::default());
        let _watchdog = self.actor.proposal_checks_health().map(|checks| {
            let node = self.node.clone();
            crate::chain::finality::watchdog::Watchdog::start(
                checks,
                std::sync::Arc::clone(&heartbeat),
                move || node.is_stopping(),
            )
        });
        let abstained = self.node.abstentions_changed();
        let member_finalized = self.node.member_finalized();

        loop {
            heartbeat.beat();
            if let Some(newer) = self.node.update_required() {
                heartbeat.pause();
                tracing::error!(
                    height = newer.height,
                    protocol_version = newer.protocol_version,
                    "this validator stops voting: the network follows rules its release does not know"
                );
                std::future::pending::<()>().await;
            }
            if !self.resume_if_storage_ready(&mut pacemaker, &mut storage_paused)? {
                sleep_until(storage_retry_at).await;
                storage_retry_at = Instant::now() + DISK_PRESSURE_RETRY_INTERVAL;
                continue;
            }
            self.actor.watch_proposal_checks();
            let started = Instant::now();
            self.run_prefix_ahead();
            self.run_install_precheck();
            note_slow_step("cut prefix and state check", started);

            let started = Instant::now();
            let availability_ingress_ready = self.flush_availability_ingress_result()?;
            if availability_ingress_ready {
                self.availability.flush_outbound(&self.actor, &self.node)?;
            }
            let availability_result_retry =
                Instant::now() + AVAILABILITY_INGRESS_RESULT_RETRY_INTERVAL;
            self.admit_early(&mut pacemaker, &mut storage_paused)?;
            note_slow_step("held messages", started);
            let started = Instant::now();
            self.drive_availability(availability_ingress_ready)?;
            note_slow_step("availability round", started);
            let started = Instant::now();
            self.drive_on_new_receipt(&mut pacemaker, &mut storage_paused)?;
            note_slow_step("new receipt", started);
            let started = Instant::now();
            self.actor.flush_outbound(&self.node)?;
            pacemaker.observe(&self.actor)?;
            self.end_wait_for_abstained_proposer(&mut pacemaker)?;
            let waits_for_work = self.request_missing_work()?;
            let waits_for_view_progress = self.actor.view_join_target()?.is_some();
            note_slow_step("missing work", started);
            let missing_work_check = Instant::now() + MISSING_WORK_CHECK_INTERVAL;
            let installing = self.actor.is_installing();

            tokio::select! {
                done = installs.recv(), if installing => {
                    let started = Instant::now();
                    let since = self.actor.installing_since().map_or(started, Instant::from_std);
                    let progress = self
                        .actor
                        .finish_install(done.ok_or(FinalityError::ServiceThread)?)?;
                    self.handle_progress(progress, since, &mut pacemaker)?;
                    note_slow_step("cut install done", started);
                }
                Some(checked) = checks.recv() => {
                    let started = Instant::now();
                    self.actor.finish_proposal_check(checked)?;
                    self.report_equivocations();
                    self.drive_if_storage_ready(&mut pacemaker, &mut storage_paused)?;
                    note_slow_step("proposal checked", started);
                }
                () = abstained.notified() => {}
                () = member_finalized.notified() => {
                    let started = Instant::now();
                    if self.release_interval(&mut pacemaker) {
                        self.drive_if_storage_ready(&mut pacemaker, &mut storage_paused)?;
                    }
                    note_slow_step("member finalized", started);
                }
                update = cuts.recv() => {
                    let started = Instant::now();
                    self.handle_cut_feed_update(update, &mut pacemaker)?;
                    note_slow_step("cut feed", started);
                }
                queued = self.inbox.recv() => {
                    let started = Instant::now();
                    self.handle_inbound(
                        queued.ok_or(FinalityError::InboxClosed)?.into_inner(),
                        &mut pacemaker,
                        &mut storage_paused,
                    )?;
                    note_slow_step("consensus message", started);
                }
                queued = self.availability_inbox.recv(), if availability_ingress_ready => {
                    let started = Instant::now();
                    self.handle_availability_inbound(
                        queued.ok_or(FinalityError::AvailabilityInboxClosed)?.into_inner(),
                    )?;
                    note_slow_step("availability message", started);
                }
                () = sleep_until(availability_result_retry), if !availability_ingress_ready => {}
                () = sleep_until(missing_work_check), if waits_for_work || waits_for_view_progress => {
                    if waits_for_view_progress {
                        self.drive_if_storage_ready(&mut pacemaker, &mut storage_paused)?;
                    }
                }
                () = sleep_until(pacemaker.next_wake()) => {
                    let started = Instant::now();
                    let mut ready = true;
                    if pacemaker.interval_ended() {
                        ready = self.drive_if_storage_ready(&mut pacemaker, &mut storage_paused)?;
                    }
                    if ready && pacemaker.timed_out() {
                        ready = self
                            .advance_timeout_if_storage_ready(&mut pacemaker, &mut storage_paused)?;
                    }
                    if !ready {
                        storage_retry_at = Instant::now() + DISK_PRESSURE_RETRY_INTERVAL;
                    }
                    note_slow_step("round timer", started);
                }
            }
        }
    }

    pub(super) fn handle_inbound(
        &mut self,
        event: ConsensusEvent,
        pacemaker: &mut Pacemaker,
        storage_paused: &mut bool,
    ) -> Result<(), FinalityError> {
        let ticket = event.ticket;
        let (kind, height, view) = event.message.position();
        let open = self.actor.position().0;
        // With a quorum reached, the remaining votes and certificates of that height still arrive.
        if height != 0 && height < open {
            self.report_ingress(ticket, ConsensusIngressDisposition::Late);
            return Ok(());
        }
        if is_next(height, open) {
            let disposition = if self.early.hold_consensus(event.message) {
                ConsensusIngressDisposition::AcceptedForLocalProcessing
            } else {
                ConsensusIngressDisposition::Ahead
            };
            self.report_ingress(ticket, disposition);
            return Ok(());
        }
        if open != 0 && height > open {
            self.report_ingress(ticket, ConsensusIngressDisposition::Ahead);
            return Ok(());
        }
        let admitted = self.actor.admit_for_ingress(event.message);
        self.report_equivocations();
        match admitted {
            Ok(retained) => {
                let disposition = if retained {
                    self.ingress_disposition()
                } else {
                    ConsensusIngressDisposition::Ahead
                };
                self.report_ingress(ticket, disposition);
                self.drive_if_storage_ready(pacemaker, storage_paused)?;
                self.report_equivocations();
            }
            Err(error) if error.requires_finality_halt() => {
                self.report_ingress(ticket, ConsensusIngressDisposition::Interrupted);
                return Err(error);
            }
            // The sync may have installed that height while the message waited in the inbox.
            Err(_) if height != 0 && height < self.actor.position().0 => {
                self.report_ingress(ticket, ConsensusIngressDisposition::Late);
            }
            Err(error) => {
                self.report_ingress(ticket, ConsensusIngressDisposition::Rejected);
                let (local_height, local_view) = self.actor.position();
                tracing::debug!(
                    %error,
                    kind,
                    height,
                    view,
                    local_height,
                    local_view,
                    "consensus message rejected"
                );
            }
        }
        Ok(())
    }

    /// The heartbeat fee key reports what the node keeps; without one the warning is all.
    pub(super) fn report_equivocations(&mut self) {
        for evidence in self.actor.take_equivocations() {
            let Ok(vote) = Vote::from_bytes(evidence.first_message()) else {
                continue;
            };
            if self.node.report_equivocation(evidence) {
                tracing::warn!(
                    signer = vote.signer_index(),
                    height = vote.body().height(),
                    view = vote.body().view(),
                    phase = ?vote.body().phase(),
                    "a validator signed two different votes for one slot; its proof waits for the heartbeat fee key"
                );
            }
        }
    }

    pub(super) fn handle_availability_inbound(
        &mut self,
        event: AvailabilityEvent,
    ) -> Result<(), FinalityError> {
        let ticket = event.ticket;
        let height = event.message.target_height();
        if let crate::p2p::availability::AvailabilityMessage::Proposal(proposal) = &event.message {
            tracing::debug!(
                height,
                view = proposal.view(),
                "finality took an availability proposal"
            );
        }
        self.actor.reconcile_head()?;
        let (open, view) = self.actor.position();
        if height != 0 && height < open {
            self.report_availability_ingress(ticket, AvailabilityIngressDisposition::Late)?;
            return Ok(());
        }
        let next_view =
            open != 0 && height == open && event.message.view() == Some(view.saturating_add(1));
        if is_next(height, open) || next_view {
            let disposition = if self.early.hold_availability(event.message) {
                AvailabilityIngressDisposition::HeldForLocalProcessing
            } else {
                AvailabilityIngressDisposition::Ahead
            };
            self.report_availability_ingress(ticket, disposition)?;
            return Ok(());
        }
        if open != 0 && height > open {
            self.report_availability_ingress(ticket, AvailabilityIngressDisposition::Ahead)?;
            return Ok(());
        }
        if self.actor.is_installing() {
            self.report_availability_ingress(ticket, AvailabilityIngressDisposition::Late)?;
            return Ok(());
        }
        let allow_local_vote = !self.follows_sync();
        match self
            .availability
            .admit(&mut self.actor, event.message, allow_local_vote)
        {
            Ok(()) => {
                let delivered =
                    self.report_availability_ingress(ticket, self.availability_disposition())?;
                if delivered {
                    self.availability.flush_outbound(&self.actor, &self.node)?;
                }
                if delivered {
                    self.drive_availability(true)?;
                }
            }
            Err(_) if height != 0 && height < self.actor.position().0 => {
                self.report_availability_ingress(ticket, AvailabilityIngressDisposition::Late)?;
            }
            // Treat the message as stale if the local head advanced during processing.
            Err(error) if error.is_stale_availability_context() => {
                self.actor.reconcile_head()?;
                self.reconcile_availability()?;
                let disposition = if height != 0 && height < self.actor.position().0 {
                    AvailabilityIngressDisposition::Late
                } else {
                    AvailabilityIngressDisposition::Rejected
                };
                self.report_availability_ingress(ticket, disposition)?;
            }
            Err(error) => {
                self.report_availability_ingress(ticket, AvailabilityIngressDisposition::Rejected)?;
                tracing::debug!(%error, "availability message rejected");
            }
        }
        Ok(())
    }

    /// The proposer of this view signed that it will not propose at this height, so its
    /// proposal wait ends now and the view goes on as after the wait. A proposal that still
    /// comes from it is logged: it would make that nil vote needless.
    pub(super) fn end_wait_for_abstained_proposer(
        &mut self,
        pacemaker: &mut Pacemaker,
    ) -> Result<(), FinalityError> {
        if !self.actor.is_active() {
            return Ok(());
        }
        let (height, view) = self.actor.position();
        let round = self.actor.round();
        if !self.node.abstained_at(
            round.validator_set_id(),
            round.expected_proposer(view)?,
            height,
        ) {
            return Ok(());
        }
        if round.has_proposal_at(view) {
            if self.abstained_wait_ended == Some((height, view)) {
                tracing::debug!(
                    height,
                    view,
                    "a proposal came from a proposer that abstained"
                );
                self.abstained_wait_ended = None;
            }
            return Ok(());
        }
        if pacemaker.end_proposal_wait() {
            self.abstained_wait_ended = Some((height, view));
            tracing::debug!(
                height,
                view,
                "the proposer of this view abstained, its wait ends"
            );
        }
        Ok(())
    }

    /// The relay announces a block once; a validator that missed it, or restarted without it, asks
    /// for exactly the work the waiting proposals name. `true` while such work is still missing.
    pub(super) fn request_missing_work(&mut self) -> Result<bool, FinalityError> {
        if self.actor.is_installing() {
            return Ok(false);
        }
        if self.follows_sync() {
            self.missing_work_requested = None;
            return Ok(false);
        }
        let (missing, holders) = self.availability.missing_work(&self.actor)?;
        if missing.is_empty() {
            self.missing_work_requested = None;
            return Ok(false);
        }
        if self
            .missing_work_requested
            .is_none_or(|at| at.elapsed() >= MISSING_WORK_REQUEST_INTERVAL)
        {
            self.missing_work_requested = Some(Instant::now());
            tracing::debug!(
                blocks = missing.len(),
                first = %missing[0].to_hex(),
                "asking peers for work a waiting proposal names"
            );
            let holders = self
                .node
                .holdings()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .swarm_peers(holders);
            self.node.request_work(missing, holders);
        }
        Ok(true)
    }

    fn handle_cut_feed_update(
        &mut self,
        update: Result<CutAnnouncement, broadcast::error::RecvError>,
        pacemaker: &mut Pacemaker,
    ) -> Result<(), FinalityError> {
        match update {
            Ok(cut) => {
                self.actor
                    .note_finalized_signers(cut.candidate.commitment().height(), &cut.certificate);
                self.reconcile_cut_feed(pacemaker, false)
            }
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::warn!(
                    skipped,
                    "finality cut feed lagged; reconciling canonical head"
                );
                self.reconcile_cut_feed(pacemaker, true)
            }
            Err(broadcast::error::RecvError::Closed) => Err(FinalityError::CutFeedClosed),
        }
    }

    pub(super) fn drive_if_storage_ready(
        &mut self,
        pacemaker: &mut Pacemaker,
        storage_paused: &mut bool,
    ) -> Result<bool, FinalityError> {
        if matches!(
            self.local_actions_readiness(pacemaker, storage_paused)?,
            LocalActionReadiness::Paused
        ) {
            return Ok(false);
        }
        if self.actor.is_installing() {
            return Ok(true);
        }
        if self.follows_sync() {
            self.install_while_syncing(pacemaker)?;
            return Ok(true);
        }

        // Limit each dispatch to one schedule jump.
        // The short timer retries any remaining authenticated target.
        let mut followed_view = self.follow_views(pacemaker)?;
        loop {
            self.release_interval(pacemaker);
            let since = Instant::now();
            match self.actor.drive_with_finality(pacemaker.allows_finality()) {
                Ok(progress) => self.handle_progress(progress, since, pacemaker)?,
                Err(error) if error.is_recoverable_round_fault() => {
                    tracing::debug!(%error, "finality round will continue after a recoverable fault");
                }
                Err(error) => return Err(error),
            }
            pacemaker.observe(&self.actor)?;
            // A local vote may have closed the view; the next one starts right away.
            if followed_view || !self.follow_views(pacemaker)? {
                return Ok(true);
            }
            followed_view = true;
        }
    }

    pub(super) fn install_while_syncing(
        &mut self,
        pacemaker: &mut Pacemaker,
    ) -> Result<(), FinalityError> {
        let since = Instant::now();
        match self.actor.install_current_certificate() {
            Ok(progress) => self.handle_progress(progress, since, pacemaker)?,
            Err(error) if error.is_recoverable_round_fault() => {
                tracing::debug!(%error, "finality install will retry during sync");
            }
            Err(error) => return Err(error),
        }
        pacemaker.follow_height(self.actor.position().0);
        Ok(())
    }

    /// Release pacing early after a quorum reports installing the open height.
    /// The first quorum still waits for the cut interval.
    pub(super) fn release_interval(&self, pacemaker: &mut Pacemaker) -> bool {
        if !self.actor.is_active() || self.actor.in_handoff() {
            return false;
        }
        let now = Instant::now();
        let (height, view) = self.actor.position();
        if height != pacemaker.height || pacemaker.allows_finality_at(now) {
            return false;
        }
        let round = self.actor.round();
        let installed = self
            .node
            .holdings()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .quorum_finalized(
                round.committee(),
                round.local_signer_index(),
                height,
                now.into_std(),
            );
        if !installed {
            return false;
        }
        let Some(early) = pacemaker.release(now) else {
            return false;
        };
        tracing::debug!(
            height,
            view,
            early_millis = early.as_millis(),
            "a quorum installed the open height, its cut interval ends now"
        );
        true
    }

    /// Moves along when the committee is known to be in a later view. `true` if the view changed.
    pub(super) fn follow_views(
        &mut self,
        pacemaker: &mut Pacemaker,
    ) -> Result<bool, FinalityError> {
        let Some(view) = self.actor.join_later_view()? else {
            return Ok(false);
        };
        let (height, _) = self.actor.position();
        tracing::debug!(height, view, "finality moved to a later view");
        pacemaker.enter_view(view);
        Ok(true)
    }

    /// The proposer can build its proposal the moment availability is certified. Without this
    /// the round would only notice at its next message or at the end of a wait.
    fn drive_on_new_receipt(
        &mut self,
        pacemaker: &mut Pacemaker,
        storage_paused: &mut bool,
    ) -> Result<(), FinalityError> {
        let held = self.actor.holds_availability_receipt();
        if held && !self.receipt_driven {
            self.drive_if_storage_ready(pacemaker, storage_paused)?;
        }
        self.receipt_driven = held;
        Ok(())
    }

    pub(super) fn resume_if_storage_ready(
        &mut self,
        pacemaker: &mut Pacemaker,
        storage_paused: &mut bool,
    ) -> Result<bool, FinalityError> {
        let readiness = self.local_actions_readiness(pacemaker, storage_paused)?;
        if matches!(readiness, LocalActionReadiness::Paused) {
            return Ok(false);
        }

        let needs_reconcile =
            !self.recovery_loaded || matches!(readiness, LocalActionReadiness::Resumed);
        if !needs_reconcile {
            return Ok(true);
        }

        self.reconcile_cut_feed(pacemaker, true)?;
        if !self.recovery_loaded {
            self.actor.restore_outbox()?;
            self.recovery_loaded = true;
        }
        self.drive_availability(true)?;
        self.drive_if_storage_ready(pacemaker, storage_paused)
    }
}
