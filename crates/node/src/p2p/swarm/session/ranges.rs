use super::*;

impl PeerSession {
    pub(in crate::p2p::swarm) fn remote_height(&self) -> Option<u64> {
        self.remote.as_ref().map(|hello| hello.height)
    }

    pub(in crate::p2p::swarm) fn remote_head(&self) -> Option<(u64, Hash384)> {
        self.remote.as_ref().map(|hello| (hello.height, hello.tip))
    }

    pub(in crate::p2p::swarm) fn remote_history_capability(
        &self,
    ) -> Option<(u64, u64, StorageCapability)> {
        self.remote
            .as_ref()
            .map(|hello| (hello.height, hello.history_floor, hello.storage))
    }

    /// Orders live, already-authenticated sources without treating status claims as proof.
    /// Whether it holds what comes next, is not behind itself, and suits a node of this kind.
    pub(in crate::p2p::swarm) fn source_preference_at(
        &self,
        local_height: u64,
        local: StorageMode,
    ) -> Option<(u8, u8, u8, Reverse<u64>)> {
        let remote = self.remote.as_ref()?;
        self.is_authenticated().then_some((
            u8::from(!remote.can_serve_after(local_height)),
            u8::from(remote.catching_up),
            remote.storage.source_rank_for(local),
            Reverse(remote.height),
        ))
    }

    /// The certified cuts this peer said it holds, for the bodies of another session's sync;
    /// none before it is authenticated and has said hello.
    pub(in crate::p2p::swarm) fn served_cuts(&self) -> Option<ServedCuts> {
        let remote = self.remote.as_ref()?;
        self.is_authenticated().then_some(ServedCuts {
            history_floor: remote.history_floor,
            height: remote.height,
        })
    }

    /// Returns one operator-facing sync summary.
    pub(in crate::p2p::swarm) fn stall(&self) -> String {
        let leading = self.pending.front();
        let now = Instant::now();
        format!(
            "synced={:?} remote={:?} round_trip={:?} request={} pending={} leading_height={:?} queued={} in_flight={} buffered={} validating={} pending_validation={} planning={} planned={} applying={} epoch={} ranges={} serving={} transaction_admissions={} range_deferred={} retry_ms={:?} unavailable_ms={:?}",
            self.synced_height,
            self.remote.as_ref().map(|hello| hello.height),
            self.round_trip(),
            self.cut_request.is_some(),
            self.pending.len(),
            leading.map(|cut| cut.candidate.commitment().height()),
            self.queued_requests.len(),
            self.in_flight.len(),
            self.buffered.len(),
            self.validating_work.len(),
            self.pending_validation.is_some(),
            self.planning_cut.is_some(),
            self.planned_cut.is_some(),
            self.applying_cut.is_some(),
            self.sync_epoch,
            self.serving_ranges,
            self.serving_bodies,
            self.live_transaction_admissions,
            self.deferred_range,
            self.range_retry_until
                .map(|until| until.saturating_duration_since(now).as_millis()),
            self.range_unavailable_until
                .map(|until| until.saturating_duration_since(now).as_millis()),
        )
    }

    #[cfg(test)]
    pub(in crate::p2p::swarm) fn serving(&self) -> String {
        format!(
            "ranges={} serving={} in_ctl={}/{}",
            self.serving_ranges,
            self.serving_bodies,
            self.inbound_control.used(),
            self.inbound_control.limit,
        )
    }

    pub(in crate::p2p::swarm) fn ready_for_status_refresh(&self) -> bool {
        self.is_authenticated()
            && self.cut_request.is_none()
            && self.pending.is_empty()
            && self.pending_validation.is_none()
            && self.validating_work.is_empty()
            && self.planning_cut.is_none()
            && self.planned_cut.is_none()
            && self.applying_cut.is_none()
    }

    /// A retained-range peer cannot advance this head until another source bridges the gap.
    pub(in crate::p2p::swarm) fn ready_for_status_refresh_at(&self, local_height: u64) -> bool {
        self.ready_for_status_refresh() && !self.history_gap_at(local_height)
    }

    pub(in crate::p2p::swarm) fn history_gap_at(&self, local_height: u64) -> bool {
        self.remote.is_some_and(|remote| {
            remote.height > local_height && !remote.can_serve_after(local_height)
        })
    }

    /// Whether this session advertises local history; never certificate authority.
    #[cfg(test)]
    pub(in crate::p2p::swarm) fn can_bridge_local_head_at(
        &self,
        local_height: u64,
        now: Instant,
    ) -> bool {
        self.is_authenticated()
            && self
                .remote
                .is_some_and(|remote| remote.can_serve_after(local_height))
            && !self
                .range_unavailable_until
                .is_some_and(|until| until > now)
    }

    /// A tracked cut response is stale after a sync reset, not peer misconduct.
    pub(in crate::p2p::swarm) fn queue_depth(&self) -> (u64, u64, u64) {
        (
            self.pending.len() as u64,
            self.queued_requests.len() as u64,
            self.in_flight.len() as u64,
        )
    }

    pub(crate) fn awaiting_cuts(&self) -> bool {
        self.cut_request.is_some()
    }

    pub(in crate::p2p::swarm) fn has_verified_sync_plan(&self) -> bool {
        self.planned_cut.is_some() || self.applying_cut.is_some()
    }

    /// One selected source owns range and body progress until it becomes idle or fails.
    pub(in crate::p2p::swarm) fn sync_active(&self) -> bool {
        self.cut_request.is_some()
            || !self.pending.is_empty()
            || !self.queued_requests.is_empty()
            || !self.in_flight.is_empty()
            || !self.buffered.is_empty()
            || self.pending_validation.is_some()
            || !self.validating_work.is_empty()
            || self.planning_cut.is_some()
            || self.planned_cut.is_some()
            || self.applying_cut.is_some()
    }

    pub(in crate::p2p::swarm) fn accept_hello_at_head(
        &mut self,
        local_head: FinalizedHead,
        remote: Hello,
    ) -> SyncResult<bool> {
        if remote.version != P2P_WIRE_VERSION || remote.chain_id != local_head.chain_id() {
            return Err(invalid_data("incompatible peer").into());
        }
        if !remote.has_consistent_history_capability() {
            return Err(invalid_data("peer advertised an inconsistent history capability").into());
        }
        if remote.height == local_head.height() && remote.tip != local_head.cut_id() {
            return Err(SyncFault::FinalizedHeadConflict);
        }
        let history_gap =
            remote.height > local_head.height() && !remote.can_serve_after(local_head.height());
        // A peer that advanced its head can still serve an in-flight certified range.
        let moved_ahead = self.remote.is_some_and(|known| {
            remote.height > known.height
                && known.history_floor == remote.history_floor
                && known.storage == remote.storage
        });
        if moved_ahead {
            self.synced_height = None;
            self.range_unavailable_until = None;
        } else if self.remote.is_none_or(|known| {
            known.tip != remote.tip
                || known.history_floor != remote.history_floor
                || known.storage != remote.storage
        }) {
            self.synced_height = None;
            self.range_unavailable_until = None;
            self.reset_sync()?;
        }
        self.remote = Some(remote);
        self.status_retry_until = None;
        self.status_retry_delay = Duration::ZERO;
        Ok(history_gap)
    }

    #[cfg(test)]
    pub(in crate::p2p::swarm) fn accept_hello(
        &mut self,
        node: &NodeHost,
        remote: Hello,
    ) -> SyncResult<bool> {
        self.accept_hello_at_head(node.head().map_err(SyncFault::local)?, remote)
    }

    /// Returns the first condition blocking a cut request, in the order used
    /// by [`Self::request_sync_at_head`].
    pub(in crate::p2p::swarm) fn range_block(
        &self,
        head: u64,
        now: Instant,
    ) -> Option<&'static str> {
        if self.cut_request.is_some() {
            return Some("a cut range request is open");
        }
        if !self.pending.is_empty() {
            return Some("received cuts wait to be applied");
        }
        if self.pending_validation.is_some() {
            return Some("a validation is pending");
        }
        if self.range_retry_until.is_some_and(|until| until > now) {
            return Some("the range retry has not come yet");
        }
        let Some(remote) = self.remote.as_ref() else {
            return Some("no status handshake yet");
        };
        if remote.height <= head {
            return Some("the peer is not ahead");
        }
        if self.synced_height == Some(remote.height) {
            return Some("already synced to the peer's height");
        }
        if !remote.can_serve_after(head) {
            return Some("the peer serves nothing after the head");
        }
        if self
            .range_unavailable_until
            .is_some_and(|until| until > now)
        {
            return Some("the range was unavailable a moment ago");
        }
        None
    }

    /// Asks for the cuts after the local head; certified heights are unique, so there is no fork to find.
    pub(in crate::p2p::swarm) fn request_sync_at_head(
        &mut self,
        head: FinalizedHead,
        now: Instant,
    ) -> SyncResult<Option<PeerMessage>> {
        if self.cut_request.is_some()
            || !self.pending.is_empty()
            || self.pending_validation.is_some()
        {
            return Ok(None);
        }
        if self.range_retry_until.is_some_and(|until| until > now) {
            return Ok(None);
        }
        self.range_retry_until = None;
        let remote = self
            .remote
            .ok_or_else(|| invalid_data("peer has not completed the status handshake"))?;
        let from_height = head
            .height()
            .checked_add(1)
            .ok_or_else(|| invalid_data("finalized height overflow"))?;
        if remote.height <= head.height() || self.synced_height == Some(remote.height) {
            return Ok(None);
        }
        if !remote.can_serve_after(head.height()) {
            self.mark_cut_range_unavailable();
            return Ok(None);
        }
        if self
            .range_unavailable_until
            .is_some_and(|until| until > now)
        {
            return Ok(None);
        }
        self.range_unavailable_until = None;
        self.cut_request = Some(CutRequest {
            from_height,
            from_cut_id: head.cut_id(),
        });
        Ok(Some(PeerMessage::GetCuts {
            from_height,
            from_cut_id: head.cut_id(),
            maximum: MAX_CUTS,
        }))
    }

    /// Asks for the range after the last received cut while earlier ones are still applied, so
    /// the sync does not wait for a round trip every few cuts. Never more than the pending bound
    /// holds: a peer must not be blamed for answering what this side asked. The cuts are checked
    /// like any others when they are planned.
    pub(in crate::p2p::swarm) fn request_range_ahead_at(
        &mut self,
        now: Instant,
    ) -> Option<PeerMessage> {
        if self.cut_request.is_some()
            || self.pending.is_empty()
            || self.pending.len() > MAX_PENDING_CUTS - usize::from(MAX_CUTS)
            || self.pending_validation.is_some()
            || self.range_retry_until.is_some_and(|until| until > now)
            || self
                .range_unavailable_until
                .is_some_and(|until| until > now)
        {
            return None;
        }
        let remote = self.remote?;
        let last = self.pending.back()?;
        let last_height = last.candidate.commitment().height();
        if !remote.can_serve_after(last_height) {
            return None;
        }
        let from_height = last_height.checked_add(1)?;
        let from_cut_id = last.candidate.id();
        self.cut_request = Some(CutRequest {
            from_height,
            from_cut_id,
        });
        Some(PeerMessage::GetCuts {
            from_height,
            from_cut_id,
            maximum: MAX_CUTS,
        })
    }

    #[cfg(test)]
    pub(in crate::p2p::swarm) fn request_sync(
        &mut self,
        node: &NodeHost,
    ) -> SyncResult<Option<PeerMessage>> {
        self.request_sync_at(node, Instant::now())
    }

    #[cfg(test)]
    pub(in crate::p2p::swarm) fn request_sync_at(
        &mut self,
        node: &NodeHost,
        now: Instant,
    ) -> SyncResult<Option<PeerMessage>> {
        self.request_sync_at_head(node.head().map_err(SyncFault::local)?, now)
    }

    pub(in crate::p2p::swarm) fn abandon_pending_sync(&mut self) -> io::Result<()> {
        self.reset_sync()
    }

    /// Frees the request slot so the same range can be asked for again.
    pub(in crate::p2p::swarm) fn release_cut_request(&mut self) {
        self.cut_request = None;
    }

    /// The delay keeps doubling across refusals and only resets once a range from this peer
    /// was applied.
    pub(in crate::p2p::swarm) fn back_off_range_retry(&mut self) {
        self.back_off_range_retry_at(Instant::now());
    }

    pub(in crate::p2p::swarm) fn back_off_range_retry_at(&mut self, now: Instant) {
        let delay = if self.range_retry_delay.is_zero() {
            RANGE_RETRY_INITIAL
        } else {
            self.range_retry_delay
                .checked_mul(2)
                .unwrap_or(RANGE_RETRY_MAX)
                .min(RANGE_RETRY_MAX)
        };
        self.range_retry_delay = delay;
        self.range_retry_until = Some(now + delay);
    }

    pub(super) fn clear_range_retry(&mut self) {
        self.range_retry_until = None;
        self.range_retry_delay = Duration::ZERO;
    }

    pub(in crate::p2p::swarm) fn note_round_trip(&mut self, round_trip: Duration) {
        self.round_trips = [self.round_trips[1], Some(round_trip)];
    }

    pub(in crate::p2p::swarm) fn round_trip(&self) -> Option<Duration> {
        self.round_trips.iter().flatten().min().copied()
    }

    /// Body requests that may go out now while `pending` are still unanswered.
    pub(in crate::p2p::swarm) fn body_request_room_at(
        &self,
        pending: usize,
        now: Instant,
    ) -> usize {
        if self.body_retry_until.is_some_and(|until| until > now) {
            return 0;
        }
        self.body_window.saturating_sub(pending)
    }

    /// A peer that refuses while it still works on `pending` requests serves that many at once,
    /// so the next request waits for one of those answers. With none left it waits a moment.
    pub(in crate::p2p::swarm) fn back_off_body_requests_at(
        &mut self,
        pending: usize,
        now: Instant,
    ) {
        self.body_answers = 0;
        if pending > 0 {
            self.body_window = self.body_window.min(pending);
            return;
        }
        let delay = if self.body_retry_delay.is_zero() {
            BODY_RETRY_INITIAL
        } else {
            self.body_retry_delay.saturating_mul(2).min(BODY_RETRY_MAX)
        };
        self.body_retry_delay = delay;
        self.body_retry_until = Some(now + delay);
    }

    pub(in crate::p2p::swarm) fn body_request_answered(&mut self) {
        self.body_retry_until = None;
        self.body_retry_delay = Duration::ZERO;
        self.body_answers = self.body_answers.saturating_add(1);
        if self.body_answers >= BODY_WINDOW_PROBE_ANSWERS && self.body_window < WORK_REQUEST_WINDOW
        {
            self.body_window += 1;
            self.body_answers = 0;
        }
    }

    pub(in crate::p2p::swarm) fn defer(&mut self, lane: Deferred) {
        match lane {
            Deferred::Range => self.deferred_range = true,
            Deferred::Bodies => self.deferred_bodies = true,
        }
    }

    pub(in crate::p2p::swarm) fn deferred(&self, lane: Deferred) -> bool {
        match lane {
            Deferred::Range => self.deferred_range,
            Deferred::Bodies => self.deferred_bodies,
        }
    }

    pub(in crate::p2p::swarm) fn resume(&mut self) {
        self.deferred_range = false;
        self.deferred_bodies = false;
    }

    #[cfg(test)]
    pub(in crate::p2p::swarm) fn start_serving_body(&mut self) -> bool {
        if self.serving_bodies >= MAX_BODY_SERVE_PER_PEER {
            return false;
        }
        self.serving_bodies += 1;
        true
    }

    pub(in crate::p2p::swarm) fn start_serving_historical_body(&mut self) -> bool {
        if self.serving_history_bodies >= MAX_HISTORY_BODY_SERVE_PER_PEER {
            return false;
        }
        self.serving_history_bodies += 1;
        true
    }

    pub(in crate::p2p::swarm) fn stop_serving_historical_body(&mut self) {
        self.serving_history_bodies = self.serving_history_bodies.saturating_sub(1);
    }

    pub(in crate::p2p::swarm) fn finish_serving_historical_body(
        &mut self,
        generation: u64,
    ) -> bool {
        if !self.matches_generation(generation) {
            return false;
        }
        self.stop_serving_historical_body();
        true
    }

    pub(in crate::p2p::swarm) fn start_serving_range(&mut self) -> bool {
        if self.serving_ranges >= MAX_RANGE_SERVE_PER_PEER {
            return false;
        }
        self.serving_ranges += 1;
        true
    }

    pub(in crate::p2p::swarm) fn transaction_admissions(&self) -> usize {
        self.live_transaction_admissions
    }

    pub(in crate::p2p::swarm) fn can_start_transaction_admission(&self) -> bool {
        self.live_transaction_admissions < MAX_LIVE_TRANSACTION_ADMISSIONS_PER_PEER
    }

    pub(in crate::p2p::swarm) fn start_transaction_admission(&mut self) -> bool {
        if !self.can_start_transaction_admission() {
            return false;
        }
        self.live_transaction_admissions += 1;
        true
    }

    pub(in crate::p2p::swarm) fn finish_transaction_admission(&mut self, generation: u64) -> bool {
        if !self.matches_generation(generation) {
            return false;
        }
        debug_assert!(self.live_transaction_admissions > 0);
        self.live_transaction_admissions = self.live_transaction_admissions.saturating_sub(1);
        true
    }

    pub(in crate::p2p::swarm) fn finish_serving_body(&mut self, generation: u64) -> bool {
        if !self.matches_generation(generation) {
            return false;
        }
        self.serving_bodies = self.serving_bodies.saturating_sub(1);
        true
    }

    pub(in crate::p2p::swarm) fn finish_serving_range(&mut self, generation: u64) -> bool {
        if !self.matches_generation(generation) {
            return false;
        }
        self.serving_ranges = self.serving_ranges.saturating_sub(1);
        true
    }

    pub(in crate::p2p::swarm) fn mark_synced(&mut self, height: u64) {
        self.synced_height = Some(height);
        self.clear_range_retry();
    }

    pub(in crate::p2p::swarm) fn mark_cut_range_unavailable(&mut self) {
        self.range_unavailable_until = Some(Instant::now() + EMPTY_CUT_RANGE_COOLDOWN);
    }

    pub(in crate::p2p::swarm) fn clear_cut_range_unavailable(&mut self) {
        self.range_unavailable_until = None;
    }

    #[cfg(test)]
    pub(in crate::p2p::swarm) fn cut_range_retry_at(&self) -> Option<Instant> {
        self.range_unavailable_until
    }

    pub(in crate::p2p::swarm) fn reset_sync(&mut self) -> io::Result<()> {
        self.retire_active_stage();
        self.sync_epoch = self
            .sync_epoch
            .checked_add(1)
            .ok_or_else(|| invalid_data("sync epoch counter exhausted"))?;
        self.cut_request = None;
        self.pending.clear();
        self.queued_requests.clear();
        self.in_flight.clear();
        self.buffered.clear();
        self.pending_validation = None;
        self.validating_work.clear();
        self.planning_cut = None;
        self.planned_cut = None;
        self.prefetch.clear();
        self.applying_cut = None;
        self.range_retry_until = None;
        Ok(())
    }

    /// Restarts the range after local work validation cannot continue.
    pub(in crate::p2p::swarm) fn retry_after_work_failure(
        &mut self,
        _node: &NodeHost,
    ) -> SyncResult<Option<PeerMessage>> {
        self.reset_sync()?;
        self.back_off_range_retry();
        // The runner selects a fresh source without bypassing its priority rules.
        Ok(None)
    }

    pub(in crate::p2p::swarm) fn observe_remote(
        &mut self,
        height: u64,
        tip: Hash384,
    ) -> io::Result<()> {
        let tip_changed = self
            .remote
            .as_ref()
            .ok_or_else(|| invalid_data("peer has not completed the status handshake"))?
            .tip
            != tip;
        if tip_changed {
            self.synced_height = None;
            self.range_unavailable_until = None;
        }
        let remote = self
            .remote
            .as_mut()
            .expect("remote status was checked before updating it");
        remote.height = height;
        remote.tip = tip;
        Ok(())
    }
}
