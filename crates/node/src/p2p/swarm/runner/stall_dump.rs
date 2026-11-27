//! A bounded dump of the sync state while a peer advertises a higher head and the local head does
//! not move: what each session holds, why the scheduler asks nothing of it, the open requests and
//! the free workers. It names peers and heights only, never keys.

use super::*;

/// How long the head stays still under a peer that is ahead before the first dump.
const FIRST_AFTER: Duration = Duration::from_secs(30);
/// The dumps of one stall come this far apart, and no more of them than this.
const EVERY: Duration = Duration::from_secs(60);
const MOST: u32 = 10;

#[derive(Default)]
pub(in crate::p2p::swarm) struct StallWatch {
    head: Option<(u64, Instant)>,
    dumped: Option<Instant>,
    dumps: u32,
    last_step: Option<(Instant, &'static str, u64)>,
    head_busy: u64,
}

impl StallWatch {
    /// The last sync step that went through, for the next dump.
    pub(in crate::p2p::swarm) fn note_step(&mut self, step: &'static str, height: u64) {
        self.last_step = Some((Instant::now(), step, height));
    }

    /// A scheduler turn that found the head busy and asked nothing.
    pub(in crate::p2p::swarm) fn note_head_busy(&mut self) {
        self.head_busy = self.head_busy.saturating_add(1);
    }
}

pub(in crate::p2p::swarm) fn report_sync_stall(
    node: &NodeHost,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    let now = Instant::now();
    // Use the last readable head when a fresh head read is blocked.
    let head = match node.try_head() {
        Ok(head) => head.height(),
        Err(_) => {
            state.stall.note_head_busy();
            match state.stall.head {
                Some((height, _)) => height,
                None => return,
            }
        }
    };
    let since = match state.stall.head {
        Some((height, since)) if height == head => since,
        _ => {
            state.stall.head = Some((head, now));
            state.stall.dumped = None;
            state.stall.dumps = 0;
            return;
        }
    };
    let ahead = state
        .sessions
        .values()
        .filter_map(PeerSession::remote_height)
        .filter(|height| *height > head)
        .max();
    let Some(ahead) = ahead else {
        return;
    };
    if now.saturating_duration_since(since) < FIRST_AFTER
        || state.stall.dumps >= MOST
        || state
            .stall
            .dumped
            .is_some_and(|at| now.saturating_duration_since(at) < EVERY)
    {
        return;
    }
    state.stall.dumped = Some(now);
    state.stall.dumps += 1;
    let last_step = state.stall.last_step.map_or_else(
        || "none".to_string(),
        |(at, step, height)| {
            format!(
                "{step} at {height}, {} ms ago",
                now.saturating_duration_since(at).as_millis()
            )
        },
    );
    warn!(
        head,
        ahead,
        still_ms = now.saturating_duration_since(since).as_millis(),
        dump = state.stall.dumps,
        sessions = state.sessions.len(),
        active_sync_peer = ?state.active_sync_peer,
        preferred_sync_peer = ?state.preferred_sync_peer,
        active_sync_stage = ?state.active_sync_stage,
        private_items_wait_ms = ?state
            .private_items_wait
            .map(|(_, at)| now.saturating_duration_since(at).as_millis()),
        head_busy_turns = state.stall.head_busy,
        last_step = %last_step,
        "public swarm sync stalled: a peer is ahead and no cut came"
    );
    for (peer, session) in &state.sessions {
        let floor = session
            .remote_history_capability()
            .map(|(_, floor, _)| floor);
        warn!(
            peer = %peer,
            authenticated = session.is_authenticated(),
            node_authenticated = session.node_authenticated(),
            remote = ?session.remote_height(),
            floor = ?floor,
            deferred_range = session.deferred(Deferred::Range),
            deferred_bodies = session.deferred(Deferred::Bodies),
            silent = state.silence.is_silent(peer),
            sync_slot = state.requests.can_insert(ProtocolLane::Sync, *peer),
            sync_active = session.sync_active(),
            next_range = session.range_block(head, now).unwrap_or("would be asked now"),
            open = %state.requests.describe_open(*peer, now),
            state = %session.stall(),
            "public swarm sync stalled: session"
        );
    }
    warn!(
        sync_validation_free = work.sync_validation.available_permits(),
        cut_apply_free = work.cut_apply.available_permits(),
        history_serve_free = work.history_serve.available_permits(),
        private_items_free = work.private_items.available_permits(),
        transactions_free = work.transactions.available_permits(),
        open_sync = state.requests.pending_on(ProtocolLane::Sync),
        "public swarm sync stalled: workers"
    );
}
