use super::{
    MAX_RELAY_DISPATCHES_PER_TICK, PeerSession, RunnerState, WorkQueues, request_preferred_range,
    send_relay_request, send_shared_work_sync_request, send_wanted_work_request,
    send_work_sync_request,
};
use crate::p2p::{compact_work::PartialWork, host::NodeHost};
use libp2p::{PeerId, Swarm};
use std::collections::HashMap;
use tenrai_primitives::Hash384;
use tracing::debug;

use super::super::super::wire::{
    MAX_TRANSACTION_INVENTORY_IDS, MAX_WORK_INVENTORY_IDS, PeerMessage,
};
use super::super::{
    behaviour::Behaviour,
    inventory::InventoryId,
    live_work::LiveWorkTake,
    relay::{FetchReadiness, RelayFetch, RelayState},
    request_tracker::{
        ExpectedRelayResponse, PendingRequest, ProtocolLane, RelaySlot, RequestTracker,
    },
    session::{Deferred, WorkSyncRequest, WorkTicket},
    sync_rate::{MIN_OWED_BODIES, shares},
    waiting_transactions::WaitingTransactions,
    work::{CutApplyMode, Work, start_work},
};

mod live_work;
pub(in crate::p2p::swarm::runner) use live_work::*;
mod transaction_reminder;
pub(in crate::p2p::swarm::runner) use transaction_reminder::*;

/// A request of a sync shared between peers carries at least this many bodies.
const MIN_SHARED_BODIES: usize = 4;

/// One cut cannot name more work than its registration cap.
const MAX_WANTED_WORK: usize =
    tenrai_primitives::params::consensus::MAX_REGISTRATION_BLOCK_CAP as usize;

pub(super) fn announce_cut(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState, id: Hash384) {
    let now = std::time::Instant::now();
    let object = InventoryId::Cut(id);
    state.relay.mark_known(object, now);
    let mut sent = 0;
    for peer in relay_order(state, id, 0) {
        if sent == state.relay_fanout {
            break;
        }
        if !state.requests.has_relay_slot(RelaySlot::Announcement, peer)
            || !state.relay.should_announce(peer, object, now)
        {
            state.metrics.record_suppressed();
            #[cfg(test)]
            super::super::trace::record(
                state.local_peer,
                Some(peer),
                "CutAnnounceSuppressed",
                String::new(),
            );
            continue;
        }
        #[cfg(test)]
        super::super::trace::record(state.local_peer, Some(peer), "CutAnnounced", String::new());
        if send_relay_request(
            swarm,
            state,
            peer,
            PeerMessage::CutInventory(vec![id]),
            PendingRequest::cut_inventory(peer, id),
        )
        .is_err()
        {
            state.relay.cancel_announcement(peer, object, now);
        } else {
            sent += 1;
        }
    }
}

/// Schedules at most one certificate plan or stale-stage cleanup at a time.
pub(super) fn dispatch_sync_cut_plans(node: &NodeHost, state: &mut RunnerState, work: &WorkQueues) {
    state.collect_retired_sync_stages();
    state.retry_sync_stage_cleanup_if_due(std::time::Instant::now());
    if state.active_sync_stage.is_some() {
        return;
    }
    let Ok(permit) = work.cut_apply.clone().try_acquire_owned() else {
        return;
    };
    if let Some(ticket) = state.retired_sync_stages.pop_front() {
        state.active_sync_stage = Some(ticket);
        start_work(
            node.clone(),
            Work::DiscardSyncStage { ticket },
            permit,
            work.completions.clone(),
        );
        return;
    }
    let owner = state.next_sync_stage_owner;
    let Some(next_owner) = owner.checked_add(1) else {
        return;
    };
    let mut peers = authenticated_peers(&state.sessions);
    peers.sort_by_key(|peer| peer.to_bytes());
    let next = peers.into_iter().find_map(|peer| {
        state.sessions.get_mut(&peer).and_then(|session| {
            session
                .take_pending_cut_plan(owner)
                .map(|plan| (peer, plan))
        })
    });
    let Some((peer, plan)) = next else {
        drop(permit);
        return;
    };
    state.next_sync_stage_owner = next_owner;
    state.active_sync_stage = Some(plan.ticket);
    start_work(
        node.clone(),
        Work::SyncCutPlan {
            peer,
            ticket: plan.ticket,
            cut: Box::new(plan.cut),
            ahead: plan.ahead,
        },
        permit,
        work.completions.clone(),
    );
}

/// Puts every cut whose work is now complete through the replay path.
pub(super) fn dispatch_ready_cuts(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    for peer in authenticated_peers(&state.sessions) {
        apply_ready_cut(node, swarm, state, work, peer);
    }
}

pub(super) fn apply_ready_cut(
    node: &NodeHost,
    _swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    peer: PeerId,
) {
    if node.require_durable_commit_headroom().is_err() {
        state
            .metrics
            .record_deferred(crate::p2p::metrics::MessageClass::CutAnnounce);
        return;
    }
    let Some(_session) = state.sessions.get(&peer) else {
        return;
    };
    let Ok(permit) = work.cut_apply.clone().try_acquire_owned() else {
        // The next tick retries; a busy validation queue is not peer misconduct.
        return;
    };
    let ready = state
        .sessions
        .get_mut(&peer)
        .map(super::super::session::PeerSession::take_ready_cut)
        .unwrap_or(super::super::session::ReadyCut::Waiting);
    let (ready, mode, ticket) = match ready {
        super::super::session::ReadyCut::Ready(ready) => {
            let ticket = state
                .sessions
                .get(&peer)
                .and_then(super::super::session::PeerSession::applying_ticket);
            (ready, CutApplyMode::Sync, ticket)
        }
        super::super::session::ReadyCut::Stale(ready) => {
            let ticket = state
                .sessions
                .get(&peer)
                .and_then(super::super::session::PeerSession::applying_ticket);
            (ready, CutApplyMode::HistoricalSync, ticket)
        }
        super::super::session::ReadyCut::Waiting => return,
    };
    let Some(ticket) = ticket else {
        return;
    };
    if state.active_sync_stage != Some(ticket) {
        if let Some(session) = state.sessions.get_mut(&peer) {
            session.abort_cut_apply(ticket);
            session.retire_active_stage();
        }
        state.queue_retired_sync_stage(ticket);
        return;
    }
    let expected_id = ready.candidate.id();
    start_work(
        node.clone(),
        Work::LiveCut {
            peer,
            cut: Box::new(ready),
            expected_id,
            mode,
            ticket: Some(ticket),
        },
        permit,
        work.completions.clone(),
    );
}

pub(super) fn announce_work(state: &mut RunnerState, id: Hash384) {
    crate::block_trace::note(
        &id,
        crate::block_trace::Stage::Relayed,
        format_args!("peers={}", state.sessions.len()),
    );
    let now = std::time::Instant::now();
    let object = InventoryId::Work(id);
    state.relay.mark_known(object, now);
    state.relay.queue_local_work(id);
}

/// Work the local validator needs for its vote. Nobody announced it here, or the announcement
/// was lost, so every connected peer counts as a possible source; members that signed for
/// holding it count as holders, and holders are asked first.
pub(super) fn want_work(state: &mut RunnerState, wanted: crate::p2p::host::WantedWork) {
    let now = std::time::Instant::now();
    let peers = authenticated_peers(&state.sessions);
    let holders = wanted
        .holders
        .into_iter()
        .filter(|holder| peers.contains(holder))
        .collect::<Vec<_>>();
    for id in wanted.ids.into_iter().take(MAX_WANTED_WORK) {
        state.wanted_timeline.wanted(id, now);
        state.relay.want_work(&peers, &holders, id, now);
    }
}

/// Inventories each tick and peer while a peer hears of the pending work, at most.
const GREETING_INVENTORIES_PER_TICK: usize = 8;
/// A block held this long and not yet in an availability queue may have missed a peer.
const WORK_REMINDER_AFTER: std::time::Duration = std::time::Duration::from_secs(5);
/// Blocks one reminder names: 49 KiB at most, whatever waits.
const MAX_WORK_PER_REMINDER: usize = 1_024;

/// Tells peers again of the blocks that linger here, so that a block that missed some of them
/// gets to a quorum long before its window ends, and the payments it carries with it.
fn remind_of_lingering_work(node: &NodeHost, state: &mut RunnerState) {
    let now = std::time::Instant::now();
    let Some(round) = state.relay.reminder_due(now) else {
        return;
    };
    let Ok(lingering) =
        node.try_lingering_availability_ids(WORK_REMINDER_AFTER, MAX_WORK_PER_REMINDER, round)
    else {
        return;
    };
    if lingering.is_empty() {
        return;
    }
    for peer in relay_order(state, lingering[0], round)
        .into_iter()
        .take(state.relay_fanout)
    {
        state.relay.remind(peer, &lingering, now);
    }
}

/// Tells peers that connected of the blocks this node holds and no cut registered yet. While a
/// peer was away it heard of none of them, and a proposer names only blocks a quorum holds, so
/// without this a block that reached too few validators would wait for its window to end.
pub(super) fn flush_greetings(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    remind_of_lingering_work(node, state);
    let waiting = state.relay.peers_to_greet();
    if !waiting.is_empty()
        && let Ok(pending) = node.try_pending_availability_ids()
    {
        for peer in waiting {
            state.relay.greet(peer, pending.clone());
        }
    }
    let now = std::time::Instant::now();
    for peer in state.relay.greeted_peers() {
        for _ in 0..GREETING_INVENTORIES_PER_TICK {
            if !state.requests.has_relay_slot(RelaySlot::Announcement, peer) {
                break;
            }
            let ids = state.relay.take_greeting(peer, MAX_WORK_INVENTORY_IDS);
            if ids.is_empty() {
                break;
            }
            let announced = ids
                .into_iter()
                .filter(|id| {
                    state
                        .relay
                        .should_announce(peer, InventoryId::Work(*id), now)
                })
                .collect::<Vec<_>>();
            if announced.is_empty() {
                continue;
            }
            let sent = PendingRequest::work_inventory(peer, &announced).is_some_and(|pending| {
                send_relay_request(
                    swarm,
                    state,
                    peer,
                    PeerMessage::WorkInventory(announced.clone()),
                    pending,
                )
                .is_ok()
            });
            if !sent {
                for id in &announced {
                    state
                        .relay
                        .cancel_announcement(peer, InventoryId::Work(*id), now);
                }
                state.relay.return_greeting(peer, announced);
                break;
            }
        }
    }
}

// A peer may already know part of the batch. Retry only IDs that went to no peer.
fn mark_sent(batch: &[Hash384], announced: &[Hash384], sent: &mut [bool]) {
    if batch.len() == announced.len() {
        sent[..batch.len()].fill(true);
        return;
    }
    // Filtering preserves the order of the batch.
    let mut remaining = batch.iter().zip(sent);
    for id in announced {
        if let Some((_, flag)) = remaining.find(|(candidate, _)| *candidate == id) {
            *flag = true;
        }
    }
}

/// Coalesces local work identifiers so WAN relay does not consume one stream per block.
pub(super) fn flush_work_announcements(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    if state.sessions.is_empty() {
        return;
    }
    let mut waiting = state.relay.local_work_len();
    while waiting > 0 {
        let ids = state
            .relay
            .take_local_work(MAX_WORK_INVENTORY_IDS.min(waiting));
        let Some(first) = ids.first().copied() else {
            return;
        };
        waiting -= ids.len();
        let peers = relay_order(state, first, 0);
        let now = std::time::Instant::now();
        let mut retry = peers.is_empty();
        let mut delivered = 0;
        let mut sent_ids = [false; MAX_WORK_INVENTORY_IDS];
        for peer in peers {
            if delivered == state.relay_fanout {
                break;
            }
            if !state.requests.has_relay_slot(RelaySlot::Announcement, peer) {
                state.metrics.record_suppressed();
                retry = true;
                continue;
            }
            let announced = ids
                .iter()
                .copied()
                .filter(|id| {
                    state
                        .relay
                        .should_announce(peer, InventoryId::Work(*id), now)
                })
                .collect::<Vec<_>>();
            if announced.is_empty() {
                continue;
            }
            let sent = PendingRequest::work_inventory(peer, &announced).is_some_and(|pending| {
                send_relay_request(
                    swarm,
                    state,
                    peer,
                    PeerMessage::WorkInventory(announced.clone()),
                    pending,
                )
                .is_ok()
            });
            if sent {
                delivered += 1;
                mark_sent(&ids, &announced, &mut sent_ids);
            } else {
                retry = true;
                for id in announced {
                    state
                        .relay
                        .cancel_announcement(peer, InventoryId::Work(id), now);
                }
            }
        }
        if retry {
            for (id, sent) in ids.into_iter().zip(sent_ids) {
                if !sent {
                    state.relay.queue_local_work(id);
                }
            }
        }
    }
}

pub(super) fn flush_transaction_announcements(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    if state.sessions.is_empty() {
        return;
    }
    let mut waiting = state.relay.local_transaction_len();
    while waiting > 0 {
        let ids = state
            .relay
            .take_local_transactions(MAX_TRANSACTION_INVENTORY_IDS.min(waiting));
        let Some(first) = ids.first().copied() else {
            return;
        };
        waiting -= ids.len();
        let peers = relay_order(state, first, state.relay.transaction_round());
        let now = std::time::Instant::now();
        let mut retry = peers.is_empty();
        let mut delivered = 0;
        let mut sent_ids = [false; MAX_TRANSACTION_INVENTORY_IDS];
        for peer in peers {
            if delivered == state.relay_fanout {
                break;
            }
            if !state.requests.has_relay_slot(RelaySlot::Announcement, peer) {
                state.metrics.record_suppressed();
                state.request_stats.peer(peer).transactions_held_back += ids.len() as u64;
                retry = true;
                continue;
            }
            let announced = ids
                .iter()
                .copied()
                .filter(|id| {
                    state
                        .relay
                        .should_announce(peer, InventoryId::Transaction(*id), now)
                })
                .collect::<Vec<_>>();
            if announced.is_empty() {
                continue;
            }
            let within_budget = state.sessions.get_mut(&peer).is_some_and(|session| {
                session.take_transaction_announcements(now, announced.len())
            });
            if !within_budget {
                state.metrics.record_suppressed();
                state.request_stats.peer(peer).transactions_over_budget += announced.len() as u64;
                // Not sent, so not announced: the peer hears of them once the budget refills.
                for id in announced {
                    state
                        .relay
                        .cancel_announcement(peer, InventoryId::Transaction(id), now);
                }
                retry = true;
                continue;
            }
            let sent =
                PendingRequest::transaction_inventory(peer, &announced).is_some_and(|pending| {
                    send_relay_request(
                        swarm,
                        state,
                        peer,
                        PeerMessage::TransactionInventory(announced.clone()),
                        pending,
                    )
                    .is_ok()
                });
            if sent {
                delivered += 1;
                mark_sent(&ids, &announced, &mut sent_ids);
                state.request_stats.peer(peer).transactions_announced += announced.len() as u64;
            } else {
                retry = true;
                for id in announced {
                    state
                        .relay
                        .cancel_announcement(peer, InventoryId::Transaction(id), now);
                }
            }
        }
        if retry {
            for (id, sent) in ids.into_iter().zip(sent_ids) {
                if !sent {
                    state.relay.queue_local_transaction(id);
                }
            }
        }
    }
}

pub(super) fn dispatch_relay(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
) {
    // Blocks that passed their TenQ check only wait for transactions, so they go first.
    super::request_work_transactions(swarm, state);
    super::super::private_relay::dispatch(node, swarm, state, work);
    state.relay.set_pool_room(node.work_pool_has_room());
    // While catching up, defer transactions until synchronized
    // and live work until near the head. Prioritize sync and finality.
    let local = node.try_head().ok().map(|head| head.height());
    let far_for_work = local.is_some_and(|local| state.too_far_behind_for_live_work(node, local));
    let behind_for_transactions =
        local.is_some_and(|local| state.too_far_behind_for_transactions(node, local));
    if !far_for_work && state.relay.holds_set_aside_work() {
        let restored = state
            .relay
            .restore_set_aside_work(std::time::Instant::now());
        if restored > 0 {
            debug!(
                restored,
                "public swarm asks again for the blocks it set aside while catching up"
            );
        }
    }
    let transaction_room = state.relay.has_transaction_room(std::time::Instant::now());
    for turn in 0..MAX_RELAY_DISPATCHES_PER_TICK {
        let now = std::time::Instant::now();
        let readiness = |requests: &RequestTracker, peer, slot| {
            if !transaction_room && matches!(slot, RelaySlot::Transactions) {
                return FetchReadiness::Deferred;
            }
            // Leave room for a full response even when replacing a stalled download.
            if matches!(slot, RelaySlot::Work)
                && live_room(&state.live_work, &state.partial_work, requests, peer)
                    < crate::p2p::wire::MAX_LIVE_WORK_IDS
            {
                return FetchReadiness::Deferred;
            }
            relay_fetch_readiness(
                node,
                &state.sessions,
                requests,
                &state.waiting_transactions,
                &state.silence,
                peer,
                slot,
            )
        };
        let replacement = if turn == 0 {
            state
                .requests
                .switch_stalled(&mut state.relay, now, |requests, peer, slot| {
                    let allowed = match slot {
                        RelaySlot::Work => !far_for_work,
                        RelaySlot::Transactions => !behind_for_transactions,
                        _ => false,
                    };
                    allowed && readiness(requests, peer, slot) == FetchReadiness::Ready
                })
        } else {
            None
        };
        let Some(fetch) = replacement.or_else(|| {
            state
                .relay
                .next_fetch(now, |peer, slot| readiness(&state.requests, peer, slot))
        }) else {
            return;
        };
        let peer = fetch.peer();
        match &fetch {
            // Defer these blocks without marking them known. Finality may still need them.
            RelayFetch::Work { ids, .. } if far_for_work => {
                state.relay.set_aside_work(peer, ids, now);
                continue;
            }
            // Keep these items eligible for a later announcement.
            RelayFetch::Transactions { ids, .. } if behind_for_transactions => {
                state.relay.skip_transactions(ids);
                continue;
            }
            _ => {}
        }
        let (message, pending) = match &fetch {
            RelayFetch::Work { ids, .. } if fetches_whole(state, peer, ids) => {
                if state.relay.reserve_fetch(&fetch, now)
                    && send_wanted_work_request(swarm, state, peer, ids.clone()).is_err()
                {
                    state.relay.fetch_failed(&fetch, now);
                }
                continue;
            }
            RelayFetch::Work { ids, .. } => {
                let Some(pending) = state.requests.live_work_fetch(peer, ids) else {
                    return;
                };
                (PeerMessage::GetCompactWork { ids: ids.clone() }, pending)
            }
            RelayFetch::Transactions { ids, .. } => {
                let Some(pending) = PendingRequest::transaction_fetch(peer, ids) else {
                    state.relay.fetch_failed(&fetch, now);
                    continue;
                };
                (PeerMessage::GetTransactions { ids: ids.clone() }, pending)
            }
        };
        if !state
            .requests
            .can_insert_request(ProtocolLane::Relay, &pending)
        {
            return;
        }
        if !state.relay.reserve_fetch(&fetch, now) {
            continue;
        }
        if send_relay_request(swarm, state, peer, message, pending).is_err() {
            state.relay.fetch_failed(&fetch, now);
        } else {
            let requests = state.request_stats.peer(peer);
            match &fetch {
                RelayFetch::Work { ids, .. } => requests.relay_blocks_asked += ids.len() as u64,
                RelayFetch::Transactions { ids, .. } => {
                    requests.transactions_asked += ids.len() as u64;
                }
            }
        }
    }
}

/// Blocks the local finality waits for come whole over the sync lane while the provider has the
/// slot for them free: their compact form mostly lacks transactions this node has not seen yet,
/// and a second round trip for those would hold the proposal back.
fn fetches_whole(state: &RunnerState, peer: PeerId, ids: &[Hash384]) -> bool {
    ids.len() <= PeerSession::bodies_per_request()
        && ids.iter().all(|id| state.relay.wants(id))
        && state.requests.has_wanted_body_slot(peer)
}

/// Blocks the live queue still has places for from `peer`, past those it holds, those on their way
/// and those waiting for their transactions.
fn live_room(
    live_work: &super::super::live_work::LiveWorkQueue,
    partial_work: &super::super::partial_work::PartialWorkQueue,
    requests: &RequestTracker,
    peer: PeerId,
) -> usize {
    let (peer_waiting, waiting) = partial_work.waiting(peer);
    let bytes = |blocks: usize| {
        u64::try_from(blocks)
            .unwrap_or(u64::MAX)
            .saturating_mul(live_work.work_bytes())
    };
    let (peer_owed, owed) = requests.live_bytes_owed(peer);
    live_work.room_for(
        peer,
        (
            peer_owed.saturating_add(bytes(peer_waiting)),
            owed.saturating_add(bytes(waiting)),
        ),
    )
}

/// A silent peer gets no new fetch: what it was asked for is asked of the next provider.
fn relay_fetch_readiness(
    node: &NodeHost,
    sessions: &HashMap<PeerId, PeerSession>,
    requests: &RequestTracker,
    waiting: &WaitingTransactions,
    silence: &super::super::silence::SilentPeers,
    peer: PeerId,
    slot: RelaySlot,
) -> FetchReadiness {
    let free = match slot {
        RelaySlot::Transactions => {
            requests.has_transaction_slot(peer, waiting.for_peer(peer), waiting.len())
        }
        // Finality can request full blocks through its reserved slot
        // while the ordinary relay slots are busy.
        RelaySlot::WantedWork => {
            requests.has_relay_slot(slot, peer) || requests.has_wanted_body_slot(peer)
        }
        slot => requests.has_relay_slot(slot, peer),
    };
    if node.require_optional_ingress().is_err() {
        FetchReadiness::Deferred
    } else if silence.is_silent(&peer)
        || !sessions
            .get(&peer)
            .is_some_and(PeerSession::is_authenticated)
    {
        FetchReadiness::Unavailable
    } else if free {
        FetchReadiness::Ready
    } else {
        FetchReadiness::Deferred
    }
}

#[cfg(test)]
mod tests;
