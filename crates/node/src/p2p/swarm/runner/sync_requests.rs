use super::*;

pub(super) fn send_sync_request(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    message: PeerMessage,
) -> io::Result<()> {
    let pending = PendingRequest::sync(peer, &message)
        .ok_or_else(|| invalid_data("attempted to send an invalid sync request"))?;
    mark!(
        state,
        Some(peer),
        "SyncRequestSent",
        format!("{:?}", pending.kind)
    );
    if !state
        .requests
        .can_insert_request(ProtocolLane::Sync, &pending)
    {
        return Err(invalid_data("peer has too many pending sync requests"));
    }
    let id = swarm
        .behaviour_mut()
        .sync
        .send_request(&peer, WireRequest::from(message));
    assert!(state.requests.insert(ProtocolLane::Sync, id, pending));
    Ok(())
}

pub(in crate::p2p::swarm) fn send_work_sync_request(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    request: &WorkSyncRequest,
) -> io::Result<()> {
    mark!(
        state,
        Some(peer),
        "GetWorkSent",
        format!("ids={} {}", request.tickets.len(), peer_state(state, peer))
    );
    send_body_request(
        swarm,
        state,
        PendingRequest::work_sync(peer, request.tickets.clone()),
        request.message(),
    )?;
    count_body_request(state, peer, request);
    Ok(())
}

/// Bodies of `owner`'s sync, asked of another peer that holds the same certified cuts.
pub(in crate::p2p::swarm) fn send_shared_work_sync_request(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    owner: PeerId,
    request: &WorkSyncRequest,
) -> io::Result<()> {
    mark!(
        state,
        Some(peer),
        "GetWorkSent",
        format!("ids={} for={owner}", request.tickets.len())
    );
    send_body_request(
        swarm,
        state,
        PendingRequest::shared_work_sync(peer, owner, request.tickets.clone()),
        request.message(),
    )?;
    count_body_request(state, peer, request);
    Ok(())
}

/// A block the local finality waits for, asked whole of the peer that sent it in compact form
/// without all its transactions. The sync lane serves pooled blocks from the served index, so
/// the answer waits for no engine lock; the transactions are asked for as well, and whichever
/// completes the block first counts.
pub(in crate::p2p::swarm) fn send_wanted_work_request(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    ids: Vec<Hash384>,
) -> io::Result<()> {
    let blocks = ids.len();
    send_body_request(
        swarm,
        state,
        PendingRequest::wanted_work(peer, ids.clone()),
        PeerMessage::GetWork { ids },
    )?;
    state.request_stats.peer(peer).wanted_whole += blocks as u64;
    debug!(peer = %peer, blocks, "public swarm asks for blocks its finality waits for whole");
    Ok(())
}

fn send_body_request(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    pending: PendingRequest,
    message: PeerMessage,
) -> io::Result<()> {
    let peer = pending.peer;
    if !state
        .requests
        .can_insert_request(ProtocolLane::Sync, &pending)
    {
        return Err(invalid_data("sync body request capacity is exhausted"));
    }
    let bodies = match &message {
        PeerMessage::GetWork { ids } => ids.len(),
        _ => 0,
    };
    let now = std::time::Instant::now();
    let due = state.sync_rates.due(
        &peer,
        state.requests.owed_sync_bodies(peer),
        bodies,
        state.sessions.get(&peer).and_then(PeerSession::round_trip),
        now,
    );
    let id = swarm
        .behaviour_mut()
        .sync
        .send_request(&peer, WireRequest::from(message));
    if !state.requests.insert_sync_body(id, pending, due) {
        disconnect_peer(swarm, state, peer);
        return Err(io::Error::other(
            "sync body request tracker rejected a reserved request",
        ));
    }
    state.sync_rates.sent(peer, now);
    Ok(())
}

/// Asks for a block the local finality waits for whole when its compact form lacked
/// transactions, once per block and only while its sender has the slot for such blocks free.
pub(super) fn ask_wanted_work_whole(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    id: Hash384,
) {
    if !state.relay.wants(&id)
        || state.requests.asks_whole(&id)
        || !state.requests.has_wanted_body_slot(peer)
    {
        return;
    }
    match send_wanted_work_request(swarm, state, peer, vec![id]) {
        Ok(()) => state.wanted_timeline.detour(id, Detour::Whole),
        Err(error) => {
            debug!(peer = %peer, %error, "public swarm could not ask for a block its finality waits for whole");
        }
    }
}

fn count_body_request(state: &mut RunnerState, peer: PeerId, request: &WorkSyncRequest) {
    let requests = state.request_stats.peer(peer);
    requests.body_requests += 1;
    requests.bodies_asked += request.tickets.len() as u64;
}

/// Asks the senders of compact blocks for the transactions this node lacks, as many blocks per
/// request as one live fetch carries. The blocks wait for a free request slot; one that waited
/// too long is fetched again.
pub(in crate::p2p::swarm) fn request_work_transactions(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
) {
    let now = std::time::Instant::now();
    for (peer, block_id) in state.partial_work.expire(now) {
        let fetch = RelayFetch::Work {
            peer,
            ids: vec![block_id],
        };
        state.relay.fetch_failed(&fetch, now);
    }
    for peer in state.partial_work.ready(now) {
        loop {
            let count = state.partial_work.batch_for(peer, now);
            if count == 0 || !state.requests.can_fetch_work_transactions(peer, count) {
                break;
            }
            let relay = &state.relay;
            let partials = state.partial_work.take(peer, count, |id| relay.wants(id));
            let blocks = partials
                .iter()
                .map(|partial| WorkPositions {
                    block_id: partial.block_id(),
                    indexes: partial.missing(),
                })
                .collect::<Vec<_>>();
            let fetch = RelayFetch::Work {
                peer,
                ids: blocks.iter().map(|wanted| wanted.block_id).collect(),
            };
            mark!(
                state,
                Some(peer),
                "WorkTransactionsWanted",
                format!("blocks={}", blocks.len())
            );
            let sent = state
                .requests
                .work_transactions_fetch(peer, partials)
                .is_ok_and(|pending| {
                    let message = PeerMessage::GetWorkTransactions(blocks);
                    send_relay_request(swarm, state, peer, message, pending).is_ok()
                });
            if !sent {
                state.relay.fetch_failed(&fetch, now);
                break;
            }
        }
    }
}

pub(in crate::p2p::swarm) fn send_relay_request(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    message: PeerMessage,
    pending: PendingRequest,
) -> io::Result<()> {
    if !state
        .requests
        .can_insert_request(ProtocolLane::Relay, &pending)
    {
        return Err(invalid_data("peer has too many pending relay requests"));
    }
    let download = pending.download();
    let id = swarm
        .behaviour_mut()
        .relay
        .send_request(&peer, WireRequest(message, download.clone()));
    assert!(state.requests.insert(ProtocolLane::Relay, id, pending));
    if let Some(stream) = download {
        let rtt = state.sessions.get(&peer).and_then(PeerSession::round_trip);
        state.requests.watch_download(id, stream, rtt);
    }
    Ok(())
}

pub(in crate::p2p::swarm) fn send_response(
    swarm: &mut Swarm<Behaviour>,
    route: ResponseRoute,
    message: PeerMessage,
) {
    let result = match route {
        ResponseRoute::Sync(channel) => swarm
            .behaviour_mut()
            .sync
            .send_response(channel, WireResponse(message)),
        ResponseRoute::Relay(channel) => swarm
            .behaviour_mut()
            .relay
            .send_response(channel, WireResponse(message)),
    };
    // An answer to a connection that closed first is lost; the peer asks again elsewhere.
    let _ = result;
}

pub(in crate::p2p::swarm) fn protocol_violation(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    error: io::Error,
) {
    mark!(state, Some(peer), "PeerQuarantined", error.to_string());
    debug!(peer = %peer, %error, "public swarm peer violated the chain protocol");
    state.admission.penalize(peer);
    state.discovery.penalize(peer);
    disconnect(swarm, state, peer, true);
}

/// Local read or validation failures are never evidence against the peer.
pub(in crate::p2p::swarm) fn handle_sync_fault(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    fault: SyncFault,
    operation: &'static str,
) {
    match fault {
        SyncFault::Peer(error) => protocol_violation(swarm, state, peer, error),
        SyncFault::FinalizedHeadConflict => {
            protocol_violation(swarm, state, peer, invalid_data(CONFLICTING_FINALIZED_HEAD));
        }
        SyncFault::Local(error) => {
            debug!(peer = %peer, %error, operation, "public swarm deferred sync after a local node fault");
        }
    }
}

pub(in crate::p2p::swarm) fn disconnect_peer(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
) {
    disconnect(swarm, state, peer, false);
}

fn disconnect(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    violation: bool,
) {
    state.metrics.record_disconnect(violation);
    remove_peer_state(state, peer);
    let _ = swarm.disconnect_peer_id(peer);
}

pub(super) fn start_session(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer_id: PeerId,
    connection_id: ConnectionId,
    endpoint: &ConnectedPoint,
    replacing: bool,
) {
    mark!(
        state,
        Some(peer_id),
        "SessionInserted",
        format!("{connection_id:?}")
    );
    let Some(generation) = next_session_generation(state) else {
        warn!(peer = %peer_id, "public swarm exhausted session generations");
        state.relay_circuits.release(connection_id);
        state.admission.release(connection_id);
        swarm.close_connection(connection_id);
        return;
    };
    let session = PeerSession::new(state.relay_limits)
        .with_generation(generation)
        .with_link(
            connection_id,
            endpoint.get_remote_address().to_string(),
            endpoint.is_dialer(),
        );
    state.sessions.insert(peer_id, session);
    state.discovery.connected(peer_id, endpoint);
    connected::connected(node, swarm, state, peer_id, replacing);
}

/// A held duplicate can take over after the selected connection has closed. A delayed Hello
/// alone does not show that the selected connection is gone: during crossed dials it may
/// belong to the losing connection and must not reverse the deterministic link selection.
pub(in crate::p2p::swarm) fn adopt_duplicate(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    peer: PeerId,
    connection_id: ConnectionId,
) {
    if state
        .sessions
        .get(&peer)
        .is_some_and(|session| session.connection().is_some())
    {
        return;
    }
    let Some((owner, endpoint)) = state.adoptable.remove(&connection_id) else {
        return;
    };
    if owner != peer {
        return;
    }
    state.duplicates.closed(connection_id);
    state
        .retired_connections
        .retain(|retired| *retired != connection_id);
    if state
        .admission
        .admit(peer, connection_id, &endpoint)
        .is_err()
    {
        swarm.close_connection(connection_id);
        return;
    }
    if !state.relay_circuits.admit(connection_id, &endpoint) {
        state.admission.release(connection_id);
        swarm.close_connection(connection_id);
        return;
    }
    mark!(
        state,
        Some(peer),
        "DuplicateAdopted",
        format!("{connection_id:?}")
    );
    if let Some(existing) = state.sessions.get(&peer) {
        let (replaced, replaced_outbound) = (existing.connection(), existing.is_outbound());
        end_session(state, peer);
        if let Some(replaced) = replaced {
            state.retire_connection(replaced);
            state.duplicates.close(swarm, replaced, replaced_outbound);
        }
    }
    start_session(node, swarm, state, peer, connection_id, &endpoint, true);
}

pub(super) fn next_session_generation(state: &mut RunnerState) -> Option<u64> {
    let generation = state.next_session_generation;
    state.next_session_generation = generation.checked_add(1)?;
    Some(generation)
}

pub(super) fn remove_peer_state(state: &mut RunnerState, peer: PeerId) {
    end_session(state, peer);
    state.discovery.disconnected(peer);
    state.relay_hints.disconnected(&peer);
}

/// Everything tied to the session. The peer itself stays connected: its proven identity and
/// its place in discovery remain, or a configured address would be dialed again at once.
pub(super) fn end_session(state: &mut RunnerState, peer: PeerId) {
    if let Some(mut session) = state.sessions.remove(&peer) {
        session.retire_active_stage();
        while let Some(ticket) = session.take_retired_stage() {
            state.queue_retired_sync_stage(ticket);
        }
        state.collect_retired_sync_stages();
    }
    if state.active_sync_peer == Some(peer) {
        state.active_sync_peer = None;
    }
    state.waiting_history.retain(|held| held.peer != peer);
    for owed in state.requests.remove_peer(peer) {
        if let Some(owner) = owed.owner.filter(|owner| *owner != peer) {
            super::super::sync_lane::requeue_shared_bodies(state, owner, &owed.work_tickets);
        }
    }
    state.live_work.remove_peer(peer);
    state.partial_work.remove_peer(peer);
    state.silence.forget(&peer);
    state.request_stats.forget(&peer);
    state.sync_rates.forget(&peer);
    // Their transactions are asked for again from the others that announced them.
    state.waiting_transactions.forget_peer(peer);
    state.relay.forget_peer(peer);
    state.private_relay.forget_peer(peer);
    state.addresses.session_ended(&peer);
}

pub(in crate::p2p::swarm) fn local_hello(
    node: &NodeHost,
    state: &RunnerState,
) -> io::Result<PeerMessage> {
    let status = node.try_sync_status().map_err(host_error)?;
    Ok(PeerMessage::Hello(hello_at(
        node,
        status,
        state.advertises_catching_up_at(node, status.head.height()),
    )))
}

pub(in crate::p2p::swarm) fn hello_at(
    node: &NodeHost,
    status: crate::p2p::host::LocalSyncStatus,
    catching_up: bool,
) -> Hello {
    let hello = Hello {
        version: super::super::super::P2P_WIRE_VERSION,
        chain_id: status.head.chain_id(),
        height: status.head.height(),
        tip: status.head.cut_id(),
        history_floor: status.history_floor,
        storage: status.storage,
        catching_up,
        rules: node.rules_announcement(),
    };
    #[cfg(test)]
    let hello = {
        let mut hello = hello;
        node.rewrite_claimed_hello_for_test(&mut hello);
        hello
    };
    hello
}

pub(super) fn local_identify_protocol(node: &NodeHost) -> io::Result<String> {
    Ok(format!(
        "/tenrai/{}/node/{}",
        node.chain_id().map_err(host_error)?,
        super::super::super::P2P_WIRE_VERSION
    ))
}
