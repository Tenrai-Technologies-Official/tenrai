use super::*;

pub(super) fn handle_swarm_event(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    identify_protocol: &str,
    work: &WorkQueues,
    event: SwarmEvent<BehaviourEvent>,
) {
    match event {
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            endpoint,
            ..
        } => {
            let proven = state.gate.identity(&peer_id);
            match state
                .relay_clients
                .established(peer_id, connection_id, &endpoint, proven)
            {
                Some(true) => {
                    debug!(validator = %peer_id, "a validator overlay connected to use this node as relay");
                    return;
                }
                Some(false) => {
                    swarm.close_connection(connection_id);
                    return;
                }
                None => {}
            }
            state.discovery.observe_dialed(peer_id, &endpoint);
            state.dial_failures.connected(&peer_id);
            if let Err(refusal) = state.admission.admit(peer_id, connection_id, &endpoint) {
                mark!(
                    state,
                    Some(peer_id),
                    "ConnectionRejected",
                    format!("{refusal:?}")
                );
                // Tearing down the peer would take an established session with it.
                warn!(peer = %peer_id, ?refusal, "public swarm refused a connection");
                swarm.close_connection(connection_id);
                return;
            }
            if !state.relay_circuits.admit(connection_id, &endpoint) {
                warn!(peer = %peer_id, "public swarm reserved inbound capacity for direct peers");
                state.admission.release(connection_id);
                swarm.close_connection(connection_id);
                return;
            }
            let replacing = state.sessions.contains_key(&peer_id);
            if let Some(existing) = state.sessions.get(&peer_id) {
                let keep_new = links::keeps_new(
                    swarm.local_peer_id(),
                    &peer_id,
                    existing.is_outbound(),
                    endpoint.is_dialer(),
                    existing
                        .link()
                        .map_or(Duration::ZERO, |link| link.since.elapsed()),
                ) && existing.node_identity() == state.gate.identity(&peer_id);
                let (replaced, replaced_outbound) = (existing.connection(), existing.is_outbound());
                mark!(
                    state,
                    Some(peer_id),
                    "Duplicate",
                    format!("{connection_id:?} keep_new={keep_new}")
                );
                if !keep_new {
                    state.relay_circuits.release(connection_id);
                    state.admission.release(connection_id);
                    state.retire_connection(connection_id);
                    if !endpoint.is_dialer() && state.adoptable.len() < MAX_ADOPTABLE_DUPLICATES {
                        state
                            .adoptable
                            .insert(connection_id, (peer_id, endpoint.clone()));
                    }
                    state
                        .duplicates
                        .close(swarm, connection_id, endpoint.is_dialer());
                    return;
                }
                // Reopen the session after a connection replacement.
                // Repeating the handshake keeps both peers' session limits in sync.
                end_session(state, peer_id);
                if let Some(replaced) = replaced {
                    state.retire_connection(replaced);
                    state.duplicates.close(swarm, replaced, replaced_outbound);
                }
            }
            start_session(
                node,
                swarm,
                state,
                peer_id,
                connection_id,
                &endpoint,
                replacing,
            );
        }
        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id,
            num_established,
            ..
        } => {
            mark!(
                state,
                Some(peer_id),
                "ConnectionClosed",
                format!("{connection_id:?} left={num_established}")
            );
            if state.relay_clients.closed(connection_id) {
                return;
            }
            state.relay_circuits.release(connection_id);
            state.admission.release(connection_id);
            state.duplicates.closed(connection_id);
            state.adoptable.remove(&connection_id);
            if num_established == 0 {
                let was_authenticated = state
                    .sessions
                    .get(&peer_id)
                    .is_some_and(PeerSession::node_authenticated);
                mark!(state, Some(peer_id), "SessionRemoved", String::new());
                remove_peer_state(state, peer_id);
                if was_authenticated {
                    info!("peer {peer_id} disconnected");
                    request_alternate_sync(node, swarm, state);
                }
            } else if state
                .sessions
                .get(&peer_id)
                .is_some_and(|session| session.connection() == Some(connection_id))
            {
                // A held duplicate may still be alive. Its next Hello can take over only after the
                // selected connection has closed.
                end_session(state, peer_id);
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Sync(event)) => {
            super::super::sync_lane::handle_sync_event(node, swarm, state, work, event)
        }
        SwarmEvent::Behaviour(BehaviourEvent::Relay(event)) => {
            super::super::relay_lane::handle_relay_event(node, swarm, state, work, event)
        }
        SwarmEvent::Behaviour(BehaviourEvent::Bootstrap(event)) => {
            let terminal = match &event {
                libp2p::request_response::Event::ResponseSent {
                    peer, request_id, ..
                } => Some((*peer, *request_id, true)),
                libp2p::request_response::Event::InboundFailure {
                    peer, request_id, ..
                } => Some((*peer, *request_id, false)),
                _ => None,
            };
            if let Some((peer, request_id, delivered)) = terminal
                && let Some(bootstrap) = state.bootstrap.as_mut()
            {
                bootstrap.upload_finished(peer, request_id, delivered);
            }
            if let Some(inbound) =
                super::super::behaviour::bootstrap_lane::handle_event(swarm, &state.sessions, event)
            {
                let session = state
                    .sessions
                    .get(&inbound.peer)
                    .filter(|session| session.node_authenticated())
                    .and_then(|session| {
                        session
                            .node_identity()
                            .map(|identity| (identity, session.generation()))
                    });
                // Existing immutable reads continue; disk pressure refuses new history leases.
                let Some((identity, generation)) = session else {
                    super::super::behaviour::bootstrap_lane::send_reject(
                        swarm,
                        inbound.peer,
                        inbound.channel,
                        crate::p2p::bootstrap_wire::BootstrapReject::Unavailable,
                    );
                    return;
                };
                let Some(bootstrap) = state.bootstrap.as_mut() else {
                    super::super::behaviour::bootstrap_lane::send_reject(
                        swarm,
                        inbound.peer,
                        inbound.channel,
                        crate::p2p::bootstrap_wire::BootstrapReject::Unavailable,
                    );
                    return;
                };
                if !bootstrap.admit(identity) {
                    super::super::behaviour::bootstrap_lane::send_reject(
                        swarm,
                        inbound.peer,
                        inbound.channel,
                        crate::p2p::bootstrap_wire::BootstrapReject::Busy,
                    );
                    return;
                }
                bootstrap.start(
                    swarm,
                    inbound,
                    identity,
                    generation,
                    Arc::clone(&work.history_serve),
                    !node.pauses_optional_background_work(),
                );
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Identify(libp2p::identify::Event::Received {
            peer_id,
            info,
            ..
        })) => {
            if info.protocol_version != identify_protocol {
                warn!(peer = %peer_id, "peer identify protocol does not match this Tenrai chain");
                protocol_violation(
                    swarm,
                    state,
                    peer_id,
                    invalid_data("peer identify protocol did not match this chain"),
                );
            } else {
                let session = state.sessions.get(&peer_id);
                let dialed = session
                    .and_then(PeerSession::link)
                    .filter(|link| link.outbound)
                    .and_then(|link| link.address.parse().ok());
                state.relay_hints.identified(
                    peer_id,
                    session.and_then(PeerSession::node_identity),
                    &info.protocols,
                    dialed.as_ref(),
                    &info.listen_addrs,
                );
                state.discovery.observe_identify(peer_id, info.listen_addrs);
                if let Some(node_identity) = state
                    .sessions
                    .get(&peer_id)
                    .filter(|session| session.is_authenticated())
                    .and_then(PeerSession::node_identity)
                {
                    state.discovery.authenticate(peer_id, node_identity);
                }
            }
        }
        SwarmEvent::Behaviour(BehaviourEvent::Ping(event))
            if event.result.is_ok()
                && state
                    .sessions
                    .get(&event.peer)
                    .is_none_or(|session| session.connection() != Some(event.connection)) => {}
        SwarmEvent::Behaviour(BehaviourEvent::Ping(event)) => match event.result {
            Ok(round_trip) => {
                note_heard(state, event.peer);
                if let Some(session) = state.sessions.get_mut(&event.peer) {
                    session.note_round_trip(round_trip);
                    if let Some(shortest) = session.round_trip() {
                        state.relay.note_round_trip(event.peer, shortest);
                    }
                }
            }
            // Download clients can stay connected without answering pings.
            Err(error) if speaks_no_ping(&error) => {}
            Err(error) => {
                debug!(peer = %event.peer, %error, "public swarm closes a silent connection");
                swarm.close_connection(event.connection);
            }
        },
        SwarmEvent::Behaviour(BehaviourEvent::Autonat(event)) => match event {
            libp2p::autonat::Event::StatusChanged {
                new: libp2p::autonat::NatStatus::Public(address),
                ..
            } => {
                info!(%address, "other nodes can reach this node");
                state.relay_hints.reachable(Some(address));
            }
            libp2p::autonat::Event::StatusChanged {
                new: libp2p::autonat::NatStatus::Private,
                ..
            } => {
                info!("other nodes cannot reach this node; it works over its own connections");
                state.relay_hints.reachable(None);
            }
            libp2p::autonat::Event::StatusChanged {
                new: libp2p::autonat::NatStatus::Unknown,
                ..
            } => state.relay_hints.reachable(None),
            // An unavailable public peer leaves reachability unknown.
            libp2p::autonat::Event::OutboundProbe(libp2p::autonat::OutboundProbeEvent::Error {
                error: libp2p::autonat::OutboundProbeError::NoServer,
                ..
            }) => {}
            // Validator overlays using this node as relay answer no AutoNAT probes.
            libp2p::autonat::Event::OutboundProbe(libp2p::autonat::OutboundProbeEvent::Error {
                error: libp2p::autonat::OutboundProbeError::OutboundRequest(error),
                ..
            }) if super::super::address_lane::unsupported_protocol(&error) => {}
            event => debug!(?event, "public swarm AutoNAT event"),
        },
        SwarmEvent::Behaviour(BehaviourEvent::Dcutr(event)) => {
            debug!(?event, "public swarm direct connection upgrade event");
        }
        SwarmEvent::Behaviour(BehaviourEvent::RelayClient(event)) => match event {
            libp2p::relay::client::Event::ReservationReqAccepted {
                relay_peer_id,
                renewal,
                ..
            } => info!(peer = %relay_peer_id, renewal, "public swarm relay reservation is active"),
            libp2p::relay::client::Event::OutboundCircuitEstablished { relay_peer_id, .. } => {
                debug!(peer = %relay_peer_id, "public swarm opened an outbound relay circuit");
            }
            libp2p::relay::client::Event::InboundCircuitEstablished { src_peer_id, .. } => {
                debug!(peer = %src_peer_id, "public swarm accepted an inbound relay circuit");
            }
        },
        SwarmEvent::Behaviour(BehaviourEvent::Upnp(event)) => {
            debug!(?event, "public swarm UPnP event");
        }
        SwarmEvent::Behaviour(BehaviourEvent::Addresses(event)) => {
            super::super::address_lane::handle_event(swarm, state, event);
            state.addresses.flush(swarm);
        }
        SwarmEvent::Behaviour(BehaviourEvent::RelayService(event)) => {
            super::super::relay_service::log_event(event);
        }
        SwarmEvent::Behaviour(BehaviourEvent::Limits(event)) => match event {},
        SwarmEvent::Behaviour(BehaviourEvent::Sources(event)) => match event {},
        SwarmEvent::NewListenAddr { address, .. } => {
            info!(
                "listening for peers on {address}; other nodes add this one with --peer {}@{address}/p2p/{}",
                hex::encode(state.local_identity.as_bytes()),
                swarm.local_peer_id()
            );
            // AutoNAT confirms no private address, so a test network names its own.
            if state.isolated {
                swarm.add_external_address(address);
            }
        }
        SwarmEvent::IncomingConnectionError { error, .. } => {
            debug!(
                error = links::reason(&error),
                "public swarm inbound connection attempt ended"
            );
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            let first = peer_id.is_none_or(|peer_id| {
                // A pending outbound dial can fail after an inbound connection succeeded.
                // Discovery stays connected until the last established connection closes.
                let connected = state
                    .sessions
                    .get(&peer_id)
                    .is_some_and(|session| session.connection().is_some())
                    || swarm.is_connected(&peer_id);
                if !connected {
                    state.discovery.disconnected(peer_id);
                }
                state.dial_failures.note(peer_id)
            });
            // Log the first failed dial while reconnecting to an unavailable peer.
            if first {
                debug!(
                    error = links::reason(&error),
                    "public swarm connection attempt ended"
                );
            }
        }
        _ => {}
    }
}

#[cfg(test)]
pub(super) fn occupancy(state: &RunnerState, work: &WorkQueues) -> String {
    let sessions = state
        .sessions
        .iter()
        .map(|(peer, session)| format!("{} {}", &peer.to_base58()[..8], session.serving()))
        .collect::<Vec<_>>()
        .join(" | ");
    format!(
        "serve={}/{} bodies={}/{} live={}/{} apply={}/{} valid={}/{} sync_req={} relay_req={} :: {sessions}",
        work.history_serve_capacity - work.history_serve.available_permits(),
        work.history_serve_capacity,
        MAX_BLOCKING_BODY_SERVE_WORK - work.body_serve.available_permits(),
        MAX_BLOCKING_BODY_SERVE_WORK,
        live_block_workers() - work.live_blocks.available_permits(),
        live_block_workers(),
        MAX_BLOCKING_CUT_APPLY_WORK - work.cut_apply.available_permits(),
        MAX_BLOCKING_CUT_APPLY_WORK,
        MAX_BLOCKING_SYNC_VALIDATION_WORK - work.sync_validation.available_permits(),
        MAX_BLOCKING_SYNC_VALIDATION_WORK,
        state.requests.pending_on(ProtocolLane::Sync),
        state.requests.pending_on(ProtocolLane::Relay),
    )
}

#[cfg(test)]
pub(super) fn peer_state(state: &RunnerState, peer: PeerId) -> String {
    state
        .sessions
        .get(&peer)
        .map(PeerSession::stall)
        .unwrap_or_else(|| "no session".to_string())
}

/// Whether a sync cut that lacks private items waits on for the relay to bring them, counted from
/// the first time it lacked them; after `PRIVATE_ITEMS_WAIT` the sync starts over, possibly from
/// another source.
pub(super) fn waits_for_private_items(
    wait: &mut Option<(CutPlanTicket, std::time::Instant)>,
    ticket: CutPlanTicket,
    now: std::time::Instant,
) -> bool {
    match *wait {
        Some((waiting, since)) if waiting == ticket => {
            now.saturating_duration_since(since) < PRIVATE_ITEMS_WAIT
        }
        _ => {
            debug!(
                height = ticket.cut_height,
                "a sync cut waits for its private items"
            );
            *wait = Some((ticket, now));
            true
        }
    }
}
