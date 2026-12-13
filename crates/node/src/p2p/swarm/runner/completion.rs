use super::*;
use crate::p2p::host::AheadCut;

pub(super) fn handle_completion(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    completion: WorkCompletion,
) {
    match completion {
        WorkCompletion::Response {
            peer,
            channel,
            reservation,
            response,
            served,
            ready,
        } => {
            if matches!(served, Some(ResponseServe::HistoryBody)) {
                debug!(
                    peer = %peer,
                    millis = ready.elapsed().as_millis(),
                    "public swarm sends a history answer after waiting for the swarm loop"
                );
            }
            if reservation.holds_historical_worker() {
                if let Some(identity) = reservation.sync_identity() {
                    let released = state.release_historical_sync_worker(identity);
                    debug_assert!(released, "history worker reservation must be owned");
                } else {
                    debug_assert!(false, "history worker reservation has no node identity");
                }
            }
            if let Some(served) = served
                && let Some(session) = state.sessions.get_mut(&peer)
            {
                match served {
                    ResponseServe::Range => {
                        let _ = session.finish_serving_range(reservation.session_generation());
                    }
                    ResponseServe::Body => {
                        let _ = session.finish_serving_body(reservation.session_generation());
                    }
                    ResponseServe::HistoryBody => {
                        let _ = session
                            .finish_serving_historical_body(reservation.session_generation());
                    }
                }
            }
            mark!(state, Some(peer), "ServeDone", String::new());
            if matches!(served, Some(ResponseServe::Range)) {
                match response.as_ref() {
                    Ok(PeerMessage::Cuts { cuts }) => debug!(
                        peer = %peer,
                        cuts = cuts.len(),
                        first = ?cuts.first().map(|cut| cut.candidate.commitment().height()),
                        millis = ready.elapsed().as_millis(),
                        "public swarm answers a cut range"
                    ),
                    Ok(_) => {}
                    Err(error) => {
                        debug!(peer = %peer, ?error, "public swarm cut range could not be served")
                    }
                }
            }
            match *response {
                Ok(response) => {
                    send_reserved_response(swarm, state, peer, channel, reservation, response)
                }
                Err(ResponseError::Busy) => {
                    let active = release_response_reservation(state, peer, reservation);
                    if active {
                        let class = match served {
                            Some(ResponseServe::Range) => {
                                crate::p2p::metrics::MessageClass::CutRange
                            }
                            Some(ResponseServe::Body | ResponseServe::HistoryBody) => {
                                crate::p2p::metrics::MessageClass::WorkBody
                            }
                            None => crate::p2p::metrics::MessageClass::TransactionRequest,
                        };
                        node.metrics().record_rejected_busy(class);
                        send_response(swarm, channel, PeerMessage::Reject(REJECT_BUSY));
                    }
                }
                Err(ResponseError::Unavailable(error)) => {
                    let active = release_response_reservation(state, peer, reservation);
                    debug!(peer = %peer, %error, "public swarm request could not be fulfilled");
                    if active {
                        send_response(swarm, channel, PeerMessage::Reject(REJECT_UNAVAILABLE));
                    }
                }
            }
            // The worker this answer held may be what a waiting history request needs.
            super::super::sync_lane::serve_waiting_history(node, swarm, state, work);
        }
        WorkCompletion::SyncWork {
            peer,
            session_generation,
            ticket,
            result,
            took,
            times,
        } => {
            let owns_completion = state.active_sync_stage == Some(ticket.into())
                && state.sessions.get(&peer).is_some_and(|session| {
                    session.matches_generation(session_generation)
                        && session.owns_work_validation(ticket)
                });
            if !owns_completion {
                return;
            }
            match result {
                Ok(Acceptance::Accepted | Acceptance::Known) => {
                    mark!(state, Some(peer), "WorkValidated", peer_state(state, peer));
                    let now = std::time::Instant::now();
                    let object = InventoryId::Work(ticket.expected_id);
                    state.relay.mark_peer_has(peer, object, now);
                    state.relay.mark_known(object, now);
                    let Some(session) = state.sessions.get_mut(&peer) else {
                        return;
                    };
                    match session.work_applied(ticket, took, times) {
                        Ok(()) => {}
                        Err(error) => protocol_violation(swarm, state, peer, error),
                    }
                }
                Err(error) => {
                    if crate::p2p::host::is_peer_misconduct(&error) {
                        protocol_violation(
                            swarm,
                            state,
                            peer,
                            io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
                        );
                        return;
                    }
                    debug!(peer = %peer, %error, "public swarm could not admit relayed work");
                    let retry = state
                        .sessions
                        .get_mut(&peer)
                        .map(|session| session.retry_after_work_failure(node));
                    state.collect_retired_sync_stages();
                    if let Some(retry) = retry {
                        match retry {
                            Ok(_) => request_preferred_range(node, swarm, state),
                            Err(error) => {
                                handle_sync_fault(swarm, state, peer, error, "retrying sync work")
                            }
                        }
                    }
                }
            }
        }
        WorkCompletion::SyncCutPlan {
            peer,
            ticket,
            result,
            took,
        } => {
            if state.active_sync_stage != Some(ticket) {
                state.queue_retired_sync_stage(ticket);
                return;
            }
            let completed = match result {
                Ok(crate::p2p::host::SyncCutPlan::Missing(missing)) => state
                    .sessions
                    .get_mut(&peer)
                    .filter(|session| session.matches_generation(ticket.session_generation))
                    .map(|session| {
                        session.finish_cut_plan(
                            ticket,
                            super::super::session::CutPlanOutcome::Missing(missing),
                        )
                    }),
                Ok(crate::p2p::host::SyncCutPlan::Historical) => state
                    .sessions
                    .get_mut(&peer)
                    .filter(|session| session.matches_generation(ticket.session_generation))
                    .map(|session| {
                        session.finish_cut_plan(
                            ticket,
                            super::super::session::CutPlanOutcome::Historical,
                        )
                    }),
                Err(error) => {
                    let reset = state
                        .sessions
                        .get_mut(&peer)
                        .filter(|session| session.matches_generation(ticket.session_generation))
                        .map(PeerSession::reset_sync);
                    state.active_sync_stage = None;
                    state.queue_retired_sync_stage(ticket);
                    state.collect_retired_sync_stages();
                    if crate::p2p::host::is_peer_misconduct(&error) {
                        protocol_violation(
                            swarm,
                            state,
                            peer,
                            io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
                        );
                    } else if let Some(Err(error)) = reset {
                        handle_sync_fault(
                            swarm,
                            state,
                            peer,
                            error.into(),
                            "resetting a failed sync plan",
                        );
                    } else {
                        debug!(peer = %peer, %error, "public swarm deferred certified cut planning");
                        request_preferred_range(node, swarm, state);
                    }
                    return;
                }
            };
            match completed {
                Some(Ok(true)) => {
                    if let Some(session) = state.sessions.get_mut(&peer) {
                        session.note_cut_plan(ticket, took);
                    }
                }
                Some(Ok(false)) | None => {
                    state.active_sync_stage = None;
                    state.queue_retired_sync_stage(ticket);
                }
                Some(Err(error)) => {
                    state.active_sync_stage = None;
                    state.queue_retired_sync_stage(ticket);
                    protocol_violation(swarm, state, peer, error);
                }
            }
        }
        WorkCompletion::SyncStageDiscarded { ticket, result } => {
            if let Err(error) = result {
                if state.active_sync_stage == Some(ticket) {
                    state.retry_sync_stage_cleanup(ticket);
                    tracing::warn!(candidate = %ticket.cut_id.to_hex(), %error, "sync stage cleanup will retry before another stage can start");
                }
                return;
            }
            state.finish_sync_stage_cleanup(ticket);
        }
        WorkCompletion::LiveRawWork {
            peer,
            session_generation,
            expected_id,
            result,
        } => {
            if !state.sessions.get(&peer).is_some_and(|session| {
                session.is_authenticated() && session.matches_generation(session_generation)
            }) {
                return;
            }
            let outcome = match &result {
                crate::p2p::host::LiveWorkAdmission::Accepted(Acceptance::Accepted) => {
                    LiveWorkOutcome::Accepted
                }
                crate::p2p::host::LiveWorkAdmission::Accepted(Acceptance::Known)
                | crate::p2p::host::LiveWorkAdmission::Early(_) => LiveWorkOutcome::Neutral,
                crate::p2p::host::LiveWorkAdmission::Busy(_) => LiveWorkOutcome::Busy,
                crate::p2p::host::LiveWorkAdmission::Incomplete(_) => LiveWorkOutcome::Incomplete,
                crate::p2p::host::LiveWorkAdmission::Rejected(_) => LiveWorkOutcome::Rejected,
            };
            state
                .live_work
                .settle(peer, expected_id, outcome, std::time::Instant::now());
            if crate::block_trace::on() {
                let name = peer.to_base58();
                let from = crate::block_trace::short(&name);
                let answer = match &result {
                    crate::p2p::host::LiveWorkAdmission::Accepted(Acceptance::Accepted) => {
                        "accepted".to_owned()
                    }
                    crate::p2p::host::LiveWorkAdmission::Accepted(Acceptance::Known) => {
                        "known".to_owned()
                    }
                    crate::p2p::host::LiveWorkAdmission::Busy(_) => "busy".to_owned(),
                    crate::p2p::host::LiveWorkAdmission::Early(_) => "early".to_owned(),
                    crate::p2p::host::LiveWorkAdmission::Incomplete(_) => "incomplete".to_owned(),
                    crate::p2p::host::LiveWorkAdmission::Rejected(error) => {
                        format!("rejected:{}", error.to_string().replace(' ', "_"))
                    }
                };
                crate::block_trace::note(
                    &expected_id,
                    crate::block_trace::Stage::Admitted,
                    format_args!("peer={from} {answer}"),
                );
            }
            match result {
                crate::p2p::host::LiveWorkAdmission::Accepted(
                    Acceptance::Accepted | Acceptance::Known,
                ) => {
                    mark!(state, Some(peer), "WorkValidated", peer_state(state, peer));
                    let now = std::time::Instant::now();
                    if let Some(times) = state.wanted_timeline.admitted(expected_id, now) {
                        debug!(
                            peer = %peer,
                            wanted_ms = times.total.as_millis(),
                            queued_ms = times.since_queued.map(|queued| queued.as_millis()),
                            live_queue = state.live_work.len(),
                            incomplete = times.detours.incomplete,
                            busy = times.detours.busy,
                            early = times.detours.early,
                            whole = times.detours.whole,
                            "public swarm holds a block its finality waited for"
                        );
                    }
                    let object = InventoryId::Work(expected_id);
                    state.relay.mark_peer_has(peer, object, now);
                    state.relay.mark_known(object, now);
                }
                // Asked for with the next relay dispatch, together with the other blocks of
                // that peer that miss transactions.
                crate::p2p::host::LiveWorkAdmission::Incomplete(partial) => {
                    let now = std::time::Instant::now();
                    state
                        .wanted_timeline
                        .detour(expected_id, Detour::Incomplete);
                    ask_wanted_work_whole(swarm, state, peer, expected_id);
                    if let Err(partial) = state.partial_work.push(peer, partial, now) {
                        state.relay.fetch_deferred(
                            &RelayFetch::Work {
                                peer,
                                ids: vec![partial.block_id()],
                            },
                            now,
                        );
                    }
                }
                // Back into the place it held while taken, with what was checked of it.
                crate::p2p::host::LiveWorkAdmission::Busy(work) => {
                    state.wanted_timeline.detour(expected_id, Detour::Busy);
                    let fetch = RelayFetch::Work {
                        peer,
                        ids: vec![expected_id],
                    };
                    if !state.live_work.requeue(peer, expected_id, work) {
                        state
                            .relay
                            .fetch_deferred(&fetch, std::time::Instant::now());
                    }
                    state
                        .metrics
                        .record_deferred(crate::p2p::metrics::MessageClass::WorkBody);
                }
                crate::p2p::host::LiveWorkAdmission::Early(work) => {
                    state.wanted_timeline.detour(expected_id, Detour::Early);
                    if !state.live_work.park(peer, expected_id, work) {
                        let fetch = RelayFetch::Work {
                            peer,
                            ids: vec![expected_id],
                        };
                        state.relay.fetch_failed(&fetch, std::time::Instant::now());
                    }
                    state
                        .metrics
                        .record_deferred(crate::p2p::metrics::MessageClass::WorkBody);
                }
                crate::p2p::host::LiveWorkAdmission::Rejected(error) => {
                    let fetch = RelayFetch::Work {
                        peer,
                        ids: vec![expected_id],
                    };
                    if crate::p2p::host::is_peer_misconduct(&error) {
                        state.relay.fetch_failed(&fetch, std::time::Instant::now());
                        protocol_violation(
                            swarm,
                            state,
                            peer,
                            io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
                        );
                        return;
                    }
                    if crate::p2p::host::is_final_work_rejection(&error) {
                        let now = std::time::Instant::now();
                        let object = InventoryId::Work(expected_id);
                        state.relay.mark_peer_has(peer, object, now);
                        state.relay.mark_known(object, now);
                        mark!(state, Some(peer), "WorkTurnedDown", error.to_string());
                        debug!(
                            peer = %peer,
                            block = %expected_id.to_hex(),
                            %error,
                            "public swarm turned down relayed work"
                        );
                        return;
                    }
                    state
                        .relay
                        .fetch_deferred(&fetch, std::time::Instant::now());
                    state
                        .metrics
                        .record_deferred(crate::p2p::metrics::MessageClass::WorkBody);
                    debug!(peer = %peer, %error, "public swarm deferred relayed raw work");
                }
            }
        }
        WorkCompletion::LiveCut {
            peer,
            expected_id,
            mode,
            ticket,
            result,
            took,
        } => {
            if mode == CutApplyMode::Relay {
                state.relay.finish_direct_cut(expected_id);
            }
            let matching_sync = ticket.is_some_and(|ticket| {
                state.active_sync_stage == Some(ticket)
                    && state.sessions.get(&peer).is_some_and(|session| {
                        session.matches_generation(ticket.session_generation)
                            && session.applying_ticket() == Some(ticket)
                    })
            });
            if mode.is_sync() && ticket.is_none() {
                debug!(peer = %peer, "public swarm dropped an unticketed sync replay completion");
                return;
            }
            match result {
                Ok(LiveCutOutcome::Ahead(_)) if mode.is_sync() => {
                    let ticket = ticket.expect("sync replays carry a plan ticket");
                    if matching_sync && let Some(session) = state.sessions.get_mut(&peer) {
                        session.abort_cut_apply(ticket);
                        session.retire_active_stage();
                    }
                    if state.active_sync_stage == Some(ticket) {
                        state.active_sync_stage = None;
                        state.queue_retired_sync_stage(ticket);
                    }
                    state.collect_retired_sync_stages();
                    debug!(peer = %peer, "sync replay unexpectedly reported an ahead cut");
                    request_preferred_range(node, swarm, state);
                }
                Ok(LiveCutOutcome::Ahead(ahead)) => {
                    // Another set's certificate is checked only through the epoch-end bridges.
                    if ahead == AheadCut::OtherSet {
                        super::bridges::request_recovery_probe(state);
                    }
                    request_preferred_range(node, swarm, state);
                }
                Ok(LiveCutOutcome::Applied(Acceptance::Accepted | Acceptance::Known)) => {
                    mark!(state, Some(peer), "CutApplied", peer_state(state, peer));
                    if mode.is_sync()
                        && let Ok(head) = node.try_head()
                    {
                        state.stall.note_step("cut applied", head.height());
                    }
                    let now = std::time::Instant::now();
                    let object = InventoryId::Cut(expected_id);
                    state.relay.mark_peer_has(peer, object, now);
                    state.relay.mark_known(object, now);
                    match mode {
                        CutApplyMode::Sync | CutApplyMode::HistoricalSync => {
                            let ticket = ticket.expect("sync replays carry a plan ticket");
                            if state.active_sync_stage == Some(ticket) {
                                state.active_sync_stage = None;
                            }
                            if matching_sync {
                                let advanced = state
                                    .sessions
                                    .get_mut(&peer)
                                    .map(|session| session.finish_applied_cut(ticket, took));
                                match advanced {
                                    Some(Ok(())) => {
                                        request_preferred_range(node, swarm, state);
                                        apply_ready_cut(node, swarm, state, work, peer);
                                    }
                                    Some(Err(error)) => {
                                        protocol_violation(swarm, state, peer, error)
                                    }
                                    None => {}
                                }
                            }
                        }
                        CutApplyMode::Relay => {}
                    }
                }
                // The relay fetches them; the cut keeps its stage and the next tick tries it again,
                // as under storage pressure.
                Err(HostError::MissingPrivateItems)
                    if matching_sync
                        && ticket.is_some_and(|ticket| {
                            waits_for_private_items(
                                &mut state.private_items_wait,
                                ticket,
                                std::time::Instant::now(),
                            )
                        }) =>
                {
                    let ticket = ticket.expect("sync replays carry a plan ticket");
                    if let Some(session) = state.sessions.get_mut(&peer) {
                        session.abort_cut_apply(ticket);
                    }
                }
                Err(HostError::MissingWork | HostError::MissingPrivateItems) => {
                    state.relay.fetch_failed(
                        &RelayFetch::Work {
                            peer,
                            ids: vec![expected_id],
                        },
                        std::time::Instant::now(),
                    );
                    if mode.is_sync() {
                        let ticket = ticket.expect("sync replays carry a plan ticket");
                        if state.active_sync_stage == Some(ticket) {
                            state.active_sync_stage = None;
                            state.queue_retired_sync_stage(ticket);
                        }
                        let reset = matching_sync.then(|| {
                            state
                                .sessions
                                .get_mut(&peer)
                                .map(|session| session.retry_after_work_failure(node))
                        });
                        state.collect_retired_sync_stages();
                        if let Some(Some(Err(error))) = reset {
                            handle_sync_fault(swarm, state, peer, error, "restarting sync");
                        } else {
                            request_preferred_range(node, swarm, state);
                        }
                    } else {
                        request_preferred_range(node, swarm, state);
                    }
                }
                Err(HostError::StoragePressure) => {
                    if mode.is_sync() {
                        let ticket = ticket.expect("sync replays carry a plan ticket");
                        if matching_sync && let Some(session) = state.sessions.get_mut(&peer) {
                            session.abort_cut_apply(ticket);
                        }
                    }
                    state
                        .metrics
                        .record_deferred(crate::p2p::metrics::MessageClass::CutAnnounce);
                    debug!(peer = %peer, "public swarm paused cut application for local storage pressure");
                }
                Err(error) => {
                    // Local finality may have installed the same cut a moment earlier.
                    let held = node
                        .try_has_cuts(&[expected_id])
                        .is_ok_and(|held| held == [true]);
                    let now = std::time::Instant::now();
                    if held {
                        state.relay.mark_known(InventoryId::Cut(expected_id), now);
                    } else {
                        state.relay.fetch_failed(
                            &RelayFetch::Work {
                                peer,
                                ids: vec![expected_id],
                            },
                            now,
                        );
                    }
                    if crate::p2p::host::is_peer_misconduct(&error) {
                        if let Some(ticket) = ticket
                            && state.active_sync_stage == Some(ticket)
                        {
                            state.active_sync_stage = None;
                            state.queue_retired_sync_stage(ticket);
                        }
                        protocol_violation(
                            swarm,
                            state,
                            peer,
                            io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
                        );
                        return;
                    }
                    mark!(state, Some(peer), "CutApplyFailed", error.to_string());
                    if crate::p2p::host::is_local_divergence(&error) {
                        if state.divergent_cut != Some(expected_id) {
                            state.divergent_cut = Some(expected_id);
                            error!(
                                cut = %expected_id.to_hex(),
                                "replaying a certified cut gave this node another state; it keeps its peers and retries, but its local state, disk or release needs checking"
                            );
                        }
                    } else if !held {
                        debug!(peer = %peer, %error, "public swarm could not apply a cut");
                    }
                    if mode.is_sync() {
                        let ticket = ticket.expect("sync replays carry a plan ticket");
                        if state.active_sync_stage == Some(ticket) {
                            state.active_sync_stage = None;
                            state.queue_retired_sync_stage(ticket);
                        }
                        if matching_sync && let Some(session) = state.sessions.get_mut(&peer) {
                            let _ = session.retry_after_work_failure(node);
                        }
                        state.collect_retired_sync_stages();
                    }
                }
            }
        }
        WorkCompletion::PrivateItemsAdmitted {
            source,
            invalid,
            early,
            busy,
            checked,
            fetch,
            check_started,
        } => {
            state
                .private_relay
                .checked(source, fetch, check_started, &checked, early);
            // A busy response leaves the item unchecked.
            // Ask the same peer again without waiting for another announcement.
            if source.is_current(&state.sessions) {
                state
                    .private_relay
                    .offer(source.peer, busy, std::time::Instant::now());
            }
            // Cached bytes remain useful after their source disconnects. Their original
            // generation owns any misconduct verdict, never the current replacement session.
            if invalid && source.is_current(&state.sessions) {
                protocol_violation(
                    swarm,
                    state,
                    source.peer,
                    invalid_data("peer sent a private item that does not verify"),
                );
            }
        }
        WorkCompletion::LiveTransactions {
            peer,
            session_generation,
            requested,
            result,
        } => {
            let active_session = state
                .sessions
                .get_mut(&peer)
                .is_some_and(|session| session.finish_transaction_admission(session_generation));
            if !active_session {
                return;
            }
            let (missing, results) = match result {
                Ok(outcome) => {
                    let requests = state.request_stats.peer(peer);
                    requests.transaction_batches += 1;
                    requests.transaction_admission_ms += outcome.took.as_millis() as u64;
                    (outcome.missing, outcome.results)
                }
                Err(HostError::StoragePressure) => {
                    defer_transaction_fetch(state, peer, requested);
                    debug!(peer = %peer, "public swarm deferred relay transactions for local storage pressure");
                    return;
                }
                Err(error) => {
                    state.relay.fetch_failed(
                        &RelayFetch::Transactions {
                            peer,
                            ids: requested,
                        },
                        std::time::Instant::now(),
                    );
                    if crate::p2p::host::is_peer_misconduct(&error) {
                        protocol_violation(
                            swarm,
                            state,
                            peer,
                            io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
                        );
                    } else {
                        debug!(peer = %peer, %error, "public swarm could not decode a relay transaction response");
                    }
                    return;
                }
            };
            if !missing.is_empty() {
                state.relay.fetch_failed(
                    &RelayFetch::Transactions { peer, ids: missing },
                    std::time::Instant::now(),
                );
            }
            let (admitted, refused) = results.iter().fold(
                (0, 0),
                |(admitted, refused), (expected, result)| match result {
                    Ok(actual) if actual == expected => (admitted + 1, refused),
                    Err(HostError::StoragePressure) => (admitted, refused),
                    _ => (admitted, refused + 1),
                },
            );
            let requests = state.request_stats.peer(peer);
            requests.transactions_admitted += admitted;
            requests.transactions_refused += refused;
            for (expected_id, result) in results {
                match result {
                    Ok(actual_id) if actual_id == expected_id => {
                        state.relay.mark_known(
                            InventoryId::Transaction(expected_id),
                            std::time::Instant::now(),
                        );
                    }
                    Ok(_) => {
                        state.relay.fetch_failed(
                            &RelayFetch::Transactions {
                                peer,
                                ids: vec![expected_id],
                            },
                            std::time::Instant::now(),
                        );
                        protocol_violation(
                            swarm,
                            state,
                            peer,
                            invalid_data("transaction acceptance returned a mismatched identifier"),
                        );
                        return;
                    }
                    Err(HostError::Mempool(error)) => {
                        use crate::chain::mempool::MempoolError;
                        // Only Duplicate proves that this body is already held and validated.
                        if matches!(error, MempoolError::Duplicate) {
                            state.relay.mark_known(
                                InventoryId::Transaction(expected_id),
                                std::time::Instant::now(),
                            );
                        } else {
                            if matches!(
                                error,
                                MempoolError::Full
                                    | MempoolError::WireCapacity
                                    | MempoolError::MassCapacity
                            ) {
                                state.relay.pool_full(std::time::Instant::now());
                            }
                            // Policy and fit checks can precede witness authentication.
                            state.relay.fetch_failed(
                                &RelayFetch::Transactions {
                                    peer,
                                    ids: vec![expected_id],
                                },
                                std::time::Instant::now(),
                            );
                        }
                    }
                    Err(error) if crate::p2p::host::is_final_transaction_rejection(&error) => {
                        state.relay.mark_known(
                            InventoryId::Transaction(expected_id),
                            std::time::Instant::now(),
                        );
                        debug!(peer = %peer, transaction = %expected_id.to_hex(), %error, "public swarm dropped a relay transaction that cannot become valid");
                    }
                    Err(HostError::StoragePressure) => {
                        defer_transaction_fetch(state, peer, vec![expected_id]);
                        debug!(peer = %peer, transaction = %expected_id.to_hex(), "public swarm deferred a relay transaction for local storage pressure");
                    }
                    Err(error) => {
                        state.relay.fetch_failed(
                            &RelayFetch::Transactions {
                                peer,
                                ids: vec![expected_id],
                            },
                            std::time::Instant::now(),
                        );
                        if !crate::p2p::host::is_peer_misconduct(&error) {
                            debug!(peer = %peer, %error, "public swarm could not admit a transaction");
                            continue;
                        }
                        protocol_violation(
                            swarm,
                            state,
                            peer,
                            io::Error::new(io::ErrorKind::InvalidData, error.to_string()),
                        );
                        return;
                    }
                }
            }
        }
        WorkCompletion::SnapshotBridge { peer, result } => {
            bridges::completed(node, swarm, state, work, peer, result);
        }
        WorkCompletion::SnapshotPackageExported { height, result } => {
            packages::exported(state, height, result);
        }
        WorkCompletion::BootstrapResponderLoaded { result } => {
            packages::loaded(node, state, result)
        }
        WorkCompletion::SnapshotPackageChecked { path, result } => {
            packages::checked(state, path, result);
        }
        WorkCompletion::ExportCheckpointReleased { height, result } => {
            packages::released(state, height, result);
        }
        WorkCompletion::AheadCheck {
            peer,
            probe,
            result,
        } => ahead_checked(node, state, peer, probe, result),
    }
}
