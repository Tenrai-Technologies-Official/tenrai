use super::*;

pub(in crate::p2p::swarm) struct WorkQueues {
    pub(in crate::p2p::swarm) history_serve: Arc<Semaphore>,
    pub(in crate::p2p::swarm) history_serve_capacity: usize,
    pub(in crate::p2p::swarm) sync_validation: Arc<Semaphore>,
    pub(in crate::p2p::swarm) live_blocks: Arc<Semaphore>,
    pub(in crate::p2p::swarm) cut_apply: Arc<Semaphore>,
    pub(in crate::p2p::swarm) body_serve: Arc<Semaphore>,
    pub(in crate::p2p::swarm) transactions: Arc<Semaphore>,
    pub(in crate::p2p::swarm) private_items: Arc<Semaphore>,
    /// One snapshot bridge job at a time; they share one collector.
    pub(in crate::p2p::swarm) bridges: Arc<Semaphore>,
    pub(in crate::p2p::swarm) completions: mpsc::Sender<WorkCompletion>,
}

pub(in crate::p2p::swarm) struct AuxiliaryServices {
    pub(in crate::p2p::swarm) bootstrap_responder: Option<Arc<BootstrapPackageResponder>>,
    pub(in crate::p2p::swarm) directory: Option<DirectoryServer>,
    pub(in crate::p2p::swarm) directory_lookup: Option<DirectoryLookup>,
}

pub(in crate::p2p::swarm) async fn run(
    node: NodeHost,
    swarm: &mut Swarm<Behaviour>,
    config: PublicP2pConfig,
    local_identity: NodeIdentityId,
    gate: Arc<PublicGate>,
    services: AuxiliaryServices,
    discovery: PeerDiscovery,
) -> io::Result<()> {
    let rules = node.rules().map_err(host_error)?;
    let relay_limits = super::super::session::RelayLimits::for_rules(rules);
    let live_work_limits = LiveWorkLimits::for_rules(rules);
    let AuxiliaryServices {
        bootstrap_responder,
        mut directory,
        directory_lookup,
    } = services;
    let (bootstrap, mut bootstrap_completion_rx) = match bootstrap_responder {
        Some(responder) => {
            let (state, receiver) = BootstrapServeState::new(responder);
            (Some(state), Some(receiver))
        }
        None => (None, None),
    };
    let (addresses, mut committees) =
        super::super::address_lane::AddressGossip::new(node.validator_addresses());
    let preferred_sync_peer = config.sync_peer.as_ref().map(|peer| peer.peer_id);
    let seed_peers = config
        .bootstrap_peers
        .iter()
        .map(|peer| peer.peer_id)
        .collect();
    let historical_serve_workers = HistoricalServeWorkers::for_role(config.validator);
    let history_serve_capacity = historical_serve_workers.capacity() + SNAPSHOT_SERVE_WORK;
    let mut state = RunnerState {
        sessions: HashMap::new(),
        next_session_generation: 1,
        next_sync_stage_owner: 1,
        active_sync_stage: None,
        retired_sync_stages: VecDeque::new(),
        sync_stage_cleanup_retry: None,
        requests: RequestTracker::new(live_work_limits),
        live_work: LiveWorkQueue::new(live_work_limits),
        wanted_timeline: super::super::wanted_timeline::WantedTimeline::default(),
        partial_work: PartialWorkQueue::for_rules(rules, live_work_limits),
        waiting_transactions: WaitingTransactions::default(),
        admission: IpAdmission::new(config.connections_per_ip()),
        gate,
        local_identity,
        discovery,
        preferred_sync_peer,
        seed_peers,
        active_sync_peer: None,
        history_gap_since: None,
        history_gap_warned: None,
        stall: StallWatch::default(),
        catching_up_advertised: false,
        relay: RelayState::new(),
        private_relay: super::super::private_relay::PrivateRelay::default(),
        private_items_wait: None,
        silence: Default::default(),
        sync_hedges: Default::default(),
        sync_rates: Default::default(),
        request_stats: Default::default(),
        deferred_inventory: Default::default(),
        retired_connections: VecDeque::new(),
        duplicates: links::Duplicates::default(),
        adoptable: HashMap::new(),
        dial_failures: links::DialFailures::default(),
        relay_circuits: RelayCircuitQuota::for_inbound_capacity(
            config.capacity.max_established_inbound,
        ),
        sync_dispatch_cursor: 0,
        relay_fanout: config.relay_fanout(),
        relay_limits,
        work_body: rules.widest().execution_rules().work_body(),
        #[cfg(test)]
        local_peer: *swarm.local_peer_id(),
        metrics: node.metrics(),
        // Relay always keeps its own response budget.
        response_bytes: ByteBudget::new(
            relay_limits
                .response_bytes()
                .saturating_mul(RELAY_RESPONSE_BUDGET_SLOTS),
        ),
        sync_response_bytes: ByteBudget::new(
            relay_limits
                .response_bytes()
                .saturating_mul(SYNC_RESPONSE_BUDGET_SLOTS),
        ),
        sync_serve: SyncServeBudget::new(
            relay_limits.response_bytes(),
            relay_limits.sync_serve_requests(),
        ),
        historical_serve_workers,
        waiting_history: WaitingHistory::new(MAX_HISTORY_BODY_SERVE_PER_PEER, MAX_WAITING_HISTORY),
        bootstrap,
        addresses,
        relay_clients: super::super::relay_service::RelayClients::new(node.validator_addresses()),
        relay_hints: super::super::relay_service::RelayHints::new(config.allow_private_discovery),
        isolated: config.allow_private_discovery,
        divergent_cut: None,
        bridges: bridges::BridgeLane::new(),
        ahead_probe: ahead_probe::AheadProbe::default(),
        // Without a root of trust for this chain no client could check what it serves.
        packages: packages::PackageLane::new(
            config
                .snapshot_package_dir
                .clone()
                .filter(|_| node.snapshot_bridges().is_some()),
        ),
    };
    state.addresses.refresh_committee(&node);
    debug!(
        node_identity = %hex::encode(state.local_identity.as_bytes()),
        "public swarm ML-DSA node identity is ready"
    );
    PeerDiscovery::register_autonat_servers(
        swarm,
        config.relay_peers.iter().chain(&config.bootstrap_peers),
    );
    let (completion_tx, mut completion_rx) = mpsc::channel(MAX_BLOCKING_COMPLETIONS);
    let work = WorkQueues {
        history_serve: Arc::new(Semaphore::new(history_serve_capacity)),
        history_serve_capacity,
        sync_validation: Arc::new(Semaphore::new(MAX_BLOCKING_SYNC_VALIDATION_WORK)),
        live_blocks: Arc::new(Semaphore::new(live_block_workers())),
        cut_apply: Arc::new(Semaphore::new(MAX_BLOCKING_CUT_APPLY_WORK)),
        body_serve: Arc::new(Semaphore::new(MAX_BLOCKING_BODY_SERVE_WORK)),
        transactions: Arc::new(Semaphore::new(MAX_BLOCKING_TRANSACTION_WORK)),
        private_items: Arc::new(Semaphore::new(MAX_BLOCKING_PRIVATE_ITEM_WORK)),
        bridges: Arc::new(Semaphore::new(1)),
        completions: completion_tx,
    };
    let mut cuts = node.subscribe_cuts();
    let mut mined = node.subscribe_work();
    let mut wanted_work = node.subscribe_wanted_work();
    let mut transactions = node.subscribe_transactions();
    let mut displaced = node.subscribe_displaced_transactions();
    let identify_protocol = local_identify_protocol(&node)?;
    let mut dial_tick = time::interval(Duration::from_secs(1));
    dial_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut peer_exchange_tick = time::interval(PEER_EXCHANGE_REFRESH_INTERVAL);
    peer_exchange_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut directory_tick = time::interval_at(
        time::Instant::now() + Duration::from_secs(5),
        Duration::from_secs(30),
    );
    directory_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut directory_query: Option<futures_util::future::BoxFuture<'_, DirectoryPeers>> = None;
    let mut peerbook_flush_tick = time::interval_at(
        time::Instant::now() + PEERBOOK_INITIAL_FLUSH_DELAY,
        PEERBOOK_FLUSH_INTERVAL,
    );
    peerbook_flush_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut anti_entropy_tick = time::interval(SYNC_ANTI_ENTROPY_INTERVAL);
    anti_entropy_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut relay_tick = time::interval(RELAY_DISPATCH_INTERVAL);
    relay_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let (peerbook_write_tx, mut peerbook_write_rx) = mpsc::channel(1);
    let mut peerbook_write_in_flight = false;
    let mut last_relay_tick = std::time::Instant::now();

    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                handle_swarm_event(
                    &node,
                    swarm,
                    &mut state,
                    &identify_protocol,
                    &work,
                    event,
                );
                dispatch_sync_cut_plans(&node, &mut state, &work);
                dispatch_work_sync_requests(&node, swarm, &mut state);
                dispatch_pending_sync_validations(&node, &mut state, &work);
                dispatch_ready_cuts(&node, swarm, &mut state, &work);
                dispatch_live_work(&node, &mut state, &work);
                dispatch_relay(&node, swarm, &mut state, &work);
                state.request_range_ahead(swarm);
                #[cfg(test)]
                node.record_verified_backlog_for_test(state.has_local_sync_backlog());
            }
            completion = completion_rx.recv() => {
                let Some(completion) = completion else {
                    return Err(io::Error::other("public swarm validation queue closed"));
                };
                handle_completion(&node, swarm, &mut state, &work, completion);
                admit_waiting_transactions(&node, &mut state, &work);
                dispatch_sync_cut_plans(&node, &mut state, &work);
                dispatch_work_sync_requests(&node, swarm, &mut state);
                dispatch_pending_sync_validations(&node, &mut state, &work);
                dispatch_ready_cuts(&node, swarm, &mut state, &work);
                dispatch_live_work(&node, &mut state, &work);
                dispatch_relay(&node, swarm, &mut state, &work);
                state.request_range_ahead(swarm);
                #[cfg(test)]
                node.record_verified_backlog_for_test(state.has_local_sync_backlog());
            }
            event = async {
                match directory.as_mut() {
                    Some(server) => server.event().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(server) = directory.as_mut() {
                    server.handle(event, &mut state.discovery);
                }
            }
            _ = directory_tick.tick(), if directory_lookup.is_some() => {
                if let Some(lookup) = directory_lookup.as_ref()
                    && directory_query.is_none()
                    && (state.history_gap_since.is_some()
                        || !state.sessions.values().any(PeerSession::is_authenticated))
                {
                    directory_query = Some(Box::pin(lookup.lookup()));
                }
            }
            peers = async {
                match directory_query.as_mut() {
                    Some(query) => query.await,
                    None => std::future::pending().await,
                }
            } => {
                directory_query = None;
                state.discovery.observe_directory_peers(peers);
                state.discovery.dial_due(swarm, config.capacity);
            }
            completion = async {
                match bootstrap_completion_rx.as_mut() {
                    Some(receiver) => receiver.recv().await,
                    None => std::future::pending::<Option<super::super::bootstrap_serve::BootstrapServeCompletion>>().await,
                }
            } => {
                let Some(completion) = completion else {
                    return Err(io::Error::other("public swarm bootstrap queue closed"));
                };
                if let Some(bootstrap) = state.bootstrap.as_mut() {
                    bootstrap.complete(swarm, &state.sessions, completion);
                }
            }
            update = cuts.recv() => match update {
                Ok(cut) => {
                    announce_cut(swarm, &mut state, cut.candidate.id());
                    state.live_work.cut_installed();
                    dispatch_live_work(&node, &mut state, &work);
                    state.addresses.refresh_committee(&node);
                    bridges::cut_installed(&mut state, rules, cut.candidate.commitment().height());
                    packages::cut_installed(&node, &mut state, &work, rules, tenrai_traidag::FinalizedHead::from_candidate(cut.candidate));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                    warn!(count, "public swarm cut relay lagged; peers will range-sync from their head");
                    refresh_sync_status(&node, swarm, &mut state);
                    state.addresses.refresh_committee(&node);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            },
            update = mined.recv() => match update {
                Ok(work) => announce_work(&mut state, work.header.block_id()),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                    warn!(count, "public swarm work relay lagged; peers will fetch what a cut names");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            },
            update = wanted_work.recv() => match update {
                Ok(wanted) => {
                    dispatch::want_work(&mut state, wanted);
                    dispatch_relay(&node, swarm, &mut state, &work);
                }
                // The validator asks again every second while it still misses work.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            },
            update = transactions.recv() => match update {
                Ok(transaction) => {
                    state.relay.transaction_pooled(transaction, std::time::Instant::now());
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                    warn!(count, "public swarm transaction relay lagged; future inventory remains bounded");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            },
            update = displaced.recv() => match update {
                Ok(transaction) => {
                    state.relay.transaction_displaced(transaction, std::time::Instant::now());
                }
                // Missed evictions fall back to inventory expiry.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
            },
            completion = peerbook_write_rx.recv() => {
                peerbook_write_in_flight = false;
                match completion {
                    Some(Ok(())) => {}
                    Some(Err(error)) => {
                        warn!(%error, "could not persist public swarm peerbook");
                    }
                    None => return Err(io::Error::other("public swarm peerbook writer closed")),
                }
            }
            Some(committee) = committees.recv() => {
                state.addresses.committee_loaded(&node, committee);
            }
            _ = dial_tick.tick() => {
                state.duplicates.close_overdue(swarm, std::time::Instant::now());
                send_due_peer_exchanges(swarm, &mut state);
                state.discovery.dial_due(swarm, config.capacity);
                publish_peers(&node, &state);
                state.addresses.flush(swarm);
                state.relay_hints.publish(&node);
            }
            _ = peer_exchange_tick.tick() => refresh_peer_exchange(swarm, &mut state),
            _ = peerbook_flush_tick.tick(), if !peerbook_write_in_flight && !node.pauses_optional_background_work() => {
                let snapshot = state.discovery.persistence_snapshot();
                let completion = peerbook_write_tx.clone();
                let peerbook_node = node.clone();
                peerbook_write_in_flight = true;
                drop(tokio::task::spawn_blocking(move || {
                    let result = if peerbook_node.pauses_optional_background_work() {
                        Ok(())
                    } else {
                        snapshot.write()
                    };
                    let _ = completion.try_send(result);
                }));
            }
            _ = anti_entropy_tick.tick() => {
                report_stalls(&node, &state);
                state.request_stats.report();
                state.sync_rates.report();
                report_transaction_relay(&state);
                refresh_sync_status(&node, swarm, &mut state);
            }
            _ = relay_tick.tick() => {
                let ticked = std::time::Instant::now();
                let gap = ticked.saturating_duration_since(last_relay_tick);
                if gap >= STALLED_RELAY_TICK {
                    warn!(gap = gap.as_millis(), "public swarm loop was held up; its peers got no answer meanwhile");
                } else if gap >= SLOW_RELAY_TICK {
                    debug!(gap = gap.as_millis(), "public swarm loop was held up");
                }
                last_relay_tick = ticked;
                mark!(state, None, "Tick", occupancy(&state, &work));
                sample_pressure(&node, &state, &work);
                dispatch::resume_deferred_peers(&mut state);
                super::super::sync_lane::serve_waiting_history(&node, swarm, &mut state, &work);
                note_silent_peers(&mut state);
                note_history_gap(&node, &mut state);
                report_sync_stall(&node, &mut state, &work);
                dispatch_cut_requests(&node, swarm, &mut state);
                dispatch_ahead_probe(&node, swarm, &mut state);
                dispatch_sync_cut_plans(&node, &mut state, &work);
                dispatch_work_sync_requests(&node, swarm, &mut state);
                dispatch_pending_sync_validations(&node, &mut state, &work);
                // Nothing else wakes a cut that was ready while the validation pool was full.
                dispatch_ready_cuts(&node, swarm, &mut state, &work);
                dispatch_live_work(&node, &mut state, &work);
                admit_waiting_transactions(&node, &mut state, &work);
                dispatch::flush_greetings(&node, swarm, &mut state);
                flush_work_announcements(swarm, &mut state);
                dispatch::remind_of_lingering_transactions(&node, &mut state);
                flush_transaction_announcements(swarm, &mut state);
                bridges::tick(&node, swarm, &mut state, &work);
                packages::tick(&node, &mut state, &work);
                super::super::inventory_check::recheck(&node, swarm, &mut state);
                refresh_initial_status(&node, swarm, &mut state);
                send_due_status_refreshes(&node, swarm, &mut state);
                dispatch_relay(&node, swarm, &mut state, &work);
                state.request_range_ahead(swarm);
                #[cfg(test)]
                node.record_verified_backlog_for_test(state.has_local_sync_backlog());
                let took = ticked.elapsed();
                if took >= SLOW_RELAY_TICK {
                    debug!(took = took.as_millis(), "public swarm relay tick was slow");
                }
            }
        }
    }
}
