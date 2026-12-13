use super::*;

impl VerifiedSnapshotBridgeRecovery {
    /// A link a walk kept earlier and has just checked again.
    pub(in crate::p2p::bootstrap_client) const fn replayed(
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        anchor: VerifiedSnapshotAnchor,
        committees: Vec<ActiveCommittee>,
    ) -> Self {
        Self {
            rules,
            genesis,
            anchor,
            committees,
            encoded: Vec::new(),
        }
    }

    /// The bridge as it was checked, for the walk to keep.
    pub(crate) fn take_encoded(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.encoded)
    }

    pub(crate) const fn anchor(&self) -> VerifiedSnapshotAnchor {
        self.anchor
    }

    /// The committees that finalized the epoch ends this bridge reaches.
    pub(crate) fn committees(&self) -> &[ActiveCommittee] {
        &self.committees
    }

    /// Reuses the normal package downloader with the bridge-certified target. `committees` are
    /// those of the last links up to and including this bridge: a package's state still names
    /// cuts that the committees of the two epochs before its own signed.
    pub(crate) fn peer_bootstrap_target(
        self,
        genesis: GenesisState,
        committees: Vec<ActiveCommittee>,
        package_limits: BootstrapBundlePackageLimits,
        semantic_limits: SnapshotSemanticLimits,
    ) -> Result<PeerBootstrapTarget, SnapshotBridgeRecoveryError> {
        if genesis.descriptor() != self.genesis {
            return Err(SnapshotBridgeRecoveryError::GenesisState);
        }
        Ok(PeerBootstrapTarget::from_verified_snapshot_anchor(
            self.rules,
            genesis,
            self.anchor,
            committees,
            package_limits,
            semantic_limits,
        ))
    }
}

/// A bridge that peers offered from the asked head, with the peers that offered exactly it. Each
/// validator builds its bridge from the signatures it gathered, so another peer may hold other
/// bytes for the same epoch end and would refuse the chunks of this one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct OfferedBridge {
    pub(super) request: BootstrapSnapshotBridgeRequest,
    pub(super) peers: Vec<libp2p::PeerId>,
}

pub(super) async fn request_bridge_offers<T: BootstrapTransport>(
    transport: &T,
    peers: &[libp2p::PeerId],
    query: BootstrapSnapshotBridgeOffersRequest,
) -> Result<Vec<OfferedBridge>, SnapshotBridgeRecoveryError> {
    let mut candidates = Vec::new();
    let mut pending = FuturesUnordered::new();
    for peer in peers.iter().copied() {
        pending.push(async move {
            let response = tokio::time::timeout(
                BRIDGE_REQUEST_TIMEOUT,
                transport.request(peer, BootstrapRequest::SnapshotBridgeOffers(query)),
            )
            .await;
            (peer, response)
        });
    }
    let height = query.source_head().height();
    let mut grace_end = None;
    // Whether a peer answered at all, and whether one gave no answer that might come later.
    let (mut answered, mut silent) = (false, false);
    loop {
        let response = match grace_end {
            Some(end) => match tokio::time::timeout_at(end, pending.next()).await {
                Ok(response) => response,
                Err(_) => break,
            },
            None => pending.next().await,
        };
        let Some((peer, response)) = response else {
            break;
        };
        let offers = match response {
            Ok(Ok(BootstrapResponse::SnapshotBridgeOffers(offers))) => {
                answered = true;
                offers
            }
            Ok(Ok(BootstrapResponse::Reject(reason))) => {
                match reason {
                    BootstrapReject::Busy => silent = true,
                    BootstrapReject::Unavailable | BootstrapReject::InvalidRequest => {
                        answered = true;
                    }
                }
                tracing::info!(%peer, height, ?reason, "a peer refused the snapshot bridge offers");
                continue;
            }
            Ok(Ok(_)) => {
                answered = true;
                tracing::info!(%peer, height, "a peer answered the snapshot bridge offers with another message");
                continue;
            }
            Ok(Err(error)) => {
                match error {
                    BootstrapTransportError::Unavailable | BootstrapTransportError::Busy => {
                        silent = true;
                    }
                    BootstrapTransportError::NotHeld | BootstrapTransportError::Rejected => {
                        answered = true;
                    }
                }
                tracing::info!(%peer, height, ?error, "the snapshot bridge offers of a peer failed");
                continue;
            }
            Err(_) => {
                silent = true;
                tracing::info!(%peer, height, "a peer gave no snapshot bridge offers in time");
                continue;
            }
        };
        if offers.require_request(query).is_err() {
            tracing::info!(%peer, height, "a peer offered snapshot bridges for another request");
            continue;
        }
        if offers.offers().is_empty() {
            tracing::info!(%peer, height, "a peer offers no snapshot bridge from this head");
        }
        let offers = offers
            .offers()
            .iter()
            .copied()
            .map(|offer| offer.request(query.source_head()))
            .collect::<Result<Vec<BootstrapSnapshotBridgeRequest>, BootstrapWireError>>();
        match offers {
            Ok(offers) => {
                candidates.extend(offers.into_iter().map(|offer| (offer, peer)));
                grace_end.get_or_insert_with(|| tokio::time::Instant::now() + BRIDGE_OFFER_GRACE);
            }
            Err(error) => {
                tracing::info!(%peer, height, ?error, "a peer offered a snapshot bridge that does not fit the request");
            }
        }
    }
    candidates.sort_unstable_by(|(left, _), (right, _)| {
        compare_snapshot_bridge_descriptors(
            left.target_head(),
            left.commitment(),
            left.encoded_bytes(),
            right.target_head(),
            right.commitment(),
            right.encoded_bytes(),
        )
    });
    let mut offered = Vec::<OfferedBridge>::new();
    for (request, _) in &candidates {
        if offered.last().is_some_and(|last| last.request == *request) {
            continue;
        }
        if offered.len() == MAX_BOOTSTRAP_BRIDGE_OFFERS {
            break;
        }
        let offering = peers
            .iter()
            .copied()
            .filter(|peer| candidates.contains(&(*request, *peer)))
            .collect();
        offered.push(OfferedBridge {
            request: *request,
            peers: offering,
        });
    }
    if !offered.is_empty() {
        Ok(offered)
    } else if silent && !answered {
        Err(SnapshotBridgeRecoveryError::Unreachable)
    } else {
        Err(SnapshotBridgeRecoveryError::Unavailable)
    }
}

pub(super) async fn request_bridge_chunk<T: BootstrapTransport>(
    transport: &T,
    providers: &mut BridgeProviders,
    request: BootstrapSnapshotBridgeRequest,
) -> Result<Vec<u8>, SnapshotBridgeRecoveryError> {
    let deadline = tokio::time::Instant::now() + BRIDGE_REQUEST_TIMEOUT;
    let mut next_hedge = tokio::time::Instant::now();
    let mut pending = FuturesUnordered::<PendingBridgeChunkRequest<'_>>::new();
    let mut in_flight = Vec::new();

    loop {
        if pending.is_empty() {
            let Some(provider) = providers.take_ready() else {
                return Err(SnapshotBridgeRecoveryError::Unavailable);
            };
            in_flight.push(provider);
            pending.push(bridge_chunk_request(transport, provider, request));
            next_hedge = tokio::time::Instant::now() + BRIDGE_HEDGE_DELAY;
        }

        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                providers.defer_transient_many(std::mem::take(&mut in_flight));
                return Err(SnapshotBridgeRecoveryError::Unavailable);
            }
            response = pending.next() => {
                let Some((provider, response)) = response else {
                    return Err(SnapshotBridgeRecoveryError::Unavailable);
                };
                remove_in_flight(&mut in_flight, provider.peer);
                match response {
                    Ok(BootstrapResponse::SnapshotBridge(chunk))
                        if chunk.require_request(request).is_ok() =>
                    {
                        let bytes = chunk.bytes().to_vec();
                        providers.defer_transient_many(std::mem::take(&mut in_flight));
                        providers.restore_ready(provider);
                        return Ok(bytes);
                    }
                    Ok(BootstrapResponse::Reject(BootstrapReject::Busy))
                    | Err(BootstrapTransportError::Busy) => providers.defer_busy(provider),
                    Ok(BootstrapResponse::Reject(BootstrapReject::Unavailable))
                    | Err(BootstrapTransportError::Unavailable | BootstrapTransportError::NotHeld) => {
                        providers.defer_transient_failure(provider);
                    }
                    Ok(_) | Err(BootstrapTransportError::Rejected) => {}
                }
            }
            _ = tokio::time::sleep_until(next_hedge), if providers.has_ready() => {
                let provider = providers
                    .take_ready()
                    .expect("ready provider was checked before a hedge request");
                in_flight.push(provider);
                pending.push(bridge_chunk_request(transport, provider, request));
                next_hedge = tokio::time::Instant::now() + BRIDGE_HEDGE_DELAY;
            }
        }
    }
}

type PendingBridgeChunkRequest<'a> = BoxFuture<
    'a,
    (
        BridgeProvider,
        Result<BootstrapResponse, BootstrapTransportError>,
    ),
>;

fn bridge_chunk_request<'a, T: BootstrapTransport>(
    transport: &'a T,
    provider: BridgeProvider,
    request: BootstrapSnapshotBridgeRequest,
) -> PendingBridgeChunkRequest<'a> {
    Box::pin(
        transport
            .request(provider.peer, BootstrapRequest::SnapshotBridge(request))
            .map(move |response| (provider, response)),
    )
}

fn remove_in_flight(in_flight: &mut Vec<BridgeProvider>, peer: libp2p::PeerId) {
    let position = in_flight
        .iter()
        .position(|provider| provider.peer == peer)
        .expect("completed bridge request remains in flight");
    in_flight.swap_remove(position);
}

/// Rotates healthy bridge providers and keeps unavailable peers out of later chunks.
pub(super) struct BridgeProviders {
    pub(super) ready: VecDeque<BridgeProvider>,
    pub(super) busy: VecDeque<BridgeProvider>,
    pub(super) transient: VecDeque<BridgeProvider>,
}

#[derive(Clone, Copy)]
pub(super) struct BridgeProvider {
    pub(super) peer: libp2p::PeerId,
    pub(super) transient_failures: u8,
}

impl BridgeProviders {
    pub(super) fn new(peers: Vec<libp2p::PeerId>) -> Self {
        Self {
            ready: peers
                .into_iter()
                .map(|peer| BridgeProvider {
                    peer,
                    transient_failures: 0,
                })
                .collect(),
            busy: VecDeque::new(),
            transient: VecDeque::new(),
        }
    }

    pub(super) fn take_ready(&mut self) -> Option<BridgeProvider> {
        self.ready.pop_front()
    }

    fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    fn restore_ready(&mut self, mut provider: BridgeProvider) {
        provider.transient_failures = 0;
        self.ready.push_back(provider);
    }

    fn defer_busy(&mut self, provider: BridgeProvider) {
        self.busy.push_back(provider);
    }

    fn defer_transient_failure(&mut self, mut provider: BridgeProvider) {
        provider.transient_failures = provider.transient_failures.saturating_add(1);
        if provider.transient_failures < MAX_TRANSIENT_PROVIDER_FAILURES {
            self.transient.push_back(provider);
        }
    }

    fn defer_transient_many(&mut self, providers: Vec<BridgeProvider>) {
        for provider in providers {
            self.defer_transient_failure(provider);
        }
    }

    pub(super) fn reactivate_deferred(&mut self) -> bool {
        self.ready.append(&mut self.busy);
        self.ready.append(&mut self.transient);
        !self.ready.is_empty()
    }
}

pub(super) fn normalized_peers_with_limit(
    peers: &[libp2p::PeerId],
    maximum: usize,
) -> Result<Vec<libp2p::PeerId>, SnapshotBridgeRecoveryError> {
    let mut normalized = Vec::with_capacity(peers.len().min(maximum));
    for peer in peers {
        if !normalized.contains(peer) {
            if normalized.len() == maximum {
                return Err(SnapshotBridgeRecoveryError::PeerLimit);
            }
            normalized.push(*peer);
        }
    }
    if normalized.is_empty() || normalized.len() > maximum {
        return Err(SnapshotBridgeRecoveryError::PeerLimit);
    }
    Ok(normalized)
}
