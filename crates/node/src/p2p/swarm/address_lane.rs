use super::{
    behaviour::Behaviour,
    runner::{RunnerState, protocol_violation},
};
use crate::p2p::{
    host::NodeHost,
    invalid_data,
    validator_address::{
        AddressBook, AddressRecord, AddressRequest, AddressResponse, MAX_RECORDS_PER_MESSAGE,
        Offered, unix_now,
    },
};
use libp2p::{
    PeerId, Swarm,
    request_response::{self, InboundFailure, OutboundFailure},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::ActiveCommittee;
use tokio::sync::{mpsc, watch};
use tracing::debug;

const DIGEST_INTERVAL: Duration = Duration::from_secs(10);
const MAX_IN_FLIGHT: usize = 2;
const MAX_PEER_KNOWN_RECORDS: usize =
    tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS as usize;

pub(super) type CommitteeLoaded = Option<ActiveCommittee>;

pub(super) struct AddressGossip {
    book: Arc<AddressBook>,
    changes: watch::Receiver<u64>,
    peers: HashMap<PeerId, PeerRecords>,
    pending_push: bool,
    committee: mpsc::Sender<CommitteeLoaded>,
    refreshing: bool,
    refresh_again: bool,
}

#[derive(Default)]
struct PeerRecords {
    known: HashMap<Hash384, u64>,
    known_order: VecDeque<Hash384>,
    /// Pushes wait for the peer's digest.
    heard: bool,
    unsupported: bool,
    in_flight: usize,
    last_digest: Option<Instant>,
}

impl PeerRecords {
    fn holds(&mut self, record: &AddressRecord) {
        self.remember(record.validator_id(), record.sequence());
    }

    fn remember(&mut self, validator: Hash384, sequence: u64) {
        if let Some(known) = self.known.get_mut(&validator) {
            *known = (*known).max(sequence);
            return;
        }
        if self.known.len() >= MAX_PEER_KNOWN_RECORDS
            && let Some(oldest) = self.known_order.pop_front()
        {
            self.known.remove(&oldest);
        }
        self.known.insert(validator, sequence);
        self.known_order.push_back(validator);
    }

    fn hear_digest(&mut self, digest: &[(Hash384, u64)]) {
        for (validator, sequence) in digest.iter().copied() {
            self.remember(validator, sequence);
        }
    }

    fn lacks(&self, record: &AddressRecord) -> bool {
        self.known
            .get(&record.validator_id())
            .is_none_or(|sequence| *sequence < record.sequence())
    }

    fn next_push(&self, records: &[Arc<AddressRecord>]) -> (Vec<AddressRecord>, bool) {
        let mut missing = records.iter().filter(|record| self.lacks(record));
        let batch = missing
            .by_ref()
            .take(MAX_RECORDS_PER_MESSAGE)
            .map(|record| AddressRecord::clone(record))
            .collect();
        (batch, missing.next().is_some())
    }
}

impl AddressGossip {
    pub(super) fn new(book: Arc<AddressBook>) -> (Self, mpsc::Receiver<CommitteeLoaded>) {
        let (committee, loaded) = mpsc::channel(1);
        let changes = book.subscribe();
        (
            Self {
                book,
                changes,
                peers: HashMap::new(),
                pending_push: false,
                committee,
                refreshing: false,
                refresh_again: false,
            },
            loaded,
        )
    }

    /// A blocking read, so it runs off the runtime.
    pub(super) fn refresh_committee(&mut self, node: &NodeHost) {
        if self.refreshing {
            self.refresh_again = true;
            return;
        }
        self.refreshing = true;
        let node = node.clone();
        let sender = self.committee.clone();
        drop(tokio::task::spawn_blocking(move || {
            let _ = sender.try_send(node.successor_committee().ok());
        }));
    }

    pub(super) fn committee_loaded(&mut self, node: &NodeHost, committee: CommitteeLoaded) {
        self.refreshing = false;
        if let Some(committee) = committee {
            self.book.set_committee(&committee);
        }
        if std::mem::take(&mut self.refresh_again) {
            self.refresh_committee(node);
        }
    }

    pub(super) fn session_started(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        self.peers.insert(
            peer,
            PeerRecords {
                in_flight: 1,
                ..PeerRecords::default()
            },
        );
        swarm
            .behaviour_mut()
            .addresses
            .send_request(&peer, AddressRequest::Digest(self.book.digest()));
    }

    pub(super) fn session_ended(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }

    pub(super) fn flush(&mut self, swarm: &mut Swarm<Behaviour>) {
        if self.book.expire(unix_now()) {
            self.changes.mark_changed();
        }
        if !std::mem::take(&mut self.pending_push) && !self.changes.has_changed().unwrap_or(false) {
            return;
        }
        self.changes.mark_unchanged();
        let records = self.book.records();
        for (peer, state) in &mut self.peers {
            if !state.heard || state.unsupported {
                continue;
            }
            if state.in_flight >= MAX_IN_FLIGHT {
                self.pending_push = true;
                continue;
            }
            let (lacking, more) = state.next_push(&records);
            self.pending_push |= more;
            if lacking.is_empty() {
                continue;
            }
            lacking.iter().for_each(|record| state.holds(record));
            state.in_flight += 1;
            swarm
                .behaviour_mut()
                .addresses
                .send_request(peer, AddressRequest::Records(lacking));
        }
    }

    /// `Err` for a forged record.
    fn take(&mut self, peer: &PeerId, records: Vec<AddressRecord>) -> Result<(), &'static str> {
        let now = unix_now();
        for record in records {
            let validator = record.validator_id();
            let sequence = record.sequence();
            match self.book.offer(record, now) {
                Ok(offered) => {
                    if let Some(state) = self.peers.get_mut(peer) {
                        state.remember(validator, sequence);
                    }
                    if offered == Offered::Stored {
                        self.pending_push = true;
                    }
                }
                Err(refused) if refused.is_misconduct() => {
                    return Err("peer passed on a forged validator address record");
                }
                Err(refused) => {
                    debug!(peer = %peer, %refused, "validator address record left out");
                }
            }
        }
        Ok(())
    }
}

pub(super) fn handle_event(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    event: request_response::Event<AddressRequest, AddressResponse>,
) {
    let outcome = match event {
        request_response::Event::Message {
            peer,
            message:
                request_response::Message::Request {
                    request, channel, ..
                },
            ..
        } => {
            let gossip = &mut state.addresses;
            let response = match (gossip.peers.get_mut(&peer), request) {
                (None, _) => AddressResponse::Done,
                (Some(records), AddressRequest::Digest(digest)) => {
                    records.heard = true;
                    gossip.pending_push = true;
                    let now = Instant::now();
                    let due = records
                        .last_digest
                        .is_none_or(|last| now.duration_since(last) >= DIGEST_INTERVAL);
                    records.last_digest = Some(now);
                    records.hear_digest(&digest);
                    if due {
                        let newer = gossip
                            .book
                            .newer_than(&digest)
                            .into_iter()
                            .take(MAX_RECORDS_PER_MESSAGE)
                            .map(|record| AddressRecord::clone(&record))
                            .collect::<Vec<_>>();
                        newer.iter().for_each(|record| records.holds(record));
                        AddressResponse::Records(newer)
                    } else {
                        AddressResponse::Done
                    }
                }
                (Some(records), AddressRequest::Records(sent)) => {
                    records.heard = true;
                    let outcome = gossip.take(&peer, sent);
                    let _ = swarm
                        .behaviour_mut()
                        .addresses
                        .send_response(channel, AddressResponse::Done);
                    if let Err(reason) = outcome {
                        protocol_violation(swarm, state, peer, invalid_data(reason));
                    }
                    return;
                }
            };
            let _ = swarm
                .behaviour_mut()
                .addresses
                .send_response(channel, response);
            Ok(())
        }
        request_response::Event::Message {
            peer,
            message: request_response::Message::Response { response, .. },
            ..
        } => {
            let gossip = &mut state.addresses;
            if let Some(records) = gossip.peers.get_mut(&peer) {
                records.in_flight = records.in_flight.saturating_sub(1);
            }
            match response {
                AddressResponse::Records(records) => {
                    gossip.take(&peer, records).map_err(|reason| (peer, reason))
                }
                AddressResponse::Done => Ok(()),
            }
        }
        request_response::Event::OutboundFailure { peer, error, .. } => {
            let unsupported = unsupported_protocol(&error);
            if let Some(records) = state.addresses.peers.get_mut(&peer) {
                records.in_flight = records.in_flight.saturating_sub(1);
                if unsupported {
                    records.unsupported = true;
                }
            }
            if !unsupported && !matches!(error, OutboundFailure::ConnectionClosed) {
                debug!(peer = %peer, %error, "validator address request failed");
            }
            Ok(())
        }
        request_response::Event::InboundFailure { peer, error, .. } => {
            if !matches!(
                error,
                InboundFailure::ConnectionClosed | InboundFailure::UnsupportedProtocols
            ) {
                debug!(peer = %peer, %error, "validator address request was not answered");
            }
            Ok(())
        }
        request_response::Event::ResponseSent { .. } => Ok(()),
    };
    if let Err((peer, reason)) = outcome {
        protocol_violation(swarm, state, peer, invalid_data(reason));
    }
}

/// The peer does not speak the protocol. A request leaves together with its protocol name, so a
/// peer that refuses the name answers only once the request was sent, as a failed read.
pub(super) fn unsupported_protocol(error: &OutboundFailure) -> bool {
    match error {
        OutboundFailure::UnsupportedProtocols => true,
        OutboundFailure::Io(error) => error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<libp2p::core::upgrade::NegotiationError>())
            .is_some_and(|inner| matches!(inner, libp2p::core::upgrade::NegotiationError::Failed)),
        _ => false,
    }
}

#[cfg(test)]
#[path = "tests/discovery/address_lane.rs"]
mod tests;
