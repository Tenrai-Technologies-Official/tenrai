use super::{behaviour::Behaviour, dialing, relays::ip_of, runner::RunnerState};
use crate::p2p::{
    host::NodeHost,
    overlay_hints::OverlayHints,
    swarm::is_public_discovery_address,
    validator_address::{AddressKind, address_kind, unix_now},
};
use libp2p::{Multiaddr, Swarm, core::transport::ListenerId, multiaddr::Protocol, relay, upnp};
use std::{collections::HashSet, net::IpAddr, time::Instant};
use tracing::{debug, info, warn};

const MAX_DIRECT: usize = 4;
const MAX_CIRCUITS: usize = 4;

pub(super) fn hints_changed(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    hints: OverlayHints,
) {
    state.public_address = hints.public_address;
    state.relay_hints = hints.relays;
    maintain(swarm, state);
}

pub(super) fn tick(node: &NodeHost, swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    maintain(swarm, state);
    let addresses = own_addresses(state);
    let validator = state.local_validator;
    if let Some(announcer) = state.announcer.as_mut() {
        announcer.tick(node, validator, addresses, Instant::now(), unix_now());
    }
}

pub(super) fn book_changed(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    let local_peer = *swarm.local_peer_id();
    let named = state
        .book
        .records()
        .iter()
        .filter(|record| Some(record.validator_id()) != state.local_validator)
        .flat_map(|record| record.addresses().to_vec())
        .filter_map(|address| match address_kind(&address) {
            Some(AddressKind::Circuit(relay)) if relay != local_peer => Some(relay),
            _ => None,
        })
        .collect::<HashSet<_>>();
    state.relays.set_named(named);
    state.gate.set_relays(state.relays.gate_entries());
    dialing::dial_missing(swarm, state);
}

fn maintain(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState) {
    if state.local_validator.is_none() {
        return;
    }
    let local_peer = *swarm.local_peer_id();
    let hints = state.relay_hints.clone();
    // The gate has to know a relay before the dial to it is checked.
    state.relays.know_hints(&hints);
    state.gate.set_relays(state.relays.gate_entries());
    state
        .relays
        .maintain(swarm, &hints, &local_peer, Instant::now());
}

pub(super) fn listen_addr(state: &mut RunnerState, listener: ListenerId, address: &Multiaddr) {
    if !state.relays.listening(listener, address) {
        info!(%address, "validator overlay listening");
    }
}

pub(super) fn expired_addr(state: &mut RunnerState, listener: ListenerId, address: &Multiaddr) {
    if !state.relays.expired(listener, address) {
        debug!(%address, "validator overlay stopped listening on an address");
    }
}

pub(super) fn listener_closed(
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    listener: ListenerId,
    reason: Result<(), std::io::Error>,
) {
    if state.relays.closed(listener, Instant::now()) {
        maintain(swarm, state);
        return;
    }
    if let Err(error) = reason {
        warn!(%error, "a validator overlay listener closed");
    }
}

pub(super) fn relay_client_event(event: relay::client::Event) {
    match event {
        relay::client::Event::ReservationReqAccepted { .. } => {}
        relay::client::Event::OutboundCircuitEstablished { relay_peer_id, .. } => {
            debug!(relay = %relay_peer_id, "validator overlay opened a circuit through a relay");
        }
        relay::client::Event::InboundCircuitEstablished { src_peer_id, .. } => {
            debug!(peer = %src_peer_id, "a member reached this validator through a relay");
        }
    }
}

pub(super) fn upnp_event(state: &mut RunnerState, event: upnp::Event) {
    match event {
        upnp::Event::NewExternalAddr { external_addr, .. } => {
            info!(address = %external_addr, "the router forwards the validator overlay port");
            if !state.upnp_addresses.contains(&external_addr) {
                state.upnp_addresses.push(external_addr);
            }
        }
        upnp::Event::ExpiredExternalAddr { external_addr, .. } => {
            info!(address = %external_addr, "the router stopped forwarding the validator overlay port");
            state.upnp_addresses.retain(|known| *known != external_addr);
        }
        upnp::Event::GatewayNotFound => {
            info!("no router answered UPnP; other validators reach this one through relays");
        }
        upnp::Event::NonRoutableGateway => {
            info!(
                "the router has no public address, so UPnP cannot open the validator overlay port"
            );
        }
    }
}

pub(super) fn own_addresses(state: &RunnerState) -> Vec<Multiaddr> {
    compose(
        &state.upnp_addresses,
        state.public_address.as_ref(),
        &state.listen_addrs,
        state.relays.circuits(),
        state.allow_private,
    )
}

/// Direct addresses first.
fn compose<'a>(
    forwarded: &[Multiaddr],
    public_address: Option<&Multiaddr>,
    listen_addrs: &[Multiaddr],
    circuits: impl Iterator<Item = &'a Multiaddr>,
    allow_private: bool,
) -> Vec<Multiaddr> {
    let usable = |address: &Multiaddr| {
        address_kind(address).is_some() && (allow_private || is_public_discovery_address(address))
    };
    let guessed = public_address.and_then(ip_of).into_iter().flat_map(|ip| {
        listen_addrs
            .iter()
            .filter_map(move |listen| with_ip(listen, ip))
    });
    let mut direct = Vec::new();
    for address in forwarded.iter().cloned().chain(guessed) {
        if usable(&address) && !direct.contains(&address) && direct.len() < MAX_DIRECT {
            direct.push(address);
        }
    }
    let circuits = circuits
        .filter(|address| usable(address))
        .take(MAX_CIRCUITS)
        .cloned();
    direct.into_iter().chain(circuits).collect()
}

fn with_ip(listen: &Multiaddr, ip: IpAddr) -> Option<Multiaddr> {
    let mut protocols = listen.iter();
    let host = match (protocols.next()?, ip) {
        (Protocol::Ip4(_), IpAddr::V4(ip)) => Protocol::Ip4(ip),
        (Protocol::Ip6(_), IpAddr::V6(ip)) => Protocol::Ip6(ip),
        _ => return None,
    };
    Some(std::iter::once(host).chain(protocols).collect())
}

#[cfg(test)]
#[path = "tests/reach.rs"]
mod tests;
