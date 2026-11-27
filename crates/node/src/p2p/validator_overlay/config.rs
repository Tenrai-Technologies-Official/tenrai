use super::super::transport::QuicCongestionControl;
use libp2p::{Multiaddr, multiaddr::Protocol};
use serde::Deserialize;
use std::{collections::HashSet, io};
use tenrai_traidag::{ValidatorOverlayEndpointError, ValidatorOverlayHost, ValidatorOverlayRoute};

const MAX_LISTEN_ADDRESSES: usize = 8;

/// Host-local listeners for the direct validator overlay.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorOverlaySettings {
    pub listen_addrs: Vec<String>,
}

/// Parsed validator-overlay listeners. Membership comes from the certified committee.
#[derive(Clone, Debug)]
pub struct ValidatorOverlayConfig {
    listen_addrs: Vec<Multiaddr>,
    enable_upnp: bool,
    allow_private_addresses: bool,
    quic_congestion_control: QuicCongestionControl,
    quic_only: bool,
}

impl ValidatorOverlayConfig {
    pub fn from_settings(settings: ValidatorOverlaySettings) -> io::Result<Self> {
        if settings.listen_addrs.is_empty() {
            return Err(invalid_input(
                "validator overlay requires at least one listen address",
            ));
        }
        if settings.listen_addrs.len() > MAX_LISTEN_ADDRESSES {
            return Err(invalid_input(
                "validator overlay has too many listen addresses",
            ));
        }

        let mut seen = HashSet::with_capacity(settings.listen_addrs.len());
        let mut listen_addrs = Vec::with_capacity(settings.listen_addrs.len());
        for value in settings.listen_addrs {
            let address = parse_listen_address(&value)?;
            if !seen.insert(address.to_vec()) {
                return Err(invalid_input(
                    "validator overlay listen addresses must be unique",
                ));
            }
            listen_addrs.push(address);
        }
        Ok(Self {
            listen_addrs,
            enable_upnp: false,
            allow_private_addresses: false,
            quic_congestion_control: QuicCongestionControl::default(),
            quic_only: false,
        })
    }

    pub fn listen_addrs(&self) -> &[Multiaddr] {
        &self.listen_addrs
    }

    /// Asks the router to forward the overlay port.
    pub fn set_upnp(&mut self, enabled: bool) {
        self.enable_upnp = enabled;
    }

    /// For a test network on private addresses.
    pub fn set_private_addresses(&mut self, allowed: bool) {
        self.allow_private_addresses = allowed;
    }

    pub fn set_quic_congestion_control(&mut self, control: QuicCongestionControl) {
        self.quic_congestion_control = control;
    }

    /// No TCP: the overlay of a validator runs QUIC only, as TCP under packet loss cannot carry
    /// its load.
    pub fn set_quic_only(&mut self, only: bool) {
        self.quic_only = only;
    }

    pub(super) const fn enable_upnp(&self) -> bool {
        self.enable_upnp
    }

    pub(super) const fn allow_private_addresses(&self) -> bool {
        self.allow_private_addresses
    }

    pub(super) const fn quic_congestion_control(&self) -> QuicCongestionControl {
        self.quic_congestion_control
    }

    pub(super) const fn quic_only(&self) -> bool {
        self.quic_only
    }
}

fn parse_listen_address(value: &str) -> io::Result<Multiaddr> {
    let address = value
        .parse::<Multiaddr>()
        .map_err(|_| invalid_input("validator overlay contains an invalid listen multiaddr"))?;
    validate_direct_listen_address(&address)?;
    Ok(address)
}

pub(super) fn parse_advertised_route(value: &str) -> io::Result<ValidatorOverlayRoute> {
    let address = value
        .parse::<Multiaddr>()
        .map_err(|_| invalid_input("validator overlay route contains an invalid multiaddr"))?;
    let mut protocols = address.iter();
    let host = match protocols.next() {
        Some(Protocol::Ip4(address)) => ValidatorOverlayHost::ipv4(address.octets()),
        Some(Protocol::Ip6(address)) => ValidatorOverlayHost::ipv6(address.octets()),
        Some(Protocol::Dns(host) | Protocol::Dns4(host) | Protocol::Dns6(host)) => {
            ValidatorOverlayHost::dns(host.to_string()).map_err(endpoint_error)?
        }
        _ => {
            return Err(invalid_input(
                "validator overlay route must start with an IP or DNS host",
            ));
        }
    };
    let route = match protocols.next() {
        Some(Protocol::Tcp(port)) => ValidatorOverlayRoute::tcp(host, port),
        Some(Protocol::Udp(port)) => match protocols.next() {
            Some(Protocol::QuicV1) => ValidatorOverlayRoute::quic(host, port),
            _ => {
                return Err(invalid_input(
                    "validator overlay UDP route must use QUIC v1",
                ));
            }
        },
        _ => {
            return Err(invalid_input(
                "validator overlay route must use TCP or QUIC v1",
            ));
        }
    }
    .map_err(endpoint_error)?;
    if protocols.next().is_some() {
        return Err(invalid_input(
            "validator overlay route must be a direct transport route",
        ));
    }
    Ok(route)
}

fn validate_direct_listen_address(address: &Multiaddr) -> io::Result<()> {
    let mut protocols = address.iter();
    match protocols.next() {
        Some(Protocol::Ip4(address)) if !address.is_multicast() && !address.is_broadcast() => {}
        Some(Protocol::Ip6(address)) if !address.is_multicast() => {}
        Some(Protocol::Dns(host) | Protocol::Dns4(host) | Protocol::Dns6(host))
            if !host.is_empty() => {}
        _ => {
            return Err(invalid_input(
                "validator overlay listener must start with an IP or DNS host",
            ));
        }
    }

    match protocols.next() {
        Some(Protocol::Tcp(port)) if port != 0 => {}
        Some(Protocol::Udp(port)) if port != 0 => match protocols.next() {
            Some(Protocol::QuicV1) => {}
            _ => {
                return Err(invalid_input(
                    "validator overlay UDP listener must use QUIC v1",
                ));
            }
        },
        _ => {
            return Err(invalid_input(
                "validator overlay listener must use TCP or QUIC v1",
            ));
        }
    }
    if protocols.next().is_some() {
        return Err(invalid_input(
            "validator overlay listener must be a direct transport route",
        ));
    }
    Ok(())
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn endpoint_error(_: ValidatorOverlayEndpointError) -> io::Error {
    invalid_input("validator overlay route is invalid")
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
