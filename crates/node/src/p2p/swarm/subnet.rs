use libp2p::{Multiaddr, core::ConnectedPoint, multiaddr::Protocol};
use std::net::IpAddr;

/// A local network bucket used for connection and discovery limits. IPv6 counts by /48, the
/// usual size of one site's allocation, so one site cannot pose as thousands of /64 networks.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) enum NetworkGroup {
    Ipv4([u8; 3]),
    Ipv6([u8; 6]),
}

impl NetworkGroup {
    pub(super) fn from_ip(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(address) => {
                let octets = address.octets();
                Self::Ipv4([octets[0], octets[1], octets[2]])
            }
            IpAddr::V6(address) => {
                if let Some(mapped) = address.to_ipv4_mapped() {
                    return Self::from_ip(IpAddr::V4(mapped));
                }
                let octets = address.octets();
                Self::Ipv6([
                    octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
                ])
            }
        }
    }
}

/// Relay circuits do not reveal an accountable remote network.
pub(super) fn remote_network_group(endpoint: &ConnectedPoint) -> Option<NetworkGroup> {
    if endpoint.is_relayed() {
        return None;
    }
    network_group_from_multiaddr(endpoint.get_remote_address())
}

/// Returns the direct host prefix behind a dial address.
pub(super) fn network_group_from_multiaddr(address: &Multiaddr) -> Option<NetworkGroup> {
    if address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::P2pCircuit))
    {
        return None;
    }
    address.iter().find_map(|protocol| match protocol {
        Protocol::Ip4(address) => Some(NetworkGroup::from_ip(IpAddr::V4(address))),
        Protocol::Ip6(address) => Some(NetworkGroup::from_ip(IpAddr::V6(address))),
        _ => None,
    })
}

#[cfg(test)]
#[path = "tests/discovery/subnet.rs"]
mod tests;
