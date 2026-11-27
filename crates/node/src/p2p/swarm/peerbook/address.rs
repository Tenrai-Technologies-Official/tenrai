use super::{MAX_ADDRESSES_PER_PEER, MAX_MULTIADDR_BYTES, MAX_OBSERVED_ADDRESSES};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) enum AddressSource {
    Pinned,
    Discovered,
}

pub(super) fn usable_addresses<I>(
    peer_id: PeerId,
    addresses: I,
    source: AddressSource,
    allow_private_discovery: bool,
) -> Vec<Multiaddr>
where
    I: IntoIterator<Item = Multiaddr>,
{
    let mut usable = Vec::with_capacity(MAX_ADDRESSES_PER_PEER);
    for address in addresses.into_iter().take(MAX_OBSERVED_ADDRESSES) {
        let permitted = match source {
            AddressSource::Pinned => valid_address_for_peer(peer_id, &address),
            AddressSource::Discovered => {
                valid_address_for_peer(peer_id, &address)
                    && (allow_private_discovery || is_public_discovery_address(&address))
            }
        };
        if permitted && !usable.contains(&address) {
            usable.push(address);
            if usable.len() == MAX_ADDRESSES_PER_PEER {
                break;
            }
        }
    }
    usable
}

pub(crate) fn is_public_discovery_address(address: &Multiaddr) -> bool {
    address.iter().all(|protocol| match protocol {
        Protocol::Ip4(ip) => is_public_ipv4(ip),
        Protocol::Ip6(ip) => is_public_ipv6(ip),
        // A remote peer must not turn this node into a resolver for arbitrary names.
        Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => false,
        _ => true,
    })
}

pub(super) fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    !matches!(
        octets,
        [0, ..]
            | [10, ..]
            | [100, 64..=127, ..]
            | [127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0, ..]
            | [192, 0, 2, ..]
            | [192, 31, 196, ..]
            | [192, 52, 193, ..]
            | [192, 88, 99, ..]
            | [192, 168, ..]
            | [192, 175, 48, ..]
            | [198, 18..=19, ..]
            | [198, 51, 100, ..]
            | [203, 0, 113, ..]
            | [224..=255, ..]
    )
}

pub(super) fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let segments = address.segments();
    (0x2000..=0x3fff).contains(&segments[0]) && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
}

pub(super) fn merge_addresses(existing: &mut Vec<Multiaddr>, addresses: Vec<Multiaddr>) {
    for address in addresses {
        if existing.len() == MAX_ADDRESSES_PER_PEER {
            break;
        }
        if !existing.contains(&address) {
            existing.push(address);
        }
    }
}

/// Fresh trusted addresses lead; older hints fill the remaining bounded slots.
pub(super) fn refresh_addresses(existing: &mut Vec<Multiaddr>, addresses: Vec<Multiaddr>) {
    let previous = std::mem::take(existing);
    merge_addresses(existing, addresses);
    merge_addresses(existing, previous);
}

pub(super) fn valid_address_for_peer(peer_id: PeerId, address: &Multiaddr) -> bool {
    if address.is_empty() || address.len() > MAX_MULTIADDR_BYTES {
        return false;
    }

    let mut has_host = false;
    let mut has_tcp = false;
    let mut has_udp = false;
    let mut has_quic_v1 = false;
    let mut has_circuit = false;
    let mut peer_components = 0_usize;
    let mut last_peer = None;

    for protocol in address.iter() {
        match protocol {
            Protocol::Ip4(ip) => {
                if ip.is_unspecified() {
                    return false;
                }
                has_host = true;
            }
            Protocol::Ip6(ip) => {
                if ip.is_unspecified() {
                    return false;
                }
                has_host = true;
            }
            Protocol::Dns(host)
            | Protocol::Dns4(host)
            | Protocol::Dns6(host)
            | Protocol::Dnsaddr(host) => {
                if host.is_empty() {
                    return false;
                }
                has_host = true;
            }
            Protocol::Tcp(port) => {
                if port == 0 {
                    return false;
                }
                has_tcp = true;
            }
            Protocol::Udp(port) => {
                if port == 0 {
                    return false;
                }
                has_udp = true;
            }
            Protocol::QuicV1 => has_quic_v1 = true,
            Protocol::P2p(peer) => {
                peer_components += 1;
                last_peer = Some(peer);
            }
            Protocol::P2pCircuit => has_circuit = true,
            _ => {}
        }
    }

    if !has_host || !(has_tcp || has_udp && has_quic_v1) {
        return false;
    }
    if has_udp != has_quic_v1 {
        return false;
    }
    if last_peer.is_some_and(|advertised| advertised != peer_id) {
        return false;
    }
    !has_circuit || peer_components >= 2
}
