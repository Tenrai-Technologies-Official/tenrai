use super::*;
use libp2p::{
    Multiaddr,
    core::{Endpoint, transport::PortUse},
    multiaddr::Protocol,
};

fn circuit_address() -> Multiaddr {
    let mut address: Multiaddr = "/memory/1".parse().unwrap();
    address.push(Protocol::P2pCircuit);
    address
}

fn relay_listener() -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: circuit_address(),
        send_back_addr: "/memory/2".parse().unwrap(),
    }
}

fn direct_listener() -> ConnectedPoint {
    ConnectedPoint::Listener {
        local_addr: "/memory/1".parse().unwrap(),
        send_back_addr: "/memory/2".parse().unwrap(),
    }
}

fn outbound_relay() -> ConnectedPoint {
    ConnectedPoint::Dialer {
        address: circuit_address(),
        role_override: Endpoint::Dialer,
        port_use: PortUse::New,
    }
}

#[test]
fn inbound_relay_circuits_leave_half_the_slots_for_direct_peers() {
    let mut quota = RelayCircuitQuota::for_inbound_capacity(5);
    let relay = relay_listener();

    assert!(quota.admit(ConnectionId::new_unchecked(1), &relay));
    assert!(quota.admit(ConnectionId::new_unchecked(2), &relay));
    assert!(!quota.admit(ConnectionId::new_unchecked(3), &relay));
    assert!(quota.admit(ConnectionId::new_unchecked(4), &direct_listener()));
    assert!(quota.admit(ConnectionId::new_unchecked(5), &outbound_relay()));
}

#[test]
fn closing_a_relay_circuit_restores_its_slot() {
    let mut quota = RelayCircuitQuota::for_inbound_capacity(2);
    let relay = relay_listener();
    let first = ConnectionId::new_unchecked(1);

    assert!(quota.admit(first, &relay));
    assert!(!quota.admit(ConnectionId::new_unchecked(2), &relay));
    quota.release(first);
    assert!(quota.admit(ConnectionId::new_unchecked(2), &relay));
}

#[test]
fn a_single_inbound_slot_is_reserved_for_direct_connectivity() {
    let mut quota = RelayCircuitQuota::for_inbound_capacity(1);

    assert!(!quota.admit(ConnectionId::new_unchecked(1), &relay_listener()));
    assert!(quota.admit(ConnectionId::new_unchecked(2), &direct_listener()));
}
