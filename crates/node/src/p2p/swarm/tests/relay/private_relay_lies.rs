//! A test peer that offers the others private items nobody has.

use std::time::{SystemTime, UNIX_EPOCH};

use super::*;
use crate::p2p::host::PrivateLies;
use tenrai_primitives::Hash384;

/// Within what every peer takes in a minute.
const FLOOD_INTERVAL: Duration = Duration::from_millis(200);

/// One announcement to each peer an interval.
pub(super) fn flood(swarm: &mut Swarm<Behaviour>, state: &mut RunnerState, lies: &PrivateLies) {
    let now = Instant::now();
    if state
        .private_relay
        .told_since
        .is_some_and(|last| now.saturating_duration_since(last) < FLOOD_INTERVAL)
    {
        return;
    }
    state.private_relay.told_since = Some(now);
    let round = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        / FLOOD_INTERVAL.as_millis();
    let fresh = (0..MAX_PRIVATE_INVENTORY_IDS).map(|index| {
        let mut digest = [lies.group; 48];
        digest[..16].copy_from_slice(&round.to_be_bytes());
        digest[16] = u8::try_from(index).unwrap();
        Tsp2ItemId::Registration(Hash384(digest))
    });
    let ids: Vec<Tsp2ItemId> = lies
        .names
        .iter()
        .copied()
        .chain(fresh)
        .take(MAX_PRIVATE_INVENTORY_IDS)
        .collect();
    let peers: Vec<PeerId> = state
        .sessions
        .iter()
        .filter(|(_, session)| session.is_authenticated())
        .map(|(peer, _)| *peer)
        .collect();
    for peer in peers {
        let Some(pending) = PendingRequest::private_inventory(peer, &ids) else {
            continue;
        };
        if state
            .requests
            .can_insert_request(ProtocolLane::Relay, &pending)
        {
            let message = PeerMessage::PrivateInventory(ids.clone());
            let _ = send_relay_request(swarm, state, peer, message, pending);
        }
    }
}
