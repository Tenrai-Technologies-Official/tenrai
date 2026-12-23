//! Every message tag with a frame limit of its own: its largest valid message passes the codec
//! whole, and a frame one byte over the limit is refused as soon as its tag is read.

use super::super::node_auth::NodeIdentityId;
use super::super::wire::snapshot_bridge_tests::{head, votes};
use super::super::wire::{
    Hello, MAX_CUT_INVENTORY_IDS, MAX_CUTS, MAX_LIVE_WORK_IDS, MAX_PEER_ADDRESSES,
    MAX_PEER_ADVERTISEMENTS, MAX_PRIVATE_FETCH_IDS, MAX_PRIVATE_INVENTORY_IDS,
    MAX_SNAPSHOT_BRIDGE_BYTES, MAX_TRANSACTION_FETCH_IDS, MAX_TRANSACTION_INVENTORY_IDS,
    MAX_TRANSACTION_RESPONSE_ITEMS, MAX_WORK_IDS, MAX_WORK_INVENTORY_IDS, PeerAdvertisement,
    WorkPositions, test_wire_limits,
};
use super::*;
use crate::{StorageCapability, StorageMode};
use libp2p::{Multiaddr, futures::io::Cursor, identity::Keypair};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::params::consensus::MAX_WIRE_BYTES;
use tenrai_traidag::tsp2::cut_items::Tsp2ItemId;
use tenrai_traidag::{ActiveCommittee, ActiveValidator, CommitteeLimits, RulesAnnouncement};

const CHAIN: Hash384 = Hash384([5; 48]);

#[test]
fn full_cuts_are_only_accepted_in_sync_replies() {
    let limits = test_wire_limits();
    assert!(PeerMessage::frame_limit(4, PeerLane::Relay, true, limits).is_none());
    assert!(PeerMessage::frame_limit(3, PeerLane::Sync, false, limits).is_some());
}

#[tokio::test]
async fn unsolicited_cuts_are_refused_before_reading_the_body() {
    for lane in [PeerLane::Relay, PeerLane::Sync] {
        let (protocol, mut codec) = lane_codec(lane);
        let mut frame = Cursor::new(claimed(4, 1024));
        let error = codec
            .read_request(&protocol, &mut frame)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(frame.position() as usize, FRAME_LENGTH_BYTES + 1);
    }
}

fn id(index: usize) -> Hash384 {
    let mut bytes = [0x5a; 48];
    bytes[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
    Hash384(bytes)
}

fn ids(count: usize) -> Vec<Hash384> {
    (0..count).map(id).collect()
}

fn item_ids(count: usize) -> Vec<Tsp2ItemId> {
    (0..count)
        .map(|index| Tsp2ItemId::Registration(id(index)))
        .collect()
}

fn lane_codec(lane: PeerLane) -> (StreamProtocol, TenraiCodec) {
    match lane {
        PeerLane::Sync => (
            protocol_for_chain(CHAIN),
            TenraiCodec::new(test_wire_limits(), SwarmMetrics::new()),
        ),
        PeerLane::Relay => (
            relay_protocol_for_chain(CHAIN),
            TenraiCodec::relay(test_wire_limits(), SwarmMetrics::new()),
        ),
    }
}

fn limit(lane: PeerLane, request: bool, message: &PeerMessage) -> usize {
    let tag = message.encode()[0];
    PeerMessage::frame_limit(tag, lane, request, test_wire_limits())
        .unwrap_or_else(|| panic!("tag {tag} is refused on this lane and direction"))
}

/// A frame that claims `length` bytes for `tag` and brings them.
fn claimed(tag: u8, length: usize) -> Vec<u8> {
    let mut frame = u32::try_from(length).unwrap().to_be_bytes().to_vec();
    frame.push(tag);
    frame.resize(FRAME_LENGTH_BYTES + length, 0);
    frame
}

fn refused_at_its_tag(result: io::Result<()>, input: &Cursor<Vec<u8>>, what: &str) {
    let error = result.expect_err(what);
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{what}");
    assert!(
        error.to_string().contains("exceeds its message limit"),
        "{what}: {error}"
    );
    assert_eq!(input.position(), (FRAME_LENGTH_BYTES + 1) as u64, "{what}");
}

/// Writes `message` as a request, reads it back whole, and refuses its tag one byte longer.
async fn request_passes(lane: PeerLane, message: PeerMessage) -> (usize, usize) {
    let (protocol, mut codec) = lane_codec(lane);
    let encoded = message.encode();
    let limit = limit(lane, true, &message);
    assert!(
        encoded.len() <= limit,
        "tag {}: {} bytes over {limit}",
        encoded[0],
        encoded.len()
    );
    let mut output = Cursor::new(Vec::new());
    codec
        .write_request(&protocol, &mut output, WireRequest::from(message))
        .await
        .unwrap();
    let mut input = Cursor::new(output.into_inner());
    let read = codec.read_request(&protocol, &mut input).await.unwrap().0;
    assert_eq!(
        read.encode(),
        encoded,
        "tag {} changed on its way",
        encoded[0]
    );
    if limit < MAX_FRAME_BYTES {
        let mut over = Cursor::new(claimed(encoded[0], limit + 1));
        let result = codec.read_request(&protocol, &mut over).await.map(|_| ());
        refused_at_its_tag(
            result,
            &over,
            &format!("request tag {} one byte over", encoded[0]),
        );
    }
    (encoded.len(), limit)
}

/// Asks with `request`, then writes `response`, reads it back whole, and refuses its tag one
/// byte longer.
async fn response_passes(
    lane: PeerLane,
    request: PeerMessage,
    response: PeerMessage,
) -> (usize, usize) {
    let (protocol, mut codec) = lane_codec(lane);
    codec
        .write_request(
            &protocol,
            &mut Cursor::new(Vec::new()),
            WireRequest::from(request),
        )
        .await
        .unwrap();
    let encoded = response.encode();
    let limit = limit(lane, false, &response);
    assert!(
        encoded.len() <= limit,
        "tag {}: {} bytes over {limit}",
        encoded[0],
        encoded.len()
    );
    let mut output = Cursor::new(Vec::new());
    codec
        .write_response(&protocol, &mut output, WireResponse(response))
        .await
        .unwrap();
    let mut input = Cursor::new(output.into_inner());
    let read = codec.read_response(&protocol, &mut input).await.unwrap().0;
    assert_eq!(
        read.encode(),
        encoded,
        "tag {} changed on its way",
        encoded[0]
    );
    if limit < MAX_FRAME_BYTES {
        let mut over = Cursor::new(claimed(encoded[0], limit + 1));
        let result = codec.read_response(&protocol, &mut over).await.map(|_| ());
        refused_at_its_tag(
            result,
            &over,
            &format!("response tag {} one byte over", encoded[0]),
        );
    }
    (encoded.len(), limit)
}

fn tight((bytes, limit): (usize, usize)) {
    assert_eq!(bytes, limit, "the largest message does not reach its limit");
}

fn hello() -> Hello {
    Hello {
        version: P2P_WIRE_VERSION,
        chain_id: CHAIN,
        height: u64::MAX,
        tip: id(1),
        history_floor: u64::MAX - 1,
        storage: StorageCapability {
            mode: StorageMode::Pruned,
            prune_days: Some(2),
            archive_capable: false,
        },
        catching_up: true,
        rules: RulesAnnouncement {
            digest: id(2),
            last_height: u64::MAX,
            last_version: u16::MAX,
        },
    }
}

/// The longest canonical peer ID the swarm makes (Ed25519), with four distinct addresses of
/// the largest encoded size the decoder takes.
fn advertisement(index: u8) -> PeerAdvertisement {
    let peer_id = Keypair::ed25519_from_bytes([index; 32])
        .unwrap()
        .public()
        .to_peer_id();
    let addresses = (0..MAX_PEER_ADDRESSES)
        .map(|slot| {
            let host = format!("{}{}", char::from(b'a' + slot as u8), "n".repeat(246));
            let address: Multiaddr = format!("/dns/{host}/udp/28700/quic-v1").parse().unwrap();
            assert_eq!(address.to_vec().len(), 256);
            address
        })
        .collect();
    PeerAdvertisement {
        peer_id,
        node_identity: NodeIdentityId::from_bytes([index; 32]),
        addresses,
    }
}

#[tokio::test]
async fn the_largest_sync_messages_pass_whole() {
    tight(request_passes(PeerLane::Sync, PeerMessage::Hello(hello())).await);
    tight(
        response_passes(
            PeerLane::Sync,
            PeerMessage::Hello(hello()),
            PeerMessage::Hello(hello()),
        )
        .await,
    );
    let get_cuts = || PeerMessage::GetCuts {
        from_height: u64::MAX,
        from_cut_id: id(3),
        maximum: MAX_CUTS,
    };
    tight(request_passes(PeerLane::Sync, get_cuts()).await);
    tight(
        request_passes(
            PeerLane::Sync,
            PeerMessage::GetWork {
                ids: ids(MAX_WORK_IDS),
            },
        )
        .await,
    );
    tight(request_passes(PeerLane::Sync, PeerMessage::Ping(u64::MAX)).await);
    tight(
        response_passes(
            PeerLane::Sync,
            PeerMessage::Ping(1),
            PeerMessage::Pong(u64::MAX),
        )
        .await,
    );
    tight(request_passes(PeerLane::Sync, PeerMessage::GetPeers).await);
    let peers = (1..=MAX_PEER_ADVERTISEMENTS as u8)
        .map(advertisement)
        .collect();
    response_passes(
        PeerLane::Sync,
        PeerMessage::GetPeers,
        PeerMessage::Peers(peers),
    )
    .await;
    tight(
        response_passes(
            PeerLane::Sync,
            PeerMessage::GetPeers,
            PeerMessage::Reject(u8::MAX),
        )
        .await,
    );
}

#[tokio::test]
async fn the_largest_relay_messages_pass_whole() {
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    let signers = rules.widest_committee_limits().max_active_validators;
    for message in [
        PeerMessage::CutInventory(ids(MAX_CUT_INVENTORY_IDS)),
        PeerMessage::WorkInventory(ids(MAX_WORK_INVENTORY_IDS)),
        PeerMessage::TransactionInventory(ids(MAX_TRANSACTION_INVENTORY_IDS)),
        PeerMessage::GetTransactions {
            ids: ids(MAX_TRANSACTION_FETCH_IDS),
        },
        PeerMessage::GetCompactWork {
            ids: ids(MAX_LIVE_WORK_IDS),
        },
        PeerMessage::GetSnapshotBridge {
            source: head(9, 511),
        },
        PeerMessage::PrivateInventory(item_ids(MAX_PRIVATE_INVENTORY_IDS)),
        PeerMessage::GetPrivateItems {
            ids: item_ids(MAX_PRIVATE_FETCH_IDS),
        },
    ] {
        tight(request_passes(PeerLane::Relay, message).await);
    }
    tight(
        request_passes(
            PeerLane::Relay,
            PeerMessage::SnapshotBridgeVotes(Box::new(votes(signers))),
        )
        .await,
    );

    let execution = rules.widest().execution_rules();
    let positions = usize::try_from(execution.work_body().max_transactions)
        .unwrap()
        .min(usize::from(u16::MAX));
    let blocks = (0..MAX_LIVE_WORK_IDS)
        .map(|index| WorkPositions {
            block_id: id(index),
            indexes: (0..positions as u16).collect(),
        })
        .collect();
    tight(request_passes(PeerLane::Relay, PeerMessage::GetWorkTransactions(blocks)).await);

    let transaction_bytes = execution
        .ledger()
        .transaction_limits()
        .max_wire_bytes
        .min(MAX_WIRE_BYTES);
    let transactions = (0..MAX_TRANSACTION_RESPONSE_ITEMS)
        .map(|index| vec![index as u8 + 1; transaction_bytes])
        .collect();
    let asked = PeerMessage::GetTransactions {
        ids: ids(MAX_TRANSACTION_FETCH_IDS),
    };
    let (bytes, limit) = response_passes(
        PeerLane::Relay,
        asked,
        PeerMessage::Transactions(transactions),
    )
    .await;
    if transaction_bytes == MAX_WIRE_BYTES {
        assert_eq!(bytes, limit);
    }
    let bridge = Some(vec![7; MAX_SNAPSHOT_BRIDGE_BYTES]);
    let asked = PeerMessage::GetSnapshotBridge {
        source: head(9, 511),
    };
    tight(response_passes(PeerLane::Relay, asked, PeerMessage::SnapshotBridge(bridge)).await);
    let announced = PeerMessage::CutInventory(ids(1));
    tight(response_passes(PeerLane::Relay, announced, PeerMessage::Ack).await);
}

fn committee(seeds: &[MlDsa65KeygenSeed]) -> ActiveCommittee {
    ActiveCommittee::new(
        Hash384([0x5e; 48]),
        1,
        seeds.len() as u128,
        seeds
            .iter()
            .zip(1_u8..)
            .map(|(seed, index)| ActiveValidator {
                validator_id: Hash384([index; 48]),
                consensus_public_key: seed.public_key().to_bytes(),
                endpoint: crate::chain::engine::tests::validator_endpoint(index),
                weight: 1,
            })
            .collect(),
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap()
}

#[tokio::test]
async fn the_largest_validator_requests_pass_whole() {
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    let protocol = validator_consensus_protocol_for_chain(CHAIN);
    let mut codec = ConsensusCodec::new(ConsensusWireLimits::for_rules(rules), SwarmMetrics::new());
    let seeds: Vec<_> = (1..=4_u8)
        .map(|marker| MlDsa65KeygenSeed::from_bytes([marker; 32]))
        .collect();
    let abstention = ProposerAbstention::sign(
        &committee(&seeds),
        CHAIN,
        1,
        40..=45,
        2,
        &seeds[2],
        [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let swarm_peer = Some(
        Keypair::ed25519_from_bytes([3; 32])
            .unwrap()
            .public()
            .to_peer_id(),
    );
    let report = HoldingsReport {
        finalized_height: u64::MAX,
        swarm_peer,
        ids: ids(MAX_HOLDINGS_PER_REPORT),
    };
    for (request, tag, limit) in [
        (
            ConsensusRequest::Certificate(u64::MAX),
            CERTIFICATE_REQUEST_TAG,
            CERTIFICATE_REQUEST_BYTES,
        ),
        (
            ConsensusRequest::Holdings(report.clone()),
            HOLDINGS_REPORT_TAG,
            MAX_HOLDINGS_REPORT_BYTES,
        ),
        (
            ConsensusRequest::Abstention(Box::new(abstention.clone())),
            ABSTENTION_TAG,
            1 + ABSTENTION_BYTES,
        ),
    ] {
        let mut output = Cursor::new(Vec::new());
        codec
            .write_request(&protocol, &mut output, request)
            .await
            .unwrap();
        let frame = output.into_inner();
        assert!(
            frame.len() - FRAME_LENGTH_BYTES <= limit,
            "tag {tag} over its limit"
        );
        let read = codec
            .read_request(&protocol, &mut Cursor::new(frame))
            .await
            .unwrap();
        match read {
            ConsensusRequest::Certificate(height) => assert_eq!(height, u64::MAX),
            ConsensusRequest::Holdings(read) => assert_eq!(read, report),
            ConsensusRequest::Abstention(read) => assert_eq!(*read, abstention),
            ConsensusRequest::Message(_) => panic!("tag {tag} read as a consensus message"),
        }
        let mut over = Cursor::new(claimed(tag, limit + 1));
        let result = codec.read_request(&protocol, &mut over).await.map(|_| ());
        refused_at_its_tag(result, &over, &format!("validator tag {tag} one byte over"));
    }
}

#[tokio::test]
async fn availability_frames_reach_their_object_maxima_and_no_further() {
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    let limits = AvailabilityWireLimits::for_rules(rules);
    let protocol = validator_availability_protocol_for_chain(CHAIN);
    let mut codec = AvailabilityCodec::new(limits, SwarmMetrics::new());
    let ceiling = limits.max_frame_bytes();
    let largest = (1..=3_u8).map(|tag| limits.frame_limit(tag).unwrap()).max();
    assert_eq!(
        largest,
        Some(ceiling),
        "the largest object must reach the lane's frame ceiling"
    );
    for tag in 1..=3_u8 {
        let limit = limits.frame_limit(tag).unwrap();
        let mut whole = Cursor::new(claimed(tag, limit));
        let error = codec
            .read_request(&protocol, &mut whole)
            .await
            .map(|_| ())
            .unwrap_err();
        assert!(
            !error.to_string().contains("exceeds"),
            "tag {tag} at its limit: {error}"
        );
        assert_eq!(
            whole.position(),
            (FRAME_LENGTH_BYTES + limit) as u64,
            "tag {tag} not read whole"
        );
        let mut over = Cursor::new(claimed(tag, limit + 1));
        let result = codec.read_request(&protocol, &mut over).await.map(|_| ());
        if limit < ceiling {
            refused_at_its_tag(
                result,
                &over,
                &format!("availability tag {tag} one byte over"),
            );
        } else {
            // Reject the oversized frame from its length prefix.
            let error = result.expect_err("one byte over the lane's ceiling");
            assert!(
                error.to_string().contains("exceeds the protocol limit"),
                "tag {tag}: {error}"
            );
            assert_eq!(over.position(), FRAME_LENGTH_BYTES as u64, "tag {tag}");
        }
    }
    assert!(limits.frame_limit(4).is_none());
}
