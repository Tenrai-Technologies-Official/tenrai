//! Real persisted bridge/package preconditions, then exact immutable replies over authenticated TCP.
use super::*;
use crate::p2p::{
    bootstrap_provider::load_served_snapshot_bridges,
    bootstrap_sync::BootstrapTransport,
    bootstrap_wire::{
        BootstrapArtifact, BootstrapArtifactRequest, BootstrapOffer, BootstrapOfferRequest,
        BootstrapRequest, BootstrapResponse, BootstrapSnapshotBridgeOffers,
        BootstrapSnapshotBridgeOffersRequest, bootstrap_checkpoint_id,
    },
    swarm::load_bootstrap_responder,
};
use std::path::Path;
use tenrai_traidag::FinalizedHead;

pub(super) struct Held {
    bridge_request: BootstrapSnapshotBridgeOffersRequest,
    bridges: BootstrapSnapshotBridgeOffers,
    offer_request: BootstrapOfferRequest,
    offer: BootstrapOffer,
    manifest_request: BootstrapArtifactRequest,
    manifest: Vec<u8>,
}

pub(super) fn preflight(node: &NodeHost, packages: &Path, boundary: FinalizedHead) -> Held {
    let hub = node
        .snapshot_bridges()
        .expect("the fixture trusts only its own public genesis");
    let chain = node.chain_store().unwrap();
    let served = load_served_snapshot_bridges(&chain, hub.genesis_anchor()).unwrap();
    let checkpoints = served.targets();
    assert_eq!(
        checkpoints.len(),
        1,
        "one genuine persisted bridge, not an empty package directory"
    );
    let checkpoint = checkpoints.into_iter().next().unwrap();
    assert_eq!(checkpoint.head(), boundary);
    let bridge_request = BootstrapSnapshotBridgeOffersRequest::new(
        boundary.chain_id(),
        chain.genesis().genesis_id(),
        chain.genesis().finalized_head(),
        1,
    )
    .unwrap();
    let responder = load_bootstrap_responder(node, packages).unwrap();
    let BootstrapResponse::SnapshotBridgeOffers(bridges) =
        responder.respond(BootstrapRequest::SnapshotBridgeOffers(bridge_request))
    else {
        panic!("the exact genesis-to-boundary bridge must be held before any backlog");
    };
    assert_eq!(bridges.offers().len(), 1);
    assert_eq!(bridges.offers()[0].target_head(), boundary);
    assert!(bridges.offers()[0].encoded_bytes() > 0);
    let offer_request = BootstrapOfferRequest::new(
        boundary.chain_id(),
        chain.genesis().genesis_id(),
        bootstrap_checkpoint_id(checkpoint),
    )
    .unwrap();
    let BootstrapResponse::Offer(offer) = responder.respond(BootstrapRequest::Offer(offer_request))
    else {
        panic!("the exact certified-boundary package must be held before any backlog");
    };
    offer.require_request(offer_request).unwrap();
    assert!(offer.total_bytes() > 0);
    let manifest_request = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Manifest,
        offer.manifest(),
        0,
    )
    .unwrap();
    let BootstrapResponse::Artifact(manifest) =
        responder.respond(BootstrapRequest::Artifact(manifest_request))
    else {
        panic!("the immutable manifest named by the real offer must be held");
    };
    manifest.require_request(manifest_request).unwrap();
    assert!(!manifest.bytes().is_empty());
    Held {
        bridge_request,
        bridges,
        offer_request,
        offer,
        manifest_request,
        manifest: manifest.bytes().to_vec(),
    }
}

async fn request(
    client: &BootstrapClient,
    peer: libp2p::PeerId,
    request: BootstrapRequest,
) -> BootstrapResponse {
    tokio::time::timeout(Duration::from_secs(20), client.request(peer, request))
        .await
        .unwrap()
        .expect("held immutable bootstrap metadata remains admitted during catchup")
}

pub(super) async fn check_over_tcp(client: &BootstrapClient, peer: libp2p::PeerId, held: &Held) {
    let BootstrapResponse::SnapshotBridgeOffers(bridges) = request(
        client,
        peer,
        BootstrapRequest::SnapshotBridgeOffers(held.bridge_request),
    )
    .await
    else {
        panic!("a held bridge offer was refused over real TCP");
    };
    assert_eq!(bridges, held.bridges);
    let BootstrapResponse::Offer(offer) =
        request(client, peer, BootstrapRequest::Offer(held.offer_request)).await
    else {
        panic!("a held package offer was refused over real TCP");
    };
    assert_eq!(offer, held.offer);
    let BootstrapResponse::Artifact(manifest) = request(
        client,
        peer,
        BootstrapRequest::Artifact(held.manifest_request),
    )
    .await
    else {
        panic!("a held immutable manifest was refused over real TCP");
    };
    manifest.require_request(held.manifest_request).unwrap();
    assert_eq!(manifest.bytes(), held.manifest);
}
