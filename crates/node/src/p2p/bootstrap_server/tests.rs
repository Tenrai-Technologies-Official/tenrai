use super::*;
use tenrai_primitives::Hash384;
use tenrai_traidag::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead};

fn head(height: u64, marker: u8) -> FinalizedHead {
    let mut encoded = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([marker.wrapping_add(1); 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([marker.wrapping_add(2); 48]).as_bytes());
    encoded[210..258].copy_from_slice(Hash384([2; 48]).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

fn bridge_request(target_height: u64, marker: u8, bytes: u64) -> BootstrapSnapshotBridgeRequest {
    BootstrapSnapshotBridgeRequest::new(
        head(7, 20),
        head(target_height, marker),
        Hash384([marker; 48]),
        bytes,
        0,
    )
    .unwrap()
}

fn responder() -> BootstrapPackageResponder {
    BootstrapPackageResponder {
        network: None,
        packages: Vec::new(),
        bridges: Vec::new(),
        bridge_bytes: 0,
        stored_bridges: None,
        metadata_deferred: false,
    }
}

fn bridge(request: BootstrapSnapshotBridgeRequest, bytes: Vec<u8>) -> ServedBootstrapBridge {
    ServedBootstrapBridge { request, bytes }
}

#[test]
fn bridge_registry_serves_exact_bound_ranges() {
    let mut responder = responder();
    let request = bridge_request(15, 31, 3);
    responder
        .insert_bridge(bridge(request, vec![0xA5, 0xA6, 0xA7]))
        .unwrap();

    let response = responder.respond(BootstrapRequest::SnapshotBridge(request));
    let BootstrapResponse::SnapshotBridge(chunk) = response else {
        panic!("bridge registry did not return a bridge chunk");
    };
    assert_eq!(chunk.request(), request);
    assert_eq!(chunk.bytes(), [0xA5, 0xA6, 0xA7]);

    let unavailable = bridge_request(16, 32, 3);
    assert_eq!(
        responder.respond(BootstrapRequest::SnapshotBridge(unavailable)),
        BootstrapResponse::Reject(BootstrapReject::Unavailable)
    );
}

#[test]
fn bridge_registry_rejects_conflicting_bytes_for_one_binding() {
    let mut responder = responder();
    let request = bridge_request(15, 31, 1);
    responder.insert_bridge(bridge(request, vec![1])).unwrap();

    assert!(matches!(
        responder.insert_bridge(bridge(request, vec![2])),
        Err(BootstrapPackageResponderError::ConflictingBridge)
    ));
}

#[test]
fn bridge_registry_enforces_entry_and_byte_bounds() {
    let mut registry = responder();
    for marker in 1..=u8::try_from(MAX_BOOTSTRAP_BRIDGES).unwrap() {
        let request = bridge_request(u64::from(marker) + 20, marker, 1);
        registry
            .insert_bridge(bridge(request, vec![marker]))
            .unwrap();
    }
    let overflow = bridge_request(40, 99, 1);
    assert!(matches!(
        registry.insert_bridge(bridge(overflow, vec![99])),
        Err(BootstrapPackageResponderError::BridgeRegistryFull)
    ));

    let mut byte_limited = responder();
    byte_limited.bridge_bytes = MAX_BOOTSTRAP_BRIDGE_REGISTRY_BYTES;
    let request = bridge_request(15, 31, 1);
    assert!(matches!(
        byte_limited.insert_bridge(bridge(request, vec![1])),
        Err(BootstrapPackageResponderError::BridgeRegistryBytes)
    ));
}

#[test]
fn bridge_offers_are_network_bound_and_canonically_sorted() {
    let mut responder = responder();
    responder.network = Some(BootstrapNetwork {
        chain_id: Hash384([1; 48]),
        genesis_id: Hash384([9; 48]),
    });
    let low = bridge_request(15, 31, 1);
    let high = bridge_request(20, 32, 1);
    responder.insert_bridge(bridge(low, vec![31])).unwrap();
    responder.insert_bridge(bridge(high, vec![32])).unwrap();
    let request = BootstrapSnapshotBridgeOffersRequest::new(
        Hash384([1; 48]),
        Hash384([9; 48]),
        head(7, 20),
        2,
    )
    .unwrap();

    let response = responder.respond(BootstrapRequest::SnapshotBridgeOffers(request));
    let BootstrapResponse::SnapshotBridgeOffers(offers) = response else {
        panic!("bridge registry did not return offers");
    };
    assert_eq!(offers.offers().len(), 2);
    assert_eq!(offers.offers()[0].target_head(), high.target_head());
    assert_eq!(offers.offers()[1].target_head(), low.target_head());

    let wrong_network = BootstrapSnapshotBridgeOffersRequest::new(
        Hash384([1; 48]),
        Hash384([8; 48]),
        head(7, 20),
        2,
    )
    .unwrap();
    assert_eq!(
        responder.respond(BootstrapRequest::SnapshotBridgeOffers(wrong_network)),
        BootstrapResponse::Reject(BootstrapReject::InvalidRequest)
    );
}

/// A provider holds only its newest bridges; the older links of the path from genesis come from
/// its store, so a fresh node walks the whole path one epoch end at a time.
#[test]
fn every_stored_link_from_genesis_is_offered_past_the_bridges_held() {
    use crate::chain::engine::CutEngine;
    use crate::chain::engine::tests::{directory, seats};
    use crate::chain::snapshot_bridge_tests::{
        genesis_anchor, grow, short_day_manifest, store_bridge,
    };
    use crate::chain::snapshot_limits::{bootstrap_package_limits, snapshot_semantic_limits};

    let chain = ChainStore::open(directory("stored-bridge-offers"), &short_day_manifest()).unwrap();
    let mut engine = CutEngine::new(chain, seats()).unwrap();
    engine.keep_state_history_cuts(0);
    let mut ends = Vec::new();
    while ends.len() < MAX_BOOTSTRAP_BRIDGES + 2 {
        let head = engine.chain().finalized_head().unwrap().height();
        let end = tenrai_traidag::next_snapshot_bridge_anchor_height(engine.chain().rules(), head)
            .unwrap();
        grow(&mut engine, end);
        store_bridge(engine.chain(), end);
        ends.push(end);
    }
    let chain = engine.chain().clone();
    let served = crate::p2p::bootstrap_provider::load_served_snapshot_bridges(
        &chain,
        genesis_anchor(&chain),
    )
    .unwrap();
    let (heads, committees) = (served.targets(), served.committees().to_vec());
    assert_eq!(
        heads.len(),
        ends.len(),
        "every stored link verifies from genesis"
    );
    let packages = directory("stored-bridge-offers-packages");
    std::fs::create_dir_all(&packages).unwrap();
    let responder = BootstrapPackageResponder::load_with_verified_snapshot_bridges(
        &packages,
        chain.rules(),
        chain.genesis(),
        PackageTrust {
            heads: &heads,
            committees: &committees,
        },
        bootstrap_package_limits().unwrap(),
        snapshot_semantic_limits().unwrap(),
        served.into_newest_bridges(),
        &[],
    )
    .unwrap()
    .with_stored_bridges(chain.clone());
    assert_eq!(
        responder.bridges.len(),
        MAX_BOOTSTRAP_BRIDGES,
        "the newest links are held"
    );

    let mut source = chain.genesis().finalized_head();
    for &end in &ends {
        let request = BootstrapSnapshotBridgeOffersRequest::new(
            chain.rules().chain_id(),
            chain.genesis().genesis_id(),
            source,
            1,
        )
        .unwrap();
        let response = responder.respond(BootstrapRequest::SnapshotBridgeOffers(request));
        let BootstrapResponse::SnapshotBridgeOffers(offers) = response else {
            panic!(
                "no bridge offered from height {}: {response:?}",
                source.height()
            );
        };
        assert_eq!(
            offers.offers().len(),
            1,
            "one link from height {}",
            source.height()
        );
        assert_eq!(offers.offers()[0].target_head().height(), end);
        source = offers.offers()[0].target_head();
    }

    // A fresh node can serve stored bridges before its package checks finish.
    // Package requests return busy until those checks complete.
    let starting = BootstrapPackageResponder::without_packages()
        .with_stored_bridges(chain.clone())
        .checking_packages();
    let mut source = chain.genesis().finalized_head();
    for &end in &ends {
        let request = BootstrapSnapshotBridgeOffersRequest::new(
            chain.rules().chain_id(),
            chain.genesis().genesis_id(),
            source,
            1,
        )
        .unwrap();
        let BootstrapResponse::SnapshotBridgeOffers(offers) =
            starting.respond(BootstrapRequest::SnapshotBridgeOffers(request))
        else {
            panic!(
                "no bridge offered at the start from height {}",
                source.height()
            );
        };
        assert_eq!(offers.offers()[0].target_head().height(), end);
        source = offers.offers()[0].target_head();
    }
    let offer = BootstrapOfferRequest::new(
        chain.rules().chain_id(),
        chain.genesis().genesis_id(),
        Hash384([7; 48]),
    )
    .unwrap();
    assert!(matches!(
        starting.respond(BootstrapRequest::Offer(offer)),
        BootstrapResponse::Reject(BootstrapReject::Busy)
    ));
}
