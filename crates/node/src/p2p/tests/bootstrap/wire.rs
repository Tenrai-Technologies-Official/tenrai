use super::bootstrap_wire::{
    BOOTSTRAP_WIRE_VERSION, BootstrapArtifact, BootstrapArtifactChunk, BootstrapArtifactDescriptor,
    BootstrapArtifactRequest, BootstrapOffer, BootstrapOfferRequest, BootstrapReject,
    BootstrapRequest, BootstrapResponse, BootstrapSnapshotBridgeChunk,
    BootstrapSnapshotBridgeOffer, BootstrapSnapshotBridgeOffers,
    BootstrapSnapshotBridgeOffersRequest, BootstrapSnapshotBridgeRequest, BootstrapWireError,
    MAX_BOOTSTRAP_BRIDGE_BYTES, MAX_BOOTSTRAP_BRIDGE_OFFERS, MAX_BOOTSTRAP_CHUNK_BYTES,
    MAX_BOOTSTRAP_RESPONSE_BYTES, artifact_descriptor_for_bytes, bootstrap_artifact_commitment,
};
use tenrai_primitives::{Hash384, codec::Writer};
use tenrai_traidag::{FINALIZED_HEAD_RECORD_BYTES, FinalizedHead, SnapshotNamespace};

fn id(value: u8) -> Hash384 {
    Hash384([value; 48])
}

fn descriptor(value: u8, bytes: u64) -> BootstrapArtifactDescriptor {
    BootstrapArtifactDescriptor::new(id(value), bytes).unwrap()
}

fn query() -> BootstrapOfferRequest {
    BootstrapOfferRequest::new(id(1), id(2), id(3)).unwrap()
}

fn bridge_head(height: u64, marker: u8) -> FinalizedHead {
    let mut encoded = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(id(40).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&height.to_be_bytes());
    encoded[58..66].copy_from_slice(&height.to_be_bytes());
    encoded[66..114].copy_from_slice(id(marker).as_bytes());
    encoded[114..162].copy_from_slice(id(marker.wrapping_add(1)).as_bytes());
    encoded[162..210].copy_from_slice(id(marker.wrapping_add(2)).as_bytes());
    encoded[210..258].copy_from_slice(id(41).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

fn bridge_request(
    encoded_bytes: u64,
    offset: u64,
) -> Result<BootstrapSnapshotBridgeRequest, BootstrapWireError> {
    BootstrapSnapshotBridgeRequest::new(
        bridge_head(7, 42),
        bridge_head(15, 43),
        id(44),
        encoded_bytes,
        offset,
    )
}

fn bridge_offers_request(
    maximum_offers: u8,
) -> Result<BootstrapSnapshotBridgeOffersRequest, BootstrapWireError> {
    BootstrapSnapshotBridgeOffersRequest::new(id(40), id(50), bridge_head(7, 42), maximum_offers)
}

fn offer() -> BootstrapOffer {
    BootstrapOffer::new(query(), 800, descriptor(4, 128), descriptor(6, 384)).unwrap()
}

#[test]
fn immutable_offer_round_trips_and_derives_one_package_id() {
    let offer = offer();
    let response = BootstrapResponse::Offer(offer.clone());
    let encoded = response.encode();
    let decoded = BootstrapResponse::decode(&encoded).unwrap();

    assert_eq!(decoded, response);
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(offer.package_id(), offer.package_id());
    decoded
        .require_request(&BootstrapRequest::Offer(query()))
        .unwrap();

    let request = query();
    assert_eq!(request.chain_id(), id(1));
    assert_eq!(request.genesis_id(), id(2));
    assert_eq!(request.checkpoint_id(), id(3));
    assert_eq!(offer.total_bytes(), 800);
    assert_eq!(offer.manifest().commitment(), id(4));
    assert_eq!(offer.manifest().encoded_bytes(), 128);
}

#[test]
fn package_id_binds_every_core_artifact_and_total() {
    let base = offer();
    let changed = BootstrapOffer::new(query(), 801, base.manifest(), base.continuation()).unwrap();
    assert_ne!(base.package_id(), changed.package_id());
}

#[test]
fn canonical_chunk_round_trips_and_matches_its_request() {
    let offer = offer();
    let request = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Manifest,
        offer.manifest(),
        0,
    )
    .unwrap();
    request.require_offer(&offer).unwrap();
    let response =
        BootstrapResponse::Artifact(BootstrapArtifactChunk::new(request, vec![0xA5; 128]).unwrap());
    let encoded = response.encode();

    assert_eq!(BootstrapResponse::decode(&encoded), Ok(response.clone()));
    response
        .require_request(&BootstrapRequest::Artifact(request))
        .unwrap();

    let BootstrapResponse::Artifact(chunk) = response else {
        panic!("wrong response");
    };
    assert_eq!(chunk.request(), request);
    assert_eq!(chunk.bytes(), vec![0xA5; 128]);
    assert_eq!(request.package_id(), offer.package_id());
    assert_eq!(request.artifact(), BootstrapArtifact::Manifest);
    assert_eq!(request.descriptor(), offer.manifest());
    assert_eq!(request.offset(), 0);
}

#[test]
fn certified_snapshot_bridge_chunks_round_trip_with_exact_binding() {
    let encoded_bytes = MAX_BOOTSTRAP_CHUNK_BYTES as u64 + 9;
    let request = bridge_request(encoded_bytes, 0).unwrap();
    let response = BootstrapResponse::SnapshotBridge(
        BootstrapSnapshotBridgeChunk::new(request, vec![0xA5; MAX_BOOTSTRAP_CHUNK_BYTES]).unwrap(),
    );
    let encoded = response.encode();

    assert_eq!(
        BootstrapRequest::decode(&BootstrapRequest::SnapshotBridge(request).encode()),
        Ok(BootstrapRequest::SnapshotBridge(request))
    );
    assert_eq!(BootstrapResponse::decode(&encoded), Ok(response.clone()));
    response
        .require_request(&BootstrapRequest::SnapshotBridge(request))
        .unwrap();

    let changed_target = BootstrapSnapshotBridgeRequest::new(
        request.source_head(),
        bridge_head(16, 45),
        request.commitment(),
        request.encoded_bytes(),
        request.offset(),
    )
    .unwrap();
    assert_eq!(
        response.require_request(&BootstrapRequest::SnapshotBridge(changed_target)),
        Err(BootstrapWireError::RequestMismatch)
    );

    let last = bridge_request(encoded_bytes, MAX_BOOTSTRAP_CHUNK_BYTES as u64).unwrap();
    let last = BootstrapSnapshotBridgeChunk::new(last, vec![0x5A; 9]).unwrap();
    assert_eq!(last.bytes(), vec![0x5A; 9]);
}

#[test]
fn certified_snapshot_bridge_requests_enforce_heads_bounds_and_alignment() {
    assert_eq!(
        BootstrapSnapshotBridgeRequest::new(bridge_head(7, 42), bridge_head(7, 43), id(44), 1, 0,),
        Err(BootstrapWireError::BridgeOrder)
    );
    assert_eq!(bridge_request(0, 0), Err(BootstrapWireError::BridgeLimit));
    assert_eq!(
        bridge_request(MAX_BOOTSTRAP_BRIDGE_BYTES + 1, 0),
        Err(BootstrapWireError::BridgeLimit)
    );
    assert_eq!(bridge_request(1, 1), Err(BootstrapWireError::Offset));

    let mut invalid = bridge_head(7, 42).encode();
    invalid[58..66].copy_from_slice(&8_u64.to_be_bytes());
    let invalid = FinalizedHead::decode_record(&invalid).unwrap().into_head();
    assert_eq!(
        BootstrapSnapshotBridgeRequest::new(invalid, bridge_head(15, 43), id(44), 1, 0),
        Err(BootstrapWireError::BridgeHead)
    );
}

#[test]
fn snapshot_bridge_wire_permits_height_zero_only_as_a_source() {
    let genesis_source = bridge_head(0, 42);

    assert!(
        BootstrapSnapshotBridgeRequest::new(genesis_source, bridge_head(15, 43), id(44), 1, 0,)
            .is_ok()
    );
    assert!(BootstrapSnapshotBridgeOffersRequest::new(id(40), id(50), genesis_source, 1).is_ok());

    assert_eq!(
        BootstrapSnapshotBridgeRequest::new(bridge_head(7, 42), genesis_source, id(44), 1, 0,),
        Err(BootstrapWireError::BridgeHead)
    );
    assert_eq!(
        BootstrapSnapshotBridgeOffer::new(genesis_source, id(44), 1),
        Err(BootstrapWireError::BridgeHead)
    );
}

#[test]
fn snapshot_bridge_offers_bind_the_local_source_and_use_one_order() {
    let request = bridge_offers_request(2).unwrap();
    let high = BootstrapSnapshotBridgeOffer::new(bridge_head(20, 47), id(48), 19).unwrap();
    let low = BootstrapSnapshotBridgeOffer::new(bridge_head(15, 43), id(44), 11).unwrap();
    let offers = BootstrapSnapshotBridgeOffers::new(request, vec![high, low]).unwrap();
    let response = BootstrapResponse::SnapshotBridgeOffers(offers.clone());

    assert_eq!(
        BootstrapResponse::decode(&response.encode()),
        Ok(response.clone())
    );
    response
        .require_request(&BootstrapRequest::SnapshotBridgeOffers(request))
        .unwrap();
    assert_eq!(offers.offers(), &[high, low]);
    assert_eq!(high.request(request.source_head()).unwrap().offset(), 0);

    assert_eq!(
        BootstrapSnapshotBridgeOffers::new(request, vec![low, high]),
        Err(BootstrapWireError::BridgeOfferOrder)
    );
}

#[test]
fn snapshot_bridge_offer_queries_bound_size_and_network() {
    assert_eq!(
        bridge_offers_request(0),
        Err(BootstrapWireError::BridgeOfferLimit)
    );
    assert_eq!(
        bridge_offers_request(u8::try_from(MAX_BOOTSTRAP_BRIDGE_OFFERS + 1).unwrap()),
        Err(BootstrapWireError::BridgeOfferLimit)
    );
    assert_eq!(
        BootstrapSnapshotBridgeOffersRequest::new(id(99), id(50), bridge_head(7, 42), 1),
        Err(BootstrapWireError::BridgeHead)
    );
}

#[test]
fn maximum_bridge_offer_page_fits_the_existing_bootstrap_frame() {
    let maximum = u8::try_from(MAX_BOOTSTRAP_BRIDGE_OFFERS).unwrap();
    let request = bridge_offers_request(maximum).unwrap();
    let offers = (0..maximum)
        .map(|index| {
            BootstrapSnapshotBridgeOffer::new(
                bridge_head(100 - u64::from(index), 60 + index),
                id(80 + index),
                u64::from(index) + 1,
            )
            .unwrap()
        })
        .collect();
    let response = BootstrapResponse::SnapshotBridgeOffers(
        BootstrapSnapshotBridgeOffers::new(request, offers).unwrap(),
    );

    assert!(
        BootstrapRequest::SnapshotBridgeOffers(request)
            .encode()
            .len()
            <= super::bootstrap_wire::MAX_BOOTSTRAP_REQUEST_BYTES
    );
    assert!(response.encode().len() <= MAX_BOOTSTRAP_RESPONSE_BYTES);
}

#[test]
fn chunk_length_is_fixed_except_for_the_last_range() {
    let offer = offer();
    let descriptor = descriptor(9, MAX_BOOTSTRAP_CHUNK_BYTES as u64 + 7);
    let first = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Continuation,
        descriptor,
        0,
    )
    .unwrap();
    assert_eq!(first.expected_chunk_bytes(), Ok(MAX_BOOTSTRAP_CHUNK_BYTES));
    let last = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Continuation,
        descriptor,
        MAX_BOOTSTRAP_CHUNK_BYTES as u64,
    )
    .unwrap();
    assert_eq!(last.expected_chunk_bytes(), Ok(7));
    assert_eq!(
        BootstrapArtifactChunk::new(first, vec![0; MAX_BOOTSTRAP_CHUNK_BYTES - 1]),
        Err(BootstrapWireError::ChunkLength)
    );
    assert!(BootstrapArtifactChunk::new(last, vec![0; 7]).is_ok());
}

#[test]
fn segment_requests_keep_the_manifest_descriptor_separate() {
    let offer = offer();
    let request = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Segment {
            namespace: SnapshotNamespace::Utxo,
            index: 0,
        },
        descriptor(10, 64),
        0,
    )
    .unwrap();

    request.require_offer(&offer).unwrap();
    assert_eq!(request.expected_chunk_bytes(), Ok(64));
}

#[test]
fn empty_snapshot_segments_remain_local_to_the_stager() {
    let offer = offer();
    let empty = descriptor(10, 0);

    assert_eq!(
        BootstrapArtifactRequest::new(
            offer.package_id(),
            BootstrapArtifact::Segment {
                namespace: SnapshotNamespace::Utxo,
                index: 0,
            },
            empty,
            0,
        ),
        Err(BootstrapWireError::EmptySegmentRequest)
    );
    assert!(BootstrapOffer::new(query(), 1, empty, descriptor(6, 1)).is_err());
}

#[test]
fn decoder_rejects_wrong_versions_tags_and_trailing_bytes() {
    assert_eq!(
        BootstrapRequest::decode(&[3, 0, 1]),
        Err(BootstrapWireError::Version)
    );
    assert_eq!(
        BootstrapResponse::decode(&[2, 0, 99]),
        Err(BootstrapWireError::MessageTag)
    );

    let mut encoded = BootstrapRequest::Offer(query()).encode();
    encoded.push(0);
    assert_eq!(
        BootstrapRequest::decode(&encoded),
        Err(BootstrapWireError::Decode(
            tenrai_primitives::codec::DecodeError::TrailingBytes
        ))
    );
}

#[test]
fn decoder_rejects_invalid_segment_and_noncanonical_chunk() {
    let offer = offer();
    let mut writer = Writer::default();
    writer.u16(BOOTSTRAP_WIRE_VERSION);
    writer.u8(2);
    writer.bytes(offer.package_id().as_bytes());
    writer.u8(4);
    writer.u8(255);
    writer.u32(0);
    writer.bytes(id(11).as_bytes());
    writer.u64(1);
    writer.u64(0);
    assert_eq!(
        BootstrapRequest::decode(&writer.finish()),
        Err(BootstrapWireError::ArtifactTag)
    );

    let request = BootstrapArtifactRequest::new(
        offer.package_id(),
        BootstrapArtifact::Manifest,
        offer.manifest(),
        0,
    )
    .unwrap();
    let valid =
        BootstrapResponse::Artifact(BootstrapArtifactChunk::new(request, vec![0; 128]).unwrap());
    let mut invalid = valid.encode();
    invalid.pop();
    assert!(BootstrapResponse::decode(&invalid).is_err());
}

#[test]
fn offer_rejects_zero_identifiers_and_underdeclared_totals() {
    assert_eq!(
        BootstrapOfferRequest::new(Hash384::ZERO, id(2), id(3)),
        Err(BootstrapWireError::ZeroIdentifier)
    );
    assert_eq!(
        BootstrapOffer::new(query(), 1, descriptor(4, 128), descriptor(6, 384),),
        Err(BootstrapWireError::PackageTotal)
    );
}

#[test]
fn frame_limits_are_checked_before_decoding() {
    let bytes = vec![0; MAX_BOOTSTRAP_RESPONSE_BYTES + 1];
    assert_eq!(
        BootstrapResponse::decode(&bytes),
        Err(BootstrapWireError::FrameLimit)
    );
}

#[test]
fn malformed_frames_never_panic() {
    let mut state = 0x27D4_EB2D_u64;
    for length in 0..512 {
        let mut bytes = Vec::with_capacity(length);
        for _ in 0..length {
            state ^= state << 7;
            state ^= state >> 9;
            state ^= state << 8;
            bytes.push(state as u8);
        }
        let _ = BootstrapRequest::decode(&bytes);
        let _ = BootstrapResponse::decode(&bytes);
    }
}

#[test]
fn rejections_are_bounded_and_request_scoped() {
    let response = BootstrapResponse::Reject(BootstrapReject::Busy);
    assert_eq!(
        BootstrapResponse::decode(&response.encode()),
        Ok(response.clone())
    );
    response
        .require_request(&BootstrapRequest::Offer(query()))
        .unwrap();
}

#[test]
fn core_artifact_commitments_are_domain_separated_and_sized() {
    let bytes = b"manifest";
    let descriptor = artifact_descriptor_for_bytes(BootstrapArtifact::Manifest, bytes).unwrap();
    assert_eq!(descriptor.encoded_bytes(), bytes.len() as u64);
    assert_eq!(
        descriptor.commitment(),
        bootstrap_artifact_commitment(BootstrapArtifact::Manifest, bytes).unwrap()
    );
    assert_ne!(
        bootstrap_artifact_commitment(BootstrapArtifact::Manifest, bytes).unwrap(),
        bootstrap_artifact_commitment(BootstrapArtifact::Continuation, bytes).unwrap()
    );
    assert_eq!(
        artifact_descriptor_for_bytes(
            BootstrapArtifact::Segment {
                namespace: SnapshotNamespace::Utxo,
                index: 0,
            },
            bytes,
        ),
        Err(BootstrapWireError::ArtifactTag)
    );
}

#[test]
fn streamed_continuation_keeps_the_wire_commitment() {
    use sha2::Digest;
    for n in [1, 257, MAX_BOOTSTRAP_CHUNK_BYTES + 3] {
        let bytes = vec![0x51; n];
        let expected =
            bootstrap_artifact_commitment(BootstrapArtifact::Continuation, &bytes).unwrap();
        let mut digest = super::bootstrap_wire::continuation_hash(n as u64);
        for part in bytes.chunks(8191) {
            digest.update(part);
        }
        assert_eq!(Hash384(digest.finalize().into()), expected);
    }
}
