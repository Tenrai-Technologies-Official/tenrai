use super::super::bootstrap_wire::{
    BootstrapOfferRequest, BootstrapReject, BootstrapRequest, BootstrapResponse,
    MAX_BOOTSTRAP_REQUEST_BYTES, MAX_BOOTSTRAP_RESPONSE_BYTES,
};
use super::super::wire::test_wire_limits;
use super::{
    framing::{FRAME_READ_CHUNK_BYTES, initial_frame_capacity},
    *,
};
use libp2p::futures::io::Cursor;

fn test_consensus_limits() -> ConsensusWireLimits {
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    ConsensusWireLimits::for_rules(rules)
}

fn bootstrap_offer_request() -> BootstrapRequest {
    BootstrapRequest::Offer(
        BootstrapOfferRequest::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48])).unwrap(),
    )
}

#[test]
fn protocols_are_chain_scoped_and_distinct() {
    let sync = protocol_for_chain(Hash384([1; 48]));
    let other_sync = protocol_for_chain(Hash384([2; 48]));
    let relay = relay_protocol_for_chain(Hash384([1; 48]));
    let other_relay = relay_protocol_for_chain(Hash384([2; 48]));
    let bootstrap = bootstrap_protocol_for_chain(Hash384([1; 48]));
    let other_bootstrap = bootstrap_protocol_for_chain(Hash384([2; 48]));
    let validator_consensus = validator_consensus_protocol_for_chain(Hash384([1; 48]));
    let validator_availability = validator_availability_protocol_for_chain(Hash384([1; 48]));
    let other_validator_consensus = validator_consensus_protocol_for_chain(Hash384([2; 48]));

    assert_eq!(
        sync.as_ref(),
        "/tenrai/010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101/sync/10"
    );
    assert_eq!(
        relay.as_ref(),
        "/tenrai/010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101/relay/10"
    );
    assert_eq!(
        bootstrap.as_ref(),
        "/tenrai/010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101/bootstrap/10"
    );
    assert_eq!(
        validator_consensus.as_ref(),
        "/tenrai/010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101/validator-consensus/10"
    );
    assert_eq!(
        validator_availability.as_ref(),
        "/tenrai/010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101/validator-availability/10"
    );
    assert_ne!(sync, other_sync);
    assert_ne!(relay, other_relay);
    assert_ne!(bootstrap, other_bootstrap);
    assert_ne!(validator_consensus, other_validator_consensus);
    assert_ne!(validator_consensus, validator_availability);
    assert_ne!(sync, relay);
    assert_ne!(sync, bootstrap);
    assert_ne!(relay, bootstrap);
    assert_ne!(validator_consensus, sync);
    assert_ne!(validator_consensus, relay);
}

#[tokio::test]
async fn request_frames_round_trip() {
    let protocol = protocol_for_chain(Hash384([7; 48]));
    let mut codec = TenraiCodec::new(test_wire_limits(), SwarmMetrics::new());
    let mut output = Cursor::new(Vec::new());

    codec
        .write_request(
            &protocol,
            &mut output,
            WireRequest::from(PeerMessage::Ping(42)),
        )
        .await
        .unwrap();
    let encoded = output.into_inner();
    assert_eq!(&encoded[..FRAME_LENGTH_BYTES], &9_u32.to_be_bytes());

    let mut input = Cursor::new(encoded);
    let request = codec.read_request(&protocol, &mut input).await.unwrap();
    assert!(matches!(request.0, PeerMessage::Ping(42)));
}

#[tokio::test]
async fn oversized_length_is_rejected_before_body_read() {
    let protocol = protocol_for_chain(Hash384([3; 48]));
    let mut codec = TenraiCodec::new(test_wire_limits(), SwarmMetrics::new());
    let oversized = u32::try_from(MAX_FRAME_BYTES + 1).unwrap().to_be_bytes();
    let mut input = Cursor::new(oversized.to_vec());

    let error = match codec.read_response(&protocol, &mut input).await {
        Ok(_) => panic!("oversized frame was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn malformed_message_body_is_rejected() {
    let protocol = protocol_for_chain(Hash384([4; 48]));
    let mut codec = TenraiCodec::new(test_wire_limits(), SwarmMetrics::new());
    let mut input = Cursor::new(vec![0, 0, 0, 1, 0xff]);

    let error = match codec.read_request(&protocol, &mut input).await {
        Ok(_) => panic!("malformed frame was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn control_frame_length_is_checked_before_reading_its_payload() {
    let protocol = protocol_for_chain(Hash384([5; 48]));
    let mut codec = TenraiCodec::new(test_wire_limits(), SwarmMetrics::new());
    let mut input = Cursor::new([0, 0, 0, 10, 7, 0]);

    let error = codec.read_request(&protocol, &mut input).await.unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(input.position(), (FRAME_LENGTH_BYTES + 1) as u64);
}

#[tokio::test]
async fn a_frame_tag_must_match_the_lane_and_direction() {
    let chain = Hash384([5; 48]);
    let sync = protocol_for_chain(chain);
    let relay = relay_protocol_for_chain(chain);
    let mut sync_codec = TenraiCodec::new(test_wire_limits(), SwarmMetrics::new());
    let mut relay_codec = TenraiCodec::relay(test_wire_limits(), SwarmMetrics::new());

    let message = WireRequest::from(PeerMessage::TransactionInventory(vec![Hash384([1; 48])]));
    let mut output = Cursor::new(Vec::new());
    relay_codec
        .write_request(&relay, &mut output, message)
        .await
        .unwrap();
    let frame = output.into_inner();
    let mut wrong_lane = Cursor::new(frame.as_slice());
    let mut wrong_direction = Cursor::new(frame.as_slice());
    assert_eq!(
        sync_codec
            .read_request(&sync, &mut wrong_lane)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData,
    );
    assert_eq!(
        relay_codec
            .read_response(&relay, &mut wrong_direction)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData,
    );
    assert_eq!(wrong_lane.position(), (FRAME_LENGTH_BYTES + 1) as u64);
    assert_eq!(wrong_direction.position(), (FRAME_LENGTH_BYTES + 1) as u64);
    assert!(matches!(
        relay_codec.read_request(&relay, &mut Cursor::new(frame)).await.unwrap().0,
        PeerMessage::TransactionInventory(ids) if ids == [Hash384([1; 48])],
    ));
}

#[tokio::test]
async fn an_announcement_reply_cannot_use_a_body_response_budget() {
    let relay = relay_protocol_for_chain(Hash384([5; 48]));
    let mut codec = TenraiCodec::relay(test_wire_limits(), SwarmMetrics::new());
    let request = WireRequest::from(PeerMessage::TransactionInventory(vec![Hash384([1; 48])]));
    codec
        .write_request(&relay, &mut Cursor::new(Vec::new()), request)
        .await
        .unwrap();
    let mut output = Cursor::new(Vec::new());
    codec
        .write_response(
            &relay,
            &mut output,
            WireResponse(PeerMessage::Transactions(Vec::new())),
        )
        .await
        .unwrap();
    let mut reply = Cursor::new(output.into_inner());
    let error = codec.read_response(&relay, &mut reply).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(reply.position(), (FRAME_LENGTH_BYTES + 1) as u64);

    let mut reply = Cursor::new([0, 0, 0, 2, PeerMessage::REJECT_TAG, 3]);
    assert!(matches!(
        codec.read_response(&relay, &mut reply).await.unwrap().0,
        PeerMessage::Reject(3)
    ));
}

#[tokio::test]
async fn consensus_frame_limit_is_checked_before_body_read() {
    let limits = test_consensus_limits();
    let protocol = validator_consensus_protocol_for_chain(Hash384([6; 48]));
    let mut codec = ConsensusCodec::new(limits, SwarmMetrics::new());
    let oversized = u32::try_from(limits.max_frame_bytes() + 1)
        .unwrap()
        .to_be_bytes();
    let mut input = Cursor::new(oversized.to_vec());

    let error = match codec.read_request(&protocol, &mut input).await {
        Ok(_) => panic!("oversized consensus frame was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn validator_lanes_check_message_limits_before_reading_payloads() {
    fn header_with_tag(length: usize, tag: u8) -> Cursor<Vec<u8>> {
        let mut bytes = u32::try_from(length).unwrap().to_be_bytes().to_vec();
        bytes.extend([tag, 0]);
        Cursor::new(bytes)
    }

    let chain = Hash384([6; 48]);
    let consensus = validator_consensus_protocol_for_chain(chain);
    let mut consensus_codec = ConsensusCodec::new(test_consensus_limits(), SwarmMetrics::new());
    let mut certificate = header_with_tag(CERTIFICATE_REQUEST_BYTES + 1, CERTIFICATE_REQUEST_TAG);
    let error = consensus_codec
        .read_request(&consensus, &mut certificate)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(certificate.position(), (FRAME_LENGTH_BYTES + 1) as u64);

    let availability = validator_availability_protocol_for_chain(chain);
    let (rules, _) = crate::chain::engine::tests::manifest().build().unwrap();
    let mut availability_codec = AvailabilityCodec::new(
        AvailabilityWireLimits::for_rules(rules),
        SwarmMetrics::new(),
    );
    let mut vote = header_with_tag(2 + tenrai_traidag::AVAILABILITY_VOTE_BYTES, 2);
    let error = availability_codec
        .read_request(&availability, &mut vote)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(vote.position(), (FRAME_LENGTH_BYTES + 1) as u64);
}

#[tokio::test]
async fn malformed_consensus_message_is_rejected() {
    let limits = test_consensus_limits();
    let protocol = validator_consensus_protocol_for_chain(Hash384([7; 48]));
    let mut codec = ConsensusCodec::new(limits, SwarmMetrics::new());
    let mut input = Cursor::new(vec![0, 0, 0, 1, 0xff]);

    let error = match codec.read_request(&protocol, &mut input).await {
        Ok(_) => panic!("malformed consensus frame was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn holdings_reports_round_trip_and_malformed_ones_are_rejected() {
    let limits = test_consensus_limits();
    let protocol = validator_consensus_protocol_for_chain(Hash384([8; 48]));
    let mut codec = ConsensusCodec::new(limits, SwarmMetrics::new());
    let ids = (0..MAX_HOLDINGS_PER_REPORT)
        .map(|index| {
            let mut id = [0_u8; 48];
            id[..2].copy_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
            Hash384(id)
        })
        .collect::<Vec<_>>();
    for report in [
        HoldingsReport {
            finalized_height: 41,
            swarm_peer: Some(PeerId::random()),
            ids: ids.clone(),
        },
        HoldingsReport {
            finalized_height: 42,
            swarm_peer: None,
            ids: Vec::new(),
        },
    ] {
        let mut written = Cursor::new(Vec::new());
        codec
            .write_request(
                &protocol,
                &mut written,
                ConsensusRequest::Holdings(report.clone()),
            )
            .await
            .unwrap();
        let read = codec
            .read_request(&protocol, &mut Cursor::new(written.into_inner()))
            .await
            .unwrap();
        assert!(matches!(read, ConsensusRequest::Holdings(read) if read == report));
    }

    let mut too_many = ids.clone();
    too_many.push(Hash384([0xff; 48]));
    assert!(
        codec
            .write_request(
                &protocol,
                &mut Cursor::new(Vec::new()),
                ConsensusRequest::Holdings(HoldingsReport {
                    finalized_height: 1,
                    swarm_peer: None,
                    ids: too_many,
                })
            )
            .await
            .is_err()
    );

    let frame = |payload: Vec<u8>| {
        let mut bytes = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend(payload);
        bytes
    };
    let report_naming = |peer: &[u8], count: u16, ids: &[Hash384]| {
        let mut payload = vec![HOLDINGS_REPORT_TAG];
        payload.extend_from_slice(&7_u64.to_be_bytes());
        payload.push(u8::try_from(peer.len()).unwrap());
        payload.extend_from_slice(peer);
        payload.extend_from_slice(&count.to_be_bytes());
        for id in ids {
            payload.extend_from_slice(id.as_bytes());
        }
        payload
    };
    let report = |count: u16, ids: &[Hash384]| report_naming(&[], count, ids);
    let twice = [ids[0], ids[0]];
    let mut padded = PeerId::random().to_bytes();
    padded.push(0);
    for bad in [
        vec![HOLDINGS_REPORT_TAG, 0, 0],
        report(1, &[]),
        report(2, &ids[..1]),
        report(1, &ids[..2]),
        report(2, &twice),
        report(257, &[]),
        report_naming(&[7; 3], 0, &[]),
        report_naming(&padded, 0, &[]),
        report_naming(&[1; MAX_SWARM_PEER_BYTES + 1], 0, &[]),
    ] {
        let error = match codec
            .read_request(&protocol, &mut Cursor::new(frame(bad)))
            .await
        {
            Ok(_) => panic!("a malformed holdings report was accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn auth_frame_accepts_its_exact_byte_ceiling() {
    let mut encoded = Vec::with_capacity(FRAME_LENGTH_BYTES + MAX_AUTH_FRAME_BYTES);
    encoded.extend_from_slice(&(MAX_AUTH_FRAME_BYTES as u32).to_be_bytes());
    encoded.resize(FRAME_LENGTH_BYTES + MAX_AUTH_FRAME_BYTES, 0);
    let mut input = Cursor::new(encoded);

    let frame = read_frame(&mut input, MAX_AUTH_FRAME_BYTES).await.unwrap();
    assert_eq!(frame.len(), MAX_AUTH_FRAME_BYTES);
}

#[tokio::test]
async fn bootstrap_frames_round_trip() {
    let protocol = bootstrap_protocol_for_chain(Hash384([8; 48]));
    let mut codec = BootstrapCodec;
    let request = bootstrap_offer_request();
    let mut request_output = Cursor::new(Vec::new());

    codec
        .write_request(&protocol, &mut request_output, request.clone())
        .await
        .unwrap();
    let mut request_input = Cursor::new(request_output.into_inner());
    assert_eq!(
        codec
            .read_request(&protocol, &mut request_input)
            .await
            .unwrap(),
        request
    );

    let response = BootstrapResponse::Reject(BootstrapReject::Busy);
    let mut response_output = Cursor::new(Vec::new());
    codec
        .write_response(&protocol, &mut response_output, response.clone().into())
        .await
        .unwrap();
    let mut response_input = Cursor::new(response_output.into_inner());
    assert_eq!(
        codec
            .read_response(&protocol, &mut response_input)
            .await
            .unwrap()
            .into_received(),
        response
    );
}

#[tokio::test]
async fn bootstrap_frame_limits_are_checked_before_body_read() {
    let protocol = bootstrap_protocol_for_chain(Hash384([9; 48]));
    let mut codec = BootstrapCodec;
    let oversized_request = u32::try_from(MAX_BOOTSTRAP_REQUEST_BYTES + 1)
        .unwrap()
        .to_be_bytes();
    let mut request_input = Cursor::new(oversized_request.to_vec());

    let request_error = codec
        .read_request(&protocol, &mut request_input)
        .await
        .unwrap_err();
    assert_eq!(request_error.kind(), io::ErrorKind::InvalidData);

    let oversized_response = u32::try_from(MAX_BOOTSTRAP_RESPONSE_BYTES + 1)
        .unwrap()
        .to_be_bytes();
    let mut response_input = Cursor::new(oversized_response.to_vec());
    let response_error = codec
        .read_response(&protocol, &mut response_input)
        .await
        .unwrap_err();
    assert_eq!(response_error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn declared_frame_lengths_do_not_preallocate_the_protocol_ceiling() {
    assert_eq!(initial_frame_capacity(0), 0);
    assert_eq!(initial_frame_capacity(1), 1);
    assert_eq!(
        initial_frame_capacity(MAX_FRAME_BYTES),
        FRAME_READ_CHUNK_BYTES
    );
}

#[tokio::test]
async fn relay_cancellation_wakes_a_stalled_read_without_changing_request_bytes() {
    struct Silent;
    impl AsyncRead for Silent {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Pending
        }
    }

    let protocol = relay_protocol_for_chain(Hash384([5; 48]));
    let mut codec = TenraiCodec::relay(test_wire_limits(), SwarmMetrics::new());
    let ask = || PeerMessage::GetTransactions {
        ids: vec![Hash384([8; 48])],
    };
    let mut plain = Cursor::new(Vec::new());
    codec
        .write_request(&protocol, &mut plain, ask().into())
        .await
        .unwrap();
    let download = Arc::new(Download::default());
    let mut output = Cursor::new(Vec::new());
    codec
        .write_request(
            &protocol,
            &mut output,
            WireRequest(ask(), Some(download.clone())),
        )
        .await
        .unwrap();
    assert_eq!(output.into_inner(), plain.into_inner());
    let mut silent = Silent;
    let read = codec.read_response(&protocol, &mut silent);
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    assert!(download.cancel(0));
    let err = tokio::time::timeout(std::time::Duration::from_secs(1), read)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    assert!(download.cancelled());
}

#[tokio::test]
async fn a_cancelled_stream_never_starts_and_a_complete_frame_wins() {
    let protocol = relay_protocol_for_chain(Hash384([5; 48]));
    let mut codec = TenraiCodec::relay(test_wire_limits(), SwarmMetrics::new());
    let ask = || PeerMessage::GetCompactWork {
        ids: vec![Hash384([8; 48])],
    };
    let download = Arc::new(Download::default());
    let mut output = Cursor::new(Vec::new());
    assert!(download.cancel(0));
    assert!(
        codec
            .write_request(&protocol, &mut output, WireRequest(ask(), Some(download)))
            .await
            .is_err()
    );
    assert_eq!(output.position(), 0);
    let next = Arc::new(Download::default());
    codec
        .write_request(
            &protocol,
            &mut output,
            WireRequest(ask(), Some(next.clone())),
        )
        .await
        .unwrap();
    let mut answer = Cursor::new(Vec::new());
    codec
        .write_response(&protocol, &mut answer, PeerMessage::Reject(3).into())
        .await
        .unwrap();
    answer.set_position(0);
    let reply = codec.read_response(&protocol, &mut answer).await.unwrap();
    assert!(matches!(reply.0, PeerMessage::Reject(3)));
    assert!(next.progress().is_none());
    assert!(!next.cancel(0));
    assert!(!next.cancelled());
}
