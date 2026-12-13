//! The snapshot bridge messages of the relay protocol decode only canonically and in bounds.

use super::*;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{SnapshotBridgeBody, SnapshotBridgeSignature};

pub(crate) fn head(marker: u8, height: u64) -> FinalizedHead {
    let mut record = [marker; FINALIZED_HEAD_RECORD_BYTES];
    record[48..50].copy_from_slice(&1u16.to_be_bytes());
    record[50..58].copy_from_slice(&height.to_be_bytes());
    record[58..66].copy_from_slice(&height.to_be_bytes());
    FinalizedHead::decode_record(&record).unwrap().into_head()
}

pub(crate) fn votes(signers: u32) -> SnapshotBridgeCertificate {
    let body = SnapshotBridgeBody::new(head(1, 0), head(2, 511), 0, Hash384([3; 48]));
    let signatures = (0..signers)
        .map(|index| {
            let seed = MlDsa65KeygenSeed::from_bytes([(index as u8).wrapping_add(1); 32]);
            SnapshotBridgeSignature::sign(
                body,
                index,
                &seed,
                [7; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap()
        })
        .collect();
    SnapshotBridgeCertificate::new(body, signatures).unwrap()
}

fn decode(bytes: &[u8]) -> Result<PeerMessage, DecodeError> {
    PeerMessage::decode(bytes, test_wire_limits())
}

#[test]
fn bridge_messages_survive_a_round_trip() {
    for message in [
        PeerMessage::SnapshotBridgeVotes(Box::new(votes(3))),
        PeerMessage::GetSnapshotBridge {
            source: head(4, 511),
        },
        PeerMessage::SnapshotBridge(None),
        PeerMessage::SnapshotBridge(Some(vec![5; 1024])),
    ] {
        let encoded = message.encode();
        assert_eq!(decode(&encoded).unwrap().encode(), encoded);
    }
    let PeerMessage::SnapshotBridgeVotes(decoded) =
        decode(&PeerMessage::SnapshotBridgeVotes(Box::new(votes(2))).encode()).unwrap()
    else {
        panic!("votes decode as votes");
    };
    assert_eq!(*decoded, votes(2));
    let PeerMessage::GetSnapshotBridge { source } = decode(
        &PeerMessage::GetSnapshotBridge {
            source: head(4, 1023),
        }
        .encode(),
    )
    .unwrap() else {
        panic!("a bridge request decodes as one");
    };
    assert_eq!(source, head(4, 1023));
}

#[test]
fn a_bridge_answer_out_of_bounds_is_refused() {
    let frame = |presence: u8, length: Option<u32>, bytes: usize| {
        let mut frame = vec![24, presence];
        if let Some(length) = length {
            frame.extend_from_slice(&length.to_le_bytes());
        }
        frame.extend(std::iter::repeat_n(9, bytes));
        frame
    };
    assert!(decode(&frame(1, Some(3), 3)).is_ok());
    assert!(decode(&frame(2, None, 0)).is_err(), "unknown presence");
    assert!(decode(&frame(1, Some(0), 0)).is_err(), "empty bridge");
    let above = u32::try_from(MAX_SNAPSHOT_BRIDGE_BYTES + 1).unwrap();
    assert!(
        decode(&frame(1, Some(above), 0)).is_err(),
        "above the frame"
    );
    assert!(decode(&frame(1, Some(4), 3)).is_err(), "short bridge");
    assert!(decode(&frame(0, None, 1)).is_err(), "trailing bytes");
    const {
        assert!(
            MAX_SNAPSHOT_BRIDGE_BYTES + 1 + 1 + 4 <= MAX_FRAME_BYTES,
            "a full answer fits one frame"
        );
    }
}

#[test]
fn bridge_vote_frames_follow_the_scheduled_signer_limit() {
    let mut limits = test_wire_limits();
    let bytes = PeerMessage::SnapshotBridgeVotes(Box::new(votes(256))).encode();
    assert_eq!(bytes.len(), 5 + MAX_SNAPSHOT_BRIDGE_VOTE_BYTES);
    limits.max_availability_signers = 255;
    assert!(PeerMessage::decode(&bytes, limits).is_err());
    limits.max_availability_signers = 256;
    assert!(PeerMessage::decode(&bytes, limits).is_ok());
    assert_eq!(
        PeerMessage::frame_limit(22, PeerLane::Relay, true, limits),
        Some(bytes.len())
    );
}

#[test]
fn bridge_votes_out_of_bounds_are_refused() {
    let encoded = votes(1).encode();
    let frame = |length: u32, body: &[u8]| {
        let mut frame = vec![22];
        frame.extend_from_slice(&length.to_le_bytes());
        frame.extend_from_slice(body);
        frame
    };
    let length = u32::try_from(encoded.len()).unwrap();
    assert!(decode(&frame(length, &encoded)).is_ok());
    let above = u32::try_from(MAX_SNAPSHOT_BRIDGE_VOTE_BYTES + 1).unwrap();
    assert!(
        decode(&frame(above, &encoded)).is_err(),
        "above the signer bound"
    );
    assert!(
        decode(&frame(length - 1, &encoded[..encoded.len() - 1])).is_err(),
        "cut short"
    );
    let mut unordered = votes(2).encode();
    let signature = SNAPSHOT_BRIDGE_CERTIFICATE_SIGNATURE_BYTES;
    let start = unordered.len() - 2 * signature;
    let (first, second) = unordered[start..].split_at_mut(signature);
    first.swap_with_slice(second);
    let length = u32::try_from(unordered.len()).unwrap();
    assert!(
        decode(&frame(length, &unordered)).is_err(),
        "signers out of order"
    );
    const {
        assert!(
            MAX_SNAPSHOT_BRIDGE_VOTE_BYTES + 1 + 4 <= MAX_FRAME_BYTES,
            "the widest committee's votes fit one frame"
        );
    }
}

#[test]
fn a_bridge_request_carries_one_whole_head() {
    let encoded = PeerMessage::GetSnapshotBridge {
        source: head(4, 511),
    }
    .encode();
    assert_eq!(encoded.len(), 1 + FINALIZED_HEAD_RECORD_BYTES);
    assert!(decode(&encoded[..encoded.len() - 1]).is_err());
    let mut longer = encoded.clone();
    longer.push(0);
    assert!(decode(&longer).is_err());
}
