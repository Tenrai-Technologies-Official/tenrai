use super::*;

fn key(value: u8) -> Hash384 {
    Hash384([value; 48])
}

fn indexed_key(value: u32) -> Hash384 {
    let mut bytes = [0; 48];
    bytes[..4].copy_from_slice(&value.to_be_bytes());
    Hash384(bytes)
}

fn frame(kind: SnapshotFrameKind, key_byte: u8, value: u8) -> SnapshotFrame {
    SnapshotFrame::new(kind, key(key_byte), vec![value]).unwrap()
}

#[test]
fn frame_round_trips_with_a_separate_commitment() {
    let frame = SnapshotFrame::new(SnapshotFrameKind::StateNode, key(7), b"node".to_vec()).unwrap();
    let encoded = frame.encode();

    assert_eq!(SnapshotFrame::decode(&encoded), Ok(frame.clone()));
    assert_eq!(
        frame.commitment(),
        snapshot_frame_commitment(frame.kind(), frame.key(), frame.value()).unwrap()
    );
}

#[test]
fn canonical_frame_sequences_round_trip() {
    let frames = vec![
        frame(SnapshotFrameKind::StateNode, 1, 3),
        frame(SnapshotFrameKind::StateNode, 2, 4),
        frame(SnapshotFrameKind::DirectValue, 1, 5),
    ];
    let encoded = encode_snapshot_frames(&frames).unwrap();

    assert_eq!(decode_snapshot_frames(&encoded), Ok(frames));
}

#[test]
fn sequence_rejects_reordered_and_duplicate_frames() {
    let first = frame(SnapshotFrameKind::StateNode, 1, 3);
    let second = frame(SnapshotFrameKind::DirectValue, 1, 4);
    assert_eq!(
        encode_snapshot_frames(&[second.clone(), first.clone()]),
        Err(SnapshotFrameError::NonCanonicalOrder)
    );

    let duplicate = frame(SnapshotFrameKind::StateNode, 1, 5);
    assert_eq!(
        encode_snapshot_frames(&[first.clone(), duplicate.clone()]),
        Err(SnapshotFrameError::DuplicateFrame)
    );

    let mut reordered = second.encode();
    reordered.extend(first.encode());
    assert_eq!(
        decode_snapshot_frames(&reordered),
        Err(SnapshotFrameError::NonCanonicalOrder)
    );
}

#[test]
fn frame_rejects_trailing_or_oversized_input() {
    let frame = frame(SnapshotFrameKind::StateNode, 1, 3);
    let mut trailing = frame.encode();
    trailing.push(0);
    assert_eq!(
        SnapshotFrame::decode(&trailing),
        Err(SnapshotFrameError::Decode(
            CanonicalDecodeError::TrailingBytes
        ))
    );

    assert_eq!(
        SnapshotFrame::new(
            SnapshotFrameKind::StateNode,
            key(1),
            vec![0; MAX_SNAPSHOT_FRAME_VALUE_BYTES + 1],
        ),
        Err(SnapshotFrameError::TooLarge)
    );

    let mut encoder = Encoder::default();
    encoder.u8(SnapshotFrameKind::StateNode.as_byte());
    encoder.hash384(key(1));
    encoder.u32(u32::try_from(MAX_SNAPSHOT_FRAME_VALUE_BYTES + 1).unwrap());
    assert_eq!(
        SnapshotFrame::decode(&encoder.finish()),
        Err(SnapshotFrameError::TooLarge)
    );
}

#[test]
fn sequence_enforces_byte_and_frame_bounds() {
    let large = (0..=MAX_SNAPSHOT_SEGMENT_BYTES as usize / (1024 * 1024))
        .map(|index| {
            SnapshotFrame::new(
                SnapshotFrameKind::StateNode,
                indexed_key(u32::try_from(index).unwrap()),
                vec![0; MAX_SNAPSHOT_FRAME_VALUE_BYTES],
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        encode_snapshot_frames(&large),
        Err(SnapshotFrameError::TooLarge)
    );
    assert!(encode_snapshot_frames(&large[1..]).is_ok());

    let frames = (0..=MAX_SNAPSHOT_FRAMES_PER_SEGMENT)
        .map(|index| {
            SnapshotFrame::new(
                SnapshotFrameKind::StateNode,
                indexed_key(u32::try_from(index).unwrap()),
                vec![1],
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        encode_snapshot_frames(&frames),
        Err(SnapshotFrameError::TooManyFrames)
    );

    assert_eq!(
        decode_snapshot_frames(&vec![0; MAX_SNAPSHOT_SEGMENT_BYTES as usize + 1]),
        Err(SnapshotFrameError::TooLarge)
    );
}

#[test]
fn streaming_visitor_matches_the_owned_decoder() {
    let frames = vec![
        frame(SnapshotFrameKind::StateNode, 1, 3),
        frame(SnapshotFrameKind::DirectValue, 2, 4),
    ];
    let encoded = encode_snapshot_frames(&frames).unwrap();
    let mut visited = Vec::new();

    visit_snapshot_frames(&encoded, |kind, key, value| {
        visited.push((kind, key, value.to_vec()));
        Ok::<_, SnapshotFrameError>(())
    })
    .unwrap();

    assert_eq!(
        visited,
        frames
            .iter()
            .map(|frame| (frame.kind(), frame.key(), frame.value().to_vec()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn streaming_visitor_preserves_frame_validation_and_visitor_errors() {
    let first = frame(SnapshotFrameKind::StateNode, 1, 3);
    let second = frame(SnapshotFrameKind::DirectValue, 1, 4);
    let mut reordered = second.encode();
    reordered.extend(first.encode());
    let mut visited = 0;
    assert!(matches!(
        visit_snapshot_frames(&reordered, |_kind, _key, _value| {
            visited += 1;
            Ok::<_, ()>(())
        }),
        Err(SnapshotFrameVisitError::Frame(
            SnapshotFrameError::NonCanonicalOrder
        ))
    ));
    assert_eq!(visited, 1);

    let encoded = first.encode();
    assert!(matches!(
        visit_snapshot_frames(&encoded, |_kind, _key, _value| Err::<(), _>("stop")),
        Err(SnapshotFrameVisitError::Visitor("stop"))
    ));
}
