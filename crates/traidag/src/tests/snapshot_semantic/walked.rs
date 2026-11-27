use super::*;

/// The frames of the outputs of the test's genesis, and the segments with those frames replaced.
fn with_walked_frames(
    edit: impl FnOnce(&mut Vec<SnapshotFrame>),
) -> (
    ConsensusProfile,
    Vec<SnapshotSegment>,
    StateSnapshotManifest,
) {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::Utxo)
        .unwrap();
    let mut frames = Vec::new();
    visit_segment_frames(
        SnapshotNamespace::Utxo,
        segments[index].bytes(),
        |kind, key, value| {
            frames.push(frame(kind, key, value.to_vec()));
            Ok::<(), std::convert::Infallible>(())
        },
    )
    .unwrap();
    assert!(frames.len() >= 3, "a walk with an order to break");
    edit(&mut frames);
    segments[index] = SnapshotSegment::new(
        SnapshotNamespace::Utxo,
        0,
        encode_segment_frames(SnapshotNamespace::Utxo, &frames).unwrap(),
    )
    .unwrap();
    let manifest = manifest(&genesis, &segments);
    (profile, segments, manifest)
}

fn walked_failure(edit: impl FnOnce(&mut Vec<SnapshotFrame>)) -> SnapshotSemanticError {
    let (profile, segments, manifest) = with_walked_frames(edit);
    validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()).unwrap_err()
}

#[test]
fn walked_maps_are_held_apart_from_the_closure_and_read_back() {
    let (profile, segments, manifest) = with_walked_frames(|_| {});
    let payload =
        materialize_snapshot_payload(profile.into(), &manifest, &segments, limits()).unwrap();
    let mut walked = 0;
    visit_segment_frames(
        SnapshotNamespace::Utxo,
        segments[0].bytes(),
        |_, key, value| {
            assert_eq!(
                payload.state_nodes().get(&key).map(Vec::as_slice),
                Some(value)
            );
            walked += 1;
            Ok::<(), std::convert::Infallible>(())
        },
    )
    .unwrap();
    assert!(walked > 0);
}

#[test]
fn a_walked_map_out_of_order_is_refused() {
    let error = walked_failure(|frames| frames.swap(1, 2));
    assert!(matches!(
        error,
        SnapshotSemanticError::WalkedNodes {
            namespace: SnapshotNamespace::Utxo
        }
    ));
}

#[test]
fn a_walked_map_that_does_not_begin_at_its_root_is_refused() {
    let error = walked_failure(|frames| {
        frames.remove(0);
    });
    assert!(matches!(
        error,
        SnapshotSemanticError::WalkedNodes {
            namespace: SnapshotNamespace::Utxo
        }
    ));
}

#[test]
fn a_walked_map_cut_short_is_refused() {
    let error = walked_failure(|frames| {
        frames.pop();
    });
    assert!(matches!(
        error,
        SnapshotSemanticError::WalkedNodes {
            namespace: SnapshotNamespace::Utxo
        }
    ));
}

#[test]
fn a_walked_map_left_out_is_refused() {
    let error = walked_failure(Vec::clear);
    assert!(matches!(
        error,
        SnapshotSemanticError::WalkedNodes {
            namespace: SnapshotNamespace::Utxo
        }
    ));
}

#[test]
fn a_node_after_the_end_of_a_walk_is_refused() {
    let error = walked_failure(|frames| {
        let last = frames.last().unwrap().clone();
        frames.push(last);
    });
    assert!(matches!(
        error,
        SnapshotSemanticError::WalkedNodes {
            namespace: SnapshotNamespace::Utxo
        }
    ));
}

#[test]
fn a_walked_node_with_other_bytes_fails_its_content_address() {
    let error = walked_failure(|frames| {
        let target = frames.len() - 1;
        let mut bytes = frames[target].value().to_vec();
        bytes[0] ^= 1;
        frames[target] = frame(SnapshotFrameKind::StateNode, frames[target].key(), bytes);
    });
    assert!(matches!(error, SnapshotSemanticError::WalkedMap(_)));
}

#[test]
fn a_walked_frame_of_another_kind_is_refused() {
    let error = walked_failure(|frames| {
        let first = frames[0].clone();
        frames[0] = frame(
            SnapshotFrameKind::DirectValue,
            first.key(),
            first.value().to_vec(),
        );
    });
    assert!(matches!(
        error,
        SnapshotSemanticError::Records(crate::SnapshotRecordError::Payload(
            crate::SnapshotPayloadError::UnexpectedFrameKind { .. }
        ))
    ));
}

#[test]
fn a_walked_node_sent_again_among_the_other_nodes_is_refused() {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let walked = decode_walked(&segments[0]);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::StateNodes)
        .unwrap();
    let mut frames = decode_snapshot_frames(segments[index].bytes()).unwrap();
    frames.push(walked[0].clone());
    frames.sort_unstable_by_key(|frame| (frame.kind(), frame.key()));
    segments[index] = SnapshotSegment::new(
        SnapshotNamespace::StateNodes,
        0,
        encode_snapshot_frames(&frames).unwrap(),
    )
    .unwrap();
    let manifest = manifest(&genesis, &segments);

    assert!(validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()).is_err());
}

fn decode_walked(segment: &SnapshotSegment) -> Vec<SnapshotFrame> {
    let mut frames = Vec::new();
    visit_segment_frames(segment.namespace(), segment.bytes(), |kind, key, value| {
        frames.push(frame(kind, key, value.to_vec()));
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap();
    frames
}

#[test]
fn nodes_of_a_map_without_private_rules_are_refused() {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let walked = decode_walked(&segments[0]);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::PrivateNullifiers)
        .unwrap();
    segments[index] = SnapshotSegment::new(
        SnapshotNamespace::PrivateNullifiers,
        0,
        encode_segment_frames(SnapshotNamespace::PrivateNullifiers, &walked[..1]).unwrap(),
    )
    .unwrap();
    let manifest = manifest(&genesis, &segments);

    assert!(matches!(
        validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()),
        Err(SnapshotSemanticError::WalkedNodes {
            namespace: SnapshotNamespace::PrivateNullifiers
        })
    ));
}

#[test]
fn proposer_priority_is_required_for_a_semantic_snapshot() {
    let (profile, genesis) = genesis();
    let mut segments = segments(profile, &genesis);
    let index = segments
        .iter()
        .position(|segment| segment.namespace() == SnapshotNamespace::ProposerPriority)
        .unwrap();
    segments[index] =
        SnapshotSegment::new(SnapshotNamespace::ProposerPriority, 0, Vec::new()).unwrap();
    let manifest = manifest(&genesis, &segments);

    assert!(matches!(
        validate_snapshot_semantics(profile.into(), &manifest, &segments, limits()),
        Err(SnapshotSemanticError::MissingValue {
            namespace: SnapshotNamespace::ProposerPriority
        })
    ));
}
