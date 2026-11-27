use super::*;
use crate::pos::PendingExitQueue;
use crate::{
    CommitteeLimits, GenesisDescriptor, SegmentDescriptor, SnapshotNamespace, StateCommitment,
    ValueRoot,
};

fn state(profile: crate::ConsensusProfile, height: u64, marker: u8) -> StateCommitment {
    StateCommitment::new(
        profile.execution_rules().protocol_version(),
        height,
        ValueRoot::new(Hash384([marker; 48]), 1),
        Hash384([marker.wrapping_add(1); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(2); 48]),
        Hash384([marker.wrapping_add(3); 48]),
        Hash384([marker.wrapping_add(4); 48]),
        Hash384([marker.wrapping_add(5); 48]),
        PendingExitQueue::empty().root(),
        Hash384([marker.wrapping_add(6); 48]),
        Hash384([marker.wrapping_add(7); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        Hash384([marker.wrapping_add(9); 48]),
        Hash384([marker.wrapping_add(10); 48]),
        Hash384([marker.wrapping_add(11); 48]),
        crate::disabled_compute_root(),
        profile.params_hash(),
    )
}

fn fixture_manifest(
    anchor_cut_id: Hash384,
    height: u64,
    segment_marker: u8,
) -> StateSnapshotManifest {
    let profile = crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 64,
        required_coverage_bps: 8_000,
    });
    let genesis_state = state(profile, 0, 1);
    let genesis = GenesisDescriptor::new(
        profile,
        Hash384([2; 48]),
        genesis_state.root(),
        Hash384([3; 48]),
    )
    .unwrap();
    let state = state(profile, height, 4);
    let segments = SnapshotNamespace::ALL
        .into_iter()
        .map(|namespace| {
            SegmentDescriptor::new(
                namespace,
                0,
                namespace.state_root(state),
                Hash384([namespace.as_byte().wrapping_add(segment_marker); 48]),
                1,
            )
            .unwrap()
        })
        .collect();
    StateSnapshotManifest::new(genesis, anchor_cut_id, state, segments).unwrap()
}

#[derive(Clone, Copy)]
struct HeadFields {
    chain_id: Hash384,
    protocol_version: u16,
    height: u64,
    pacing_slot: u64,
    cut_id: Hash384,
    state_root: Hash384,
    validator_set_id: Hash384,
    params_hash: Hash384,
}

impl HeadFields {
    fn of(head: FinalizedHead) -> Self {
        Self {
            chain_id: head.chain_id(),
            protocol_version: head.protocol_version(),
            height: head.height(),
            pacing_slot: head.pacing_slot(),
            cut_id: head.cut_id(),
            state_root: head.state_root(),
            validator_set_id: head.validator_set_id(),
            params_hash: head.params_hash(),
        }
    }

    fn head(self) -> FinalizedHead {
        let mut encoded = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
        encoded[0..48].copy_from_slice(self.chain_id.as_bytes());
        encoded[48..50].copy_from_slice(&self.protocol_version.to_be_bytes());
        encoded[50..58].copy_from_slice(&self.height.to_be_bytes());
        encoded[58..66].copy_from_slice(&self.pacing_slot.to_be_bytes());
        encoded[66..114].copy_from_slice(self.cut_id.as_bytes());
        encoded[114..162].copy_from_slice(self.state_root.as_bytes());
        encoded[162..210].copy_from_slice(self.validator_set_id.as_bytes());
        encoded[210..258].copy_from_slice(self.params_hash.as_bytes());
        FinalizedHead::decode_record(&encoded).unwrap().into_head()
    }
}

fn matching_head(manifest: &StateSnapshotManifest) -> FinalizedHead {
    HeadFields {
        chain_id: manifest.chain_id(),
        protocol_version: manifest.protocol_version(),
        height: manifest.anchor_height(),
        pacing_slot: manifest.anchor_height(),
        cut_id: manifest.anchor_cut_id(),
        state_root: manifest.state_root(),
        validator_set_id: Hash384([91; 48]),
        params_hash: manifest.params_hash(),
    }
    .head()
}

#[test]
fn header_round_trips_and_commits_to_the_exact_manifest_and_head() {
    let manifest = fixture_manifest(Hash384([40; 48]), 42, 32);
    let head = matching_head(&manifest);
    let header = SnapshotAnchorHeader::new(&manifest, head).unwrap();
    let encoded = header.encode();

    assert_eq!(encoded.len(), SNAPSHOT_ANCHOR_HEADER_BYTES);
    assert_eq!(
        SnapshotAnchorHeader::decode(&encoded, &manifest),
        Ok(header)
    );
    assert_eq!(header.head(), head);
    assert_eq!(header.manifest_commitment(), manifest.commitment());

    let changed_head = HeadFields {
        validator_set_id: Hash384([92; 48]),
        ..HeadFields::of(head)
    }
    .head();
    let changed = SnapshotAnchorHeader::new(&manifest, changed_head).unwrap();
    assert_ne!(header.commitment(), changed.commitment());
    assert_eq!(changed.head().validator_set_id(), Hash384([92; 48]));
}

#[test]
fn header_rejects_malformed_or_different_manifest_bytes() {
    let manifest = fixture_manifest(Hash384([40; 48]), 42, 32);
    let header = SnapshotAnchorHeader::new(&manifest, matching_head(&manifest)).unwrap();
    let encoded = header.encode();

    assert_eq!(
        SnapshotAnchorHeader::decode(&encoded[..encoded.len() - 1], &manifest),
        Err(SnapshotAnchorHeaderError::WrongLength)
    );
    let mut extended = encoded.to_vec();
    extended.push(0);
    assert_eq!(
        SnapshotAnchorHeader::decode(&extended, &manifest),
        Err(SnapshotAnchorHeaderError::WrongLength)
    );

    let mut unsupported = encoded;
    unsupported[0..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        SnapshotAnchorHeader::decode(&unsupported, &manifest),
        Err(SnapshotAnchorHeaderError::UnsupportedVersion(2))
    );

    let other_manifest = fixture_manifest(Hash384([40; 48]), 42, 33);
    assert_eq!(
        SnapshotAnchorHeader::decode(&encoded, &other_manifest),
        Err(SnapshotAnchorHeaderError::ManifestCommitment)
    );
}

#[test]
fn header_rejects_each_manifest_head_mismatch() {
    let manifest = fixture_manifest(Hash384([40; 48]), 42, 32);
    let valid = matching_head(&manifest);
    let base = HeadFields::of(valid);
    let cases = [
        (
            HeadFields {
                chain_id: Hash384([99; 48]),
                ..base
            },
            SnapshotAnchorHeaderError::ChainId,
        ),
        (
            HeadFields {
                protocol_version: base.protocol_version.wrapping_add(1),
                ..base
            },
            SnapshotAnchorHeaderError::ProtocolVersion,
        ),
        (
            HeadFields {
                height: base.height.wrapping_add(1),
                pacing_slot: base.pacing_slot.wrapping_add(1),
                ..base
            },
            SnapshotAnchorHeaderError::Height,
        ),
        (
            HeadFields {
                cut_id: Hash384([98; 48]),
                ..base
            },
            SnapshotAnchorHeaderError::CutId,
        ),
        (
            HeadFields {
                state_root: Hash384([97; 48]),
                ..base
            },
            SnapshotAnchorHeaderError::StateRoot,
        ),
        (
            HeadFields {
                params_hash: Hash384([96; 48]),
                ..base
            },
            SnapshotAnchorHeaderError::Parameters,
        ),
    ];

    for (fields, expected) in cases {
        assert_eq!(
            SnapshotAnchorHeader::new(&manifest, fields.head()),
            Err(expected)
        );
    }

    let noncanonical = HeadFields {
        pacing_slot: base.pacing_slot.wrapping_add(1),
        ..base
    }
    .head();
    assert_eq!(
        SnapshotAnchorHeader::new(&manifest, noncanonical),
        Err(SnapshotAnchorHeaderError::PacingSlot)
    );
}

#[test]
fn height_zero_is_a_structurally_valid_snapshot_anchor() {
    let manifest = fixture_manifest(Hash384([40; 48]), 0, 32);
    assert!(SnapshotAnchorHeader::new(&manifest, matching_head(&manifest)).is_ok());
}
