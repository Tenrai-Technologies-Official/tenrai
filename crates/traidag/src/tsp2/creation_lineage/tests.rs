use super::*;
use crate::tsp2::{
    TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2NullifierSet, Tsp2PrivateNoteLogState,
    Tsp2StateExtension, Tsp2SuiteDescriptor,
};
use crate::{AvailabilityQueue, FinalizedHead, StateCommitment, ValueRoot};

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn suite(marker: u8) -> Tsp2SuiteBinding {
    Tsp2SuiteBinding::new(
        Tsp2SuiteDescriptor::new(
            1,
            4,
            0x0101,
            0x0102,
            0x0103,
            hash(marker),
            hash(marker.wrapping_add(1)),
            hash(marker.wrapping_add(2)),
            hash(marker.wrapping_add(3)),
            hash(marker.wrapping_add(4)),
            hash(marker.wrapping_add(5)),
        )
        .unwrap(),
    )
    .unwrap()
}

fn context(height: u64, marker: u8) -> Tsp2AdmissionAnchorContext {
    let log = Tsp2PrivateNoteLogState::empty();
    let extension = Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        log.state_commitment(),
        Tsp2NullifierSet::empty().root(),
        crate::tsp2::lane::Tsp2LaneState::empty().root(),
        crate::tsp2::Tsp2RecipientRegistryBundle::empty().root(),
        hash(marker),
    )
    .unwrap();
    let state = StateCommitment::new(
        7,
        height,
        ValueRoot::new(hash(0x11), 1),
        hash(0x12),
        AvailabilityQueue::empty_root(),
        hash(0x13),
        hash(0x14),
        hash(0x15),
        hash(0x16),
        hash(0x17),
        hash(0x18),
        hash(0x19),
        hash(0x1a),
        hash(0x1b),
        hash(0x1c),
        hash(0x1d),
        extension.root(),
        hash(0x1e),
    );
    let head = FinalizedHead::test_head(
        hash(0x21),
        state.protocol_version(),
        state.height(),
        hash(marker.wrapping_add(1)),
        state.root(),
        hash(marker.wrapping_add(2)),
        state.params_hash(),
    );
    Tsp2AdmissionAnchorContext::from_finalized_state(head, state, extension).unwrap()
}

#[test]
fn canonical_lineage_round_trips_and_binds_every_context_field() {
    let admission_context = context(41, 0x31);
    let binding = suite(0x41);
    let lineage = Tsp2CreationLineage::from_admission_context(admission_context, binding);
    let bytes = lineage.canonical_bytes();

    assert_eq!(bytes.len(), TSP2_CREATION_LINEAGE_BYTES);
    assert_eq!(lineage.admission_anchor_height(), 41);
    assert_eq!(
        Tsp2CreationLineage::from_canonical_bytes(&bytes),
        Ok(lineage)
    );
    assert_ne!(
        lineage,
        Tsp2CreationLineage::from_admission_context(context(42, 0x31), binding)
    );
    assert_ne!(
        lineage,
        Tsp2CreationLineage::from_admission_context(admission_context, suite(0x42))
    );
}

#[test]
fn zero_admission_anchor_height_is_canonical_but_still_anchor_bound() {
    let lineage = Tsp2CreationLineage::from_admission_context(context(0, 0x51), suite(0x61));

    assert_eq!(lineage.admission_anchor_height(), 0);
    assert_eq!(
        Tsp2CreationLineage::from_canonical_bytes(&lineage.canonical_bytes()),
        Ok(lineage)
    );
    assert_ne!(
        lineage,
        Tsp2CreationLineage::from_admission_context(context(0, 0x52), suite(0x61))
    );
}

#[test]
fn canonical_lineage_rejects_every_retained_field_substitution() {
    let lineage = Tsp2CreationLineage::from_admission_context(context(41, 0x31), suite(0x41));
    let bytes = lineage.canonical_bytes();

    for index in [0, 9, 10, 57, 58, TSP2_CREATION_LINEAGE_BYTES - 1] {
        let mut altered = bytes;
        altered[index] ^= 0x80;
        assert_ne!(
            Tsp2CreationLineage::from_canonical_bytes(&altered).ok(),
            Some(lineage)
        );
    }
    assert_ne!(lineage.commitment(), Hash384::ZERO);
}
