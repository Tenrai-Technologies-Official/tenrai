use super::*;
use crate::relation::full::{
    FullRelationDirectAirInputError, direct_air_layout_detached_trace_fixture,
    direct_air_layout_fixture,
};

fn canonical_layout() -> FullRelationDirectAirLayout {
    let input = direct_air_layout_fixture();
    FullRelationDirectAirLayout::from_input(&input)
        .expect("the fixed full relation constructs one canonical direct-AIR layout")
}

#[test]
fn canonical_layout_has_one_metadata_row_per_fixed_sha512_round() {
    let input = direct_air_layout_fixture();
    let layout = FullRelationDirectAirLayout::from_input(&input).unwrap();
    assert_eq!(
        layout.active_row_count(),
        input.sha512_layout().round_row_count
    );
    assert_eq!(layout.rows().len(), layout.active_row_count());
    assert_eq!(layout.rows().first().unwrap().row(), 0);
    assert_eq!(layout.rows().first().unwrap().call_ordinal(), 0);
    assert_eq!(layout.rows().first().unwrap().compression_block(), 0);
    assert_eq!(layout.rows().first().unwrap().round(), 0);
    assert_ne!(layout.rows().first().unwrap().call_selector(), 0);
    assert_eq!(layout.rows().first().unwrap().compression_start(), 1);
    assert_eq!(layout.rows().first().unwrap().compression_end(), 0);
    assert_eq!(layout.rows().first().unwrap().call_start(), 1);
    assert_eq!(
        layout.rows().last().unwrap().row() + 1,
        layout.active_row_count()
    );
    assert!(layout.rows().iter().any(|row| row.call_end() == 1));
    layout.validate().unwrap();
}

#[test]
fn layout_rejects_reordered_or_missing_rows() {
    let mut reordered = canonical_layout();
    reordered.rows.swap(0, 1);
    assert_eq!(
        reordered.validate(),
        Err(FullRelationDirectAirLayoutError::LayoutMetadataMismatch { row: 0 })
    );

    let mut missing = canonical_layout();
    missing.rows.pop();
    assert_eq!(
        missing.validate(),
        Err(FullRelationDirectAirLayoutError::LayoutRowCount {
            expected: missing.plan.round_count(),
            found: missing.plan.round_count() - 1,
        })
    );
}

#[test]
fn layout_rejects_round_selector_and_block_boundary_mutation() {
    let mut changed_round = canonical_layout();
    changed_round.rows[0].round = 1;
    assert_eq!(
        changed_round.validate(),
        Err(FullRelationDirectAirLayoutError::LayoutMetadataMismatch { row: 0 })
    );

    let mut changed_block = canonical_layout();
    changed_block.rows[0].compression_block = 1;
    assert_eq!(
        changed_block.validate(),
        Err(FullRelationDirectAirLayoutError::LayoutMetadataMismatch { row: 0 })
    );

    let mut changed_selector = canonical_layout();
    changed_selector.rows[0].call_selector ^= 1;
    assert_eq!(
        changed_selector.validate(),
        Err(FullRelationDirectAirLayoutError::SelectorMismatch { row: 0 })
    );

    let mut changed_boundary = canonical_layout();
    changed_boundary.rows[0].compression_start = 0;
    assert_eq!(
        changed_boundary.validate(),
        Err(FullRelationDirectAirLayoutError::BoundaryFlagMismatch { row: 0 })
    );
}

#[test]
fn layout_never_accepts_a_detached_but_individually_valid_sha512_trace() {
    let detached = direct_air_layout_detached_trace_fixture();
    assert_eq!(
        FullRelationDirectAirLayout::from_input(&detached),
        Err(FullRelationDirectAirLayoutError::Input(
            FullRelationDirectAirInputError::DetachedSha512Trace
        ))
    );
}
