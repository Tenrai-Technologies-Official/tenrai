use super::*;
use crate::hash::sha384_batch::{Sha384BatchCallKind, Sha384BatchPlan};

const DOMAIN: &[u8] = b"TRAI_TSP2_SHA512_AIR_TEST";

fn fixture() -> Sha512AirWitness {
    let plan = Sha384BatchPlan::new([(
        Sha384BatchCallKind::SourceOpening { source: 0 },
        DOMAIN,
        vec![2, 48],
    )])
    .unwrap();
    let batch =
        Sha384BatchWitness::from_parts(plan, vec![vec![vec![0x02, 0x00], vec![0x51; 48]]]).unwrap();
    Sha512AirWitness::from_batch(&batch).unwrap()
}

#[test]
fn fixed_sha512_air_witness_checks_all_byte_limb_transitions() {
    let witness = fixture();
    assert_eq!(witness.rows().len(), SHA512_ROUNDS);
    witness.validate().unwrap();
}

#[test]
fn fixed_single_compression_trace_has_80_active_and_48_canonical_zero_rows() {
    let trace = fixture().fixed_single_compression_trace().unwrap();

    assert_eq!(trace.rows().len(), SHA512_DIRECT_TRACE_ROWS);
    assert!(
        trace.rows()[..SHA512_DIRECT_TRACE_ACTIVE_ROWS]
            .iter()
            .all(|row| row.active == 1)
    );
    assert!(
        trace.rows()[SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
            .iter()
            .all(|row| *row == Sha512AirTraceRow::default())
    );
    trace.validate().unwrap();
}

#[test]
fn fixed_single_compression_trace_rejects_noncanonical_padding() {
    let mut trace = fixture().fixed_single_compression_trace().unwrap();
    trace.rows[SHA512_DIRECT_TRACE_ACTIVE_ROWS].schedule_word[0] = 1;
    assert_eq!(
        trace.validate(),
        Err(Sha512AirTraceError::NonCanonicalPadding {
            row: SHA512_DIRECT_TRACE_ACTIVE_ROWS,
        })
    );

    let mut trace = fixture().fixed_single_compression_trace().unwrap();
    trace.rows[SHA512_DIRECT_TRACE_ACTIVE_ROWS + 1].active = 1;
    assert_eq!(
        trace.validate(),
        Err(Sha512AirTraceError::NonCanonicalPadding {
            row: SHA512_DIRECT_TRACE_ACTIVE_ROWS + 1,
        })
    );
}

#[test]
fn fixed_single_compression_trace_rejects_noncanonical_source_layout() {
    let mut witness = fixture();
    witness.blocks[0].call_ordinal = 1;
    for row in &mut witness.rows {
        row.call_ordinal = 1;
    }
    witness.validate().unwrap();
    assert_eq!(
        witness.fixed_single_compression_trace(),
        Err(Sha512AirTraceError::NonCanonicalSourceLayout)
    );
}

#[test]
fn fixed_single_compression_trace_reconstructs_all_active_round_constraints() {
    let mut trace = fixture().fixed_single_compression_trace().unwrap();
    trace.rows[17].state_after[0][0] ^= 1;
    assert_eq!(
        trace.validate(),
        Err(Sha512AirTraceError::Witness(
            Sha512AirWitnessError::RoundTransition
        ))
    );
}

#[test]
fn next_a_extractor_returns_the_checked_two_term_byte_additions() {
    let trace = fixture().fixed_single_compression_trace().unwrap();
    let columns = trace.canonical_next_a_addition_columns().unwrap();

    for row in 0..SHA512_DIRECT_TRACE_ACTIVE_ROWS {
        let mut carry_in = 0_u16;
        for byte in 0..U64_BYTES {
            let sum = carry_in
                + u16::from(columns.term0[byte][row])
                + u16::from(columns.term1[byte][row]);
            assert_eq!(columns.result[byte][row], (sum & 0xff) as u8);
            assert_eq!(columns.carry[byte][row], (sum >> 8) as u8);
            carry_in = sum >> 8;
        }
    }
    for byte in 0..U64_BYTES {
        assert!(
            columns.term0[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                .iter()
                .all(|value| *value == 0)
        );
        assert!(
            columns.term1[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                .iter()
                .all(|value| *value == 0)
        );
        assert!(
            columns.result[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                .iter()
                .all(|value| *value == 0)
        );
        assert!(
            columns.carry[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                .iter()
                .all(|value| *value == 0)
        );
    }
}

#[test]
fn two_term_family_extractor_preserves_all_three_checked_additions_and_zero_tail() {
    let trace = fixture().fixed_single_compression_trace().unwrap();
    let family = trace.canonical_two_term_addition_family_columns().unwrap();

    let sources: [fn(&Sha512AirTraceRow) -> &Sha512AirAdditionTrace; 3] =
        [|row| &row.t2, |row| &row.next_a, |row| &row.next_e];
    for (source, columns) in sources
        .into_iter()
        .zip([&family.t2, &family.next_a, &family.next_e])
    {
        for row in 0..SHA512_DIRECT_TRACE_ACTIVE_ROWS {
            let addition = source(&trace.rows[row]);
            assert_eq!(addition.present, 1);
            assert_eq!(addition.term_count, 2);

            let mut carry_in = 0_u16;
            for byte in 0..U64_BYTES {
                assert_eq!(columns.term0[byte][row], addition.terms[0][byte]);
                assert_eq!(columns.term1[byte][row], addition.terms[1][byte]);
                assert_eq!(columns.result[byte][row], addition.result[byte]);
                assert_eq!(columns.carry[byte][row], addition.carries[byte]);

                let sum = carry_in
                    + u16::from(columns.term0[byte][row])
                    + u16::from(columns.term1[byte][row]);
                assert_eq!(columns.result[byte][row], (sum & 0xff) as u8);
                assert_eq!(columns.carry[byte][row], (sum >> 8) as u8);
                carry_in = sum >> 8;
            }
        }
        for byte in 0..U64_BYTES {
            assert!(
                columns.term0[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                    .iter()
                    .all(|value| *value == 0)
            );
            assert!(
                columns.term1[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                    .iter()
                    .all(|value| *value == 0)
            );
            assert!(
                columns.result[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                    .iter()
                    .all(|value| *value == 0)
            );
            assert!(
                columns.carry[byte][SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
                    .iter()
                    .all(|value| *value == 0)
            );
        }
    }
}

#[test]
fn two_term_family_extractor_refuses_any_non_two_term_source_slot() {
    let mut trace = fixture().fixed_single_compression_trace().unwrap();
    trace.rows[17].t2.term_count = 3;
    assert!(trace.canonical_two_term_addition_family_columns().is_err());

    let mut trace = fixture().fixed_single_compression_trace().unwrap();
    trace.rows[17].next_a.present = 0;
    assert!(trace.canonical_two_term_addition_family_columns().is_err());

    let mut trace = fixture().fixed_single_compression_trace().unwrap();
    trace.rows[17].next_e.terms[2][0] = 1;
    assert!(trace.canonical_two_term_addition_family_columns().is_err());
}

#[test]
fn next_a_extractor_refuses_a_trace_that_no_longer_validates() {
    let mut trace = fixture().fixed_single_compression_trace().unwrap();
    trace.rows[17].next_a.result[0] ^= 1;
    assert_eq!(
        trace.canonical_next_a_addition_columns(),
        Err(Sha512AirTraceError::NonCanonicalAddition)
    );
}

#[test]
fn transparent_soundness_scaffold_has_fixed_selectors_and_zero_tail_columns() {
    let trace = fixture().fixed_single_compression_trace().unwrap();
    let scaffold = TransparentSha512AirSoundnessScaffold::from_trace(&trace).unwrap();

    assert_eq!(
        scaffold.trace_columns.len(),
        TransparentSha512AirSoundnessScaffold::TRACE_COLUMN_COUNT
    );
    assert_eq!(
        scaffold.trace_columns[0].id,
        TransparentSha512AirColumnId::ScheduleWord { byte: 0 }
    );
    assert_eq!(
        scaffold.trace_columns.last().unwrap().id,
        TransparentSha512AirColumnId::Majority { byte: 7 }
    );
    for row in 0..SHA512_DIRECT_TRACE_ACTIVE_ROWS {
        assert_eq!(scaffold.selectors.active[row].0, 1);
        assert_eq!(scaffold.selectors.round[row].0, row as u32);
    }
    for row in SHA512_DIRECT_TRACE_ACTIVE_ROWS..SHA512_DIRECT_TRACE_ROWS {
        assert_eq!(scaffold.selectors.active[row].0, 0);
        assert_eq!(scaffold.selectors.round[row].0, 0);
        assert!(
            scaffold
                .trace_columns
                .iter()
                .all(|column| column.values[row].0 == 0)
        );
    }
    scaffold.validate_against(&trace).unwrap();
    assert_eq!(
        scaffold,
        TransparentSha512AirSoundnessScaffold::from_trace(&trace).unwrap()
    );
}

#[test]
fn transparent_soundness_scaffold_rejects_changed_selectors_columns_and_padding() {
    let trace = fixture().fixed_single_compression_trace().unwrap();

    let mut changed_selector = TransparentSha512AirSoundnessScaffold::from_trace(&trace).unwrap();
    changed_selector.selectors.round[1] = BaseField::from_u32_unchecked(7);
    assert_eq!(
        changed_selector.validate_against(&trace),
        Err(TransparentSha512AirScaffoldError::NonCanonicalSelectors)
    );

    let mut changed_column = TransparentSha512AirSoundnessScaffold::from_trace(&trace).unwrap();
    changed_column.trace_columns[0].values[SHA512_DIRECT_TRACE_ACTIVE_ROWS] =
        BaseField::from_u32_unchecked(1);
    assert_eq!(
        changed_column.validate_against(&trace),
        Err(TransparentSha512AirScaffoldError::NonCanonicalTraceColumns)
    );

    let mut changed_padding = trace.clone();
    changed_padding.rows[SHA512_DIRECT_TRACE_ACTIVE_ROWS].schedule_word[0] = 1;
    assert_eq!(
        TransparentSha512AirSoundnessScaffold::from_trace(&changed_padding),
        Err(TransparentSha512AirScaffoldError::Trace(
            Sha512AirTraceError::NonCanonicalPadding {
                row: SHA512_DIRECT_TRACE_ACTIVE_ROWS,
            }
        ))
    );
}

#[test]
fn fixed_sha512_air_witness_rejects_a_tampered_round_transition() {
    let mut witness = fixture();
    witness.rows[17].state_after[0] ^= 1;
    assert_eq!(
        witness.validate(),
        Err(Sha512AirWitnessError::RoundTransition)
    );
}

#[test]
fn fixed_sha512_air_witness_rejects_tampered_block_metadata_and_digest() {
    let mut changed_block = fixture();
    changed_block.blocks[0].bytes[0] ^= 1;
    assert_eq!(
        changed_block.validate(),
        Err(Sha512AirWitnessError::Schedule)
    );

    let mut changed_metadata = fixture();
    changed_metadata.rows[0].call_ordinal ^= 1;
    assert_eq!(
        changed_metadata.validate(),
        Err(Sha512AirWitnessError::Metadata)
    );

    let mut changed_digest = fixture();
    changed_digest.expected_digests[0][0] ^= 1;
    assert_eq!(
        changed_digest.validate(),
        Err(Sha512AirWitnessError::FinalDigest)
    );
}

#[test]
fn full_relation_trace_layout_uses_the_canonical_fixed_batch() {
    let witness = crate::relation::full::qualification_fixture();
    let public_inputs = crate::relation::full::public_inputs_reference(witness);
    let batch = crate::relation::full::full_relation_sha384_batch_witness(witness, public_inputs)
        .expect("fixed relation fixture builds its canonical SHA-384 batch");
    let air = Sha512AirWitness::from_batch(&batch)
        .expect("canonical SHA-384 batch builds a complete direct-AIR trace");
    let layout = air.layout();

    assert_eq!(layout.call_count, batch.plan().calls().len());
    assert_eq!(
        layout.compression_block_count,
        batch.plan().compression_block_count()
    );
    assert_eq!(layout.round_row_count, batch.plan().round_count());
    assert_eq!(
        layout.round_row_count,
        layout.compression_block_count * SHA512_ROUNDS
    );
    // The fixed batch includes the resource-schedule commitment.
    assert_eq!(layout.call_count, 420);
    air.validate()
        .expect("direct trace validates the canonical batch");
}
