use super::*;

const DOMAIN_A: &[u8] = b"TRAI_TSP2_BATCH_A";
const DOMAIN_B: &[u8] = b"TRAI_TSP2_BATCH_B";

fn plan() -> Sha384BatchPlan {
    Sha384BatchPlan::new([
        (
            Sha384BatchCallKind::SourceOpening { source: 0 },
            DOMAIN_A,
            vec![2, 48],
        ),
        (
            Sha384BatchCallKind::SourceBranch {
                source: 0,
                height: 1,
            },
            DOMAIN_B,
            vec![2, 1, 48, 48],
        ),
    ])
    .expect("fixed test plan is canonical")
}

#[test]
fn canonical_plan_has_contiguous_unique_round_rows() {
    let plan = plan();
    assert_eq!(plan.calls().len(), 2);
    assert!(plan.round_count() > 0);
    assert_eq!(
        plan.round_count(),
        plan.compression_block_count() * SHA512_ROUNDS
    );
    for (row, planned) in plan.round_rows().iter().enumerate() {
        assert_eq!(planned.row, row);
        assert!(usize::from(planned.round) < SHA512_ROUNDS);
    }
    plan.validate().unwrap();
}

#[test]
fn host_witness_differentially_matches_the_existing_sha384_reference() {
    let witness = Sha384BatchWitness::from_parts(
        plan(),
        vec![
            vec![vec![0x01; 2], vec![0x02; 48]],
            vec![vec![0x03; 2], vec![0x04], vec![0x05; 48], vec![0x06; 48]],
        ],
    )
    .unwrap();
    witness.validate().unwrap();
    let blocks = witness.private_blocks().unwrap();
    assert_eq!(blocks.len(), witness.plan().compression_block_count());
    assert_eq!(blocks[0].call_ordinal, 0);
    assert_eq!(blocks[0].compression_block, 0);
    let trace = witness.private_trace().unwrap();
    assert_eq!(trace.rounds().len(), witness.plan().round_count());
    assert_eq!(
        trace.final_chaining_states().len(),
        witness.plan().calls().len()
    );
}

#[test]
fn tampered_private_digest_or_part_is_rejected_by_the_host_seam() {
    let mut witness = Sha384BatchWitness::from_parts(
        plan(),
        vec![
            vec![vec![0x01; 2], vec![0x02; 48]],
            vec![vec![0x03; 2], vec![0x04], vec![0x05; 48], vec![0x06; 48]],
        ],
    )
    .unwrap();
    witness.calls[0].digest[0] ^= 1;
    assert_eq!(
        witness.validate(),
        Err(Sha384BatchError::DigestMismatch { ordinal: 0 })
    );

    let mut witness = Sha384BatchWitness::from_parts(
        plan(),
        vec![
            vec![vec![0x01; 2], vec![0x02; 48]],
            vec![vec![0x03; 2], vec![0x04], vec![0x05; 48], vec![0x06; 48]],
        ],
    )
    .unwrap();
    witness.calls[1].parts[3][0] ^= 1;
    assert_eq!(
        witness.validate(),
        Err(Sha384BatchError::DigestMismatch { ordinal: 1 })
    );
}
