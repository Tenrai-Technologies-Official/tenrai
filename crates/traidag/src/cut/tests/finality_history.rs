use super::*;

fn head(value: u8) -> FinalizedHead {
    FinalizedHead::test_head(
        Hash384([1; 48]),
        1,
        u64::from(value),
        Hash384([value; 48]),
        Hash384([value.wrapping_add(1); 48]),
        Hash384([value.wrapping_add(2); 48]),
        Hash384([value.wrapping_add(3); 48]),
    )
}

fn perfect_root(mut level: Vec<Hash384>) -> Hash384 {
    let mut height = 0usize;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(finality_history_node((height + 1) as u8, pair[0], pair[1]));
        }
        level = next;
        height += 1;
    }
    level[0]
}

fn proof_for(heads: &[FinalizedHead], leaf_index: u64) -> FinalityHistoryProof {
    let leaf_count = u64::try_from(heads.len()).expect("test leaf count");
    let layout = proof_layout(leaf_index, leaf_count).expect("test proof layout");
    let hashes: Vec<_> = heads.iter().copied().map(finality_history_leaf).collect();
    let width = 1_usize << usize::from(layout.peak_height);
    let offset = usize::try_from(layout.peak_offset).expect("test peak offset");
    let mut level = hashes[offset..offset + width].to_vec();
    let mut local_index =
        usize::try_from(leaf_index - layout.peak_offset).expect("test local leaf index");
    let mut siblings = Vec::with_capacity(usize::from(layout.peak_height));
    while level.len() > 1 {
        siblings.push(level[local_index ^ 1]);
        let mut next = Vec::with_capacity(level.len() / 2);
        let height = siblings.len() as u8;
        for pair in level.as_chunks::<2>().0 {
            next.push(finality_history_node(height, pair[0], pair[1]));
        }
        local_index >>= 1;
        level = next;
    }

    let mut peaks = Vec::with_capacity(leaf_count.count_ones() as usize);
    let mut peak_offset = 0usize;
    for height in (0..MAX_FINALITY_HISTORY_PEAKS).rev() {
        if bit_is_set(leaf_count, height) {
            let width = 1_usize << height;
            peaks.push(perfect_root(
                hashes[peak_offset..peak_offset + width].to_vec(),
            ));
            peak_offset += width;
        }
    }
    FinalityHistoryProof::from_parts(leaf_index, leaf_count, siblings, peaks).expect("test proof")
}

#[test]
fn append_root_and_membership_proof_agree() {
    let heads: Vec<_> = (1..=7).map(head).collect();
    let mut history = FinalityHistoryAccumulator::new();
    for head in heads.iter().copied() {
        history.append(head).unwrap();
    }

    let proof = proof_for(&heads, 5);
    assert_eq!(proof.leaf_count(), history.leaf_count());
    assert!(proof.verify(heads[5], history.root()).is_ok());
}

#[test]
fn proof_binds_head_index_root_and_siblings() {
    let heads: Vec<_> = (1..=8).map(head).collect();
    let mut history = FinalityHistoryAccumulator::new();
    for head in heads.iter().copied() {
        history.append(head).unwrap();
    }
    let proof = proof_for(&heads, 2);
    let root = history.root();

    assert_eq!(proof.verify(heads[2], root), Ok(()));
    assert_eq!(
        proof.verify(heads[3], root),
        Err(FinalityHistoryProofError::ProofMismatch)
    );
    assert_eq!(
        proof.verify(heads[2], Hash384([9; 48])),
        Err(FinalityHistoryProofError::ProofMismatch)
    );

    let changed_index = FinalityHistoryProof::from_parts(
        3,
        proof.leaf_count,
        proof.siblings.clone(),
        proof.peaks.clone(),
    )
    .unwrap();
    assert_eq!(
        changed_index.verify(heads[2], root),
        Err(FinalityHistoryProofError::ProofMismatch)
    );

    let mut changed_siblings = proof.siblings.clone();
    changed_siblings[0].0[0] ^= 1;
    let changed_sibling = FinalityHistoryProof::from_parts(
        proof.leaf_index,
        proof.leaf_count,
        changed_siblings,
        proof.peaks.clone(),
    )
    .unwrap();
    assert_eq!(
        changed_sibling.verify(heads[2], root),
        Err(FinalityHistoryProofError::ProofMismatch)
    );
}

#[test]
fn encodings_are_exact_and_round_trip() {
    let heads: Vec<_> = (1..=5).map(head).collect();
    let mut history = FinalityHistoryAccumulator::new();
    for head in heads.iter().copied() {
        history.append(head).unwrap();
    }
    let accumulator = history.encode();
    assert_eq!(
        FinalityHistoryAccumulator::decode(&accumulator),
        Ok(history.clone())
    );
    assert_eq!(
        FinalityHistoryAccumulator::from_peaks(history.leaf_count(), &history.peaks()),
        Ok(history.clone())
    );

    let mut malformed_accumulator = accumulator.clone();
    malformed_accumulator.push(0);
    assert_eq!(
        FinalityHistoryAccumulator::decode(&malformed_accumulator),
        Err(FinalityHistoryError::InvalidAccumulatorEncoding)
    );

    let proof = proof_for(&heads, 4);
    let encoded_proof = proof.encode();
    assert_eq!(
        FinalityHistoryProof::decode(&encoded_proof),
        Ok(proof.clone())
    );

    let mut malformed_proof = encoded_proof;
    malformed_proof.push(0);
    assert_eq!(
        FinalityHistoryProof::decode(&malformed_proof),
        Err(FinalityHistoryProofError::InvalidProofEncoding)
    );
}

#[test]
fn proof_shapes_never_exceed_the_fixed_bounds() {
    let layout = proof_layout(u64::MAX - 1, u64::MAX).unwrap();
    assert!(usize::from(layout.peak_height) <= MAX_FINALITY_HISTORY_PROOF_DEPTH);
    const { assert!(u64::MAX.count_ones() as usize <= MAX_FINALITY_HISTORY_PEAKS) };
    const { assert!(MAX_FINALITY_HISTORY_PROOF_BYTES < 7_000) };
}
