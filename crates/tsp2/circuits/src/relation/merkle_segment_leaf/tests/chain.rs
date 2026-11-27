use super::*;

pub(super) fn fixture() -> (MerkleSegmentWitness, MerkleSegmentPublicInputs) {
    let witness = MerkleSegmentWitness {
        leaf_index: 0xA5_5A_C3_3C_96_69_12_34,
        input_node: [0x11; SHA384_DIGEST_BYTES],
        siblings: std::array::from_fn(|level| {
            [0x31_u8.wrapping_add(u8::try_from(level).unwrap()); SHA384_DIGEST_BYTES]
        }),
        input_link_blinding: [0x77; LINK_BLINDING_BYTES],
        output_link_blinding: [0xB4; LINK_BLINDING_BYTES],
    };
    let segment_index = 2;
    let mut public = MerkleSegmentPublicInputs {
        tree: MerkleSegmentTree::Note,
        transfer_statement_digest: [0x42; SHA384_DIGEST_BYTES],
        segment_index,
        shared_opaque_k: [0x9A; SHA384_DIGEST_BYTES],
        input_link_commitment: [0; SHA384_DIGEST_BYTES],
        output_link_commitment: [0; SHA384_DIGEST_BYTES],
    };
    public.input_link_commitment = link_commitment_reference(
        public,
        segment_input_edge(segment_index).unwrap(),
        witness.leaf_index,
        witness.input_node,
        witness.input_link_blinding,
    );
    let output_node = segment_output_node_reference(witness, segment_index, public.tree).unwrap();
    public.output_link_commitment = link_commitment_reference(
        public,
        segment_output_edge(segment_index).unwrap(),
        witness.leaf_index,
        output_node,
        witness.output_link_blinding,
    );
    (witness, public)
}

pub(super) fn chain_fixture(
    tree: MerkleSegmentTree,
) -> (MerkleSegmentChain, [u8; SHA384_DIGEST_BYTES]) {
    let chain_witness = MerkleSegmentChainWitness {
        leaf_index: 0xA5_5A_C3_3C_96_69_12_34,
        input_node: [0x11; SHA384_DIGEST_BYTES],
        siblings: std::array::from_fn(|level| {
            [0x31_u8.wrapping_add(u8::try_from(level).unwrap()); SHA384_DIGEST_BYTES]
        }),
        edge_link_blindings: std::array::from_fn(|edge| {
            [0xA0_u8.wrapping_add(u8::try_from(edge).unwrap()); LINK_BLINDING_BYTES]
        }),
    };
    let binding = MerkleSegmentChainBinding {
        tree,
        transfer_statement_digest: [0x42; SHA384_DIGEST_BYTES],
        shared_opaque_k: [0x9A; SHA384_DIGEST_BYTES],
    };
    let chain = build_merkle_segment_chain(chain_witness, binding);
    let root = segment_output_node_reference(
        chain.witnesses[SEGMENT_COUNT_USIZE - 1],
        SEGMENT_COUNT - 1,
        tree,
    )
    .unwrap();
    (chain, root)
}

pub(super) fn terminal_anchor_fixture(
    tree: MerkleSegmentTree,
) -> (
    MerkleSegmentTerminalAnchorWitness,
    MerkleSegmentTerminalAnchorPublicInputs,
) {
    let (chain, root) = chain_fixture(tree);
    let last = SEGMENT_COUNT_USIZE - 1;
    (
        MerkleSegmentTerminalAnchorWitness {
            leaf_index: chain.witnesses[last].leaf_index,
            final_link_blinding: chain.witnesses[last].output_link_blinding,
        },
        MerkleSegmentTerminalAnchorPublicInputs {
            tree,
            transfer_statement_digest: chain.public_inputs[last].transfer_statement_digest,
            shared_opaque_k: chain.public_inputs[last].shared_opaque_k,
            root,
            final_link_commitment: chain.public_inputs[last].output_link_commitment,
        },
    )
}

/// Independent golden encoder for the fixed terminal-link byte grammar.
///
/// Do not call `domain_hash_preimage` here: this test needs a second construction of every length
/// header and offset so a shared framing bug cannot validate the public-prefix optimization against
/// itself.
pub(super) fn terminal_link_golden_preimage(
    public: MerkleSegmentTerminalAnchorPublicInputs,
    leaf_index: [u8; 8],
    blinding: [u8; LINK_BLINDING_BYTES],
) -> [u8; TERMINAL_LINK_PREIMAGE_BYTES] {
    let mut preimage = [0_u8; TERMINAL_LINK_PREIMAGE_BYTES];
    let version = MERKLE_SEGMENT_LINK_VERSION.to_be_bytes();

    // u16(domain length) || domain || u64(part count)
    preimage[0..2].copy_from_slice(&32_u16.to_be_bytes());
    preimage[2..34].copy_from_slice(b"TRAI_TSP2_MERKLE_SEGMENT_LINK_V1");
    preimage[34..42].copy_from_slice(&8_u64.to_be_bytes());

    // u64(length) || part, for the fixed eight parts in canonical order.
    preimage[42..50].copy_from_slice(&2_u64.to_be_bytes());
    preimage[50..52].copy_from_slice(&version);
    preimage[52..60].copy_from_slice(&1_u64.to_be_bytes());
    preimage[60] = public.tree.tag();
    preimage[61..69].copy_from_slice(&48_u64.to_be_bytes());
    preimage[69..117].copy_from_slice(&public.transfer_statement_digest);
    preimage[117..125].copy_from_slice(&48_u64.to_be_bytes());
    preimage[125..173].copy_from_slice(&public.shared_opaque_k);
    preimage[173..181].copy_from_slice(&1_u64.to_be_bytes());
    preimage[181] = 8;
    preimage[182..190].copy_from_slice(&8_u64.to_be_bytes());
    preimage[190..198].copy_from_slice(&leaf_index);
    preimage[198..206].copy_from_slice(&48_u64.to_be_bytes());
    preimage[206..254].copy_from_slice(&public.root);
    preimage[254..262].copy_from_slice(&32_u64.to_be_bytes());
    preimage[262..294].copy_from_slice(&blinding);
    preimage
}

pub(super) fn sha384_digest_of_golden_terminal_link(
    preimage: [u8; TERMINAL_LINK_PREIMAGE_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    Sha384::digest(preimage).into()
}

pub(super) fn golden_terminal_link_padded_blocks(
    preimage: [u8; TERMINAL_LINK_PREIMAGE_BYTES],
) -> [[u8; SHA512_BLOCK_BYTES]; TERMINAL_LINK_BLOCK_COUNT] {
    let padded = sha512_padded_message(&preimage);
    assert_eq!(
        padded.len(),
        TERMINAL_LINK_BLOCK_COUNT * SHA512_BLOCK_BYTES,
        "the independently encoded terminal link must have three canonical SHA-512 blocks"
    );
    padded
        .chunks_exact(SHA512_BLOCK_BYTES)
        .map(|block| {
            block
                .try_into()
                .expect("a canonical SHA-512 block has the fixed width")
        })
        .collect::<Vec<[u8; SHA512_BLOCK_BYTES]>>()
        .try_into()
        .expect("the independently encoded terminal link has exactly three blocks")
}

pub(super) fn decode_circuit_bytes(context: &FinalizedContext<QM31>, bytes: &[Byte]) -> Vec<u8> {
    bytes
        .iter()
        .map(|byte| {
            byte.iter().fold(0_u8, |value, bit| {
                let coordinates = context.get(*bit).to_m31_array();
                assert!(coordinates[1..].iter().all(|coordinate| coordinate.0 == 0));
                assert!(coordinates[0].0 <= 1);
                (value << 1) | u8::try_from(coordinates[0].0).unwrap()
            })
        })
        .collect()
}

/// Check the builder's step across the first segment boundary. The fixed root here is a two-level
/// reference root, not the full TSP-2 anchor; source binding, the other 62 levels, and proof
/// verification are outside this small assignment test.
fn direct_two_level_assignment_is_valid(
    tree: MerkleSegmentTree,
    change_sibling: bool,
    change_index: bool,
    change_root: bool,
) -> bool {
    const INDEX: u64 = 0x80;
    let input = [0x11; SHA384_DIGEST_BYTES];
    let mut siblings = [[0x31; SHA384_DIGEST_BYTES], [0x32; SHA384_DIGEST_BYTES]];
    let heights = [8_u8, 9_u8];
    let mut expected_root = input;
    for (&height, &sibling) in heights.iter().zip(siblings.iter()) {
        expected_root = if direction_from_leaf_index(INDEX, height) {
            branch_hash_reference(tree, height, sibling, expected_root)
        } else {
            branch_hash_reference(tree, height, expected_root, sibling)
        };
    }
    if change_sibling {
        siblings[0][0] ^= 1;
    }
    if change_root {
        expected_root[0] ^= 1;
    }
    let index = if change_index {
        INDEX ^ (1 << 8)
    } else {
        INDEX
    };

    let mut context = Context::<QM31>::new(0);
    let branch_version = constant_bytes(&mut context, &tree.branch_version().to_be_bytes());
    let index = private_bytes(&mut context, &index.to_be_bytes());
    let mut current = private_bytes(&mut context, &input);
    for (&height, sibling) in heights.iter().zip(siblings.iter()) {
        current = constrain_direct_merkle_step(
            &mut context,
            tree,
            &branch_version,
            &index,
            &current,
            sibling,
            height,
        );
    }
    let expected_root = constant_bytes(&mut context, &expected_root);
    require_equal_bytes(&mut context, &current, &expected_root);
    context.finalize(false).is_circuit_valid()
}

#[test]
fn direct_merkle_step_carries_nodes_across_segment_boundary() {
    for tree in [
        MerkleSegmentTree::Note,
        MerkleSegmentTree::RecipientRecordLog,
    ] {
        assert!(direct_two_level_assignment_is_valid(
            tree, false, false, false
        ));
        assert!(!direct_two_level_assignment_is_valid(
            tree, true, false, false
        ));
        assert!(!direct_two_level_assignment_is_valid(
            tree, false, true, false
        ));
        assert!(!direct_two_level_assignment_is_valid(
            tree, false, false, true
        ));
    }
}

/// Builds only existing branch/path constraints with `NoValue`; it never finalizes a proof,
/// preprocesses a trace, or calls a prover. The inclusive record is separate from the nested
/// per-level records, so consumers cannot accidentally sum parent and child costs.
fn report_direct_path_cost(tree: MerkleSegmentTree, levels: usize, scope: &str) {
    assert!((1..=64).contains(&levels));
    let (chain, _) = chain_fixture(tree);
    let first = chain.witnesses[0];
    let siblings: [[u8; SHA384_DIGEST_BYTES]; 64] = std::array::from_fn(|level| {
        chain.witnesses[level / SEGMENT_LEVELS].siblings[level % SEGMENT_LEVELS]
    });

    let mut context = Context::<NoValue>::new(0);
    let branch_version = constant_bytes(&mut context, &tree.branch_version().to_be_bytes());
    let leaf_index = private_bytes(&mut context, &first.leaf_index.to_be_bytes());
    let mut current = private_bytes(&mut context, &first.input_node);
    let before = GateCounts::capture(&context);
    for (offset, sibling) in siblings.iter().take(levels).enumerate() {
        current = constrain_direct_merkle_step(
            &mut context,
            tree,
            &branch_version,
            &leaf_index,
            &current,
            sibling,
            u8::try_from(offset + 1).expect("the fixed TSP-2 depth fits in u8"),
        );
    }
    assert_eq!(current.len(), SHA384_DIGEST_BYTES);
    report_inclusive_total(scope, before, &context);
    let finalized = context.finalize(false);
    report_padding(scope, &finalized);
}

/// Measures the existing public-link source-path form separately from the
/// direct in-context path.  Its 16 link hashes are real role-binding work,
/// not an inherent cost of the 64 Merkle levels.
fn report_public_link_path_cost(tree: MerkleSegmentTree, scope: &str) {
    let (chain, _) = chain_fixture(tree);
    let first = chain.witnesses[0];
    let witness = MerkleSegmentChainWitness {
        leaf_index: first.leaf_index,
        input_node: first.input_node,
        siblings: std::array::from_fn(|level| {
            chain.witnesses[level / SEGMENT_LEVELS].siblings[level % SEGMENT_LEVELS]
        }),
        edge_link_blindings: std::array::from_fn(|edge| {
            if edge == SEGMENT_COUNT_USIZE {
                chain.witnesses[SEGMENT_COUNT_USIZE - 1].output_link_blinding
            } else {
                chain.witnesses[edge].input_link_blinding
            }
        }),
    };
    let public = chain.public_inputs[0];
    let mut context = Context::<NoValue>::new(0);
    let statement = constant_bytes(&mut context, &public.transfer_statement_digest);
    let shared_opaque_k = constant_bytes(&mut context, &public.shared_opaque_k);
    let edge_link_commitments: [[Byte; SHA384_DIGEST_BYTES]; SEGMENT_EDGE_COUNT] =
        std::array::from_fn(|edge| {
            let commitment = if edge == SEGMENT_COUNT_USIZE {
                chain.public_inputs[SEGMENT_COUNT_USIZE - 1].output_link_commitment
            } else {
                chain.public_inputs[edge].input_link_commitment
            };
            constant_bytes(&mut context, &commitment)
                .try_into()
                .expect("a fixed edge commitment has SHA-384 width")
        });
    let before = GateCounts::capture(&context);
    constrain_merkle_segment_chain_from_public_links_into(
        &mut context,
        tree,
        &statement,
        &shared_opaque_k,
        &edge_link_commitments,
        witness,
    );
    report_inclusive_total(scope, before, &context);
    let finalized = context.finalize(false);
    report_padding(scope, &finalized);
}

#[test]
#[ignore = "manual gate-cost diagnosis only; builds existing paths but never preprocesses or proves"]
fn gate_cost_model_reports_one_eight_and_sixty_four_level_membership_paths() {
    assert!(
        crate::cost_trace::enabled(),
        "set TSP2_TEST_GATE_COST_MODEL=1 for the deliberate diagnostic run"
    );
    std::thread::Builder::new()
        .name("tsp2-merkle-gate-cost-model".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            // The same note-tree grammar makes the 1/8/64 comparison
            // linear and exposes the independent power-of-two padding
            // boundary. The public-link variant is the existing fixed
            // source-role membership form that accounts for its own link
            // binding separately.
            report_direct_path_cost(MerkleSegmentTree::Note, 1, "merkle/note/direct-1");
            report_direct_path_cost(MerkleSegmentTree::Note, 8, "merkle/note/direct-8");
            report_direct_path_cost(MerkleSegmentTree::Note, 64, "merkle/note/direct-64");
            report_public_link_path_cost(
                MerkleSegmentTree::Note,
                "merkle/note/public-links-64-inclusive",
            );
        })
        .expect("spawn explicit diagnostic worker")
        .join()
        .expect("gate-cost diagnostic worker must not panic");
}

/// Isolated anatomy run for one existing note-tree branch. SHA-512's internal schedule, rounds, and
/// feed-forward phases emit their own read-only records when the gate-cost environment switch is
/// set.
#[test]
#[ignore = "manual gate-cost diagnosis only; builds one existing branch but never preprocesses or proves"]
fn gate_cost_model_reports_one_note_level_sha384_anatomy() {
    assert!(
        crate::cost_trace::enabled(),
        "set TSP2_TEST_GATE_COST_MODEL=1 for the deliberate diagnostic run"
    );
    std::thread::Builder::new()
        .name("tsp2-sha384-gate-anatomy".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| report_direct_path_cost(MerkleSegmentTree::Note, 1, "merkle/note/direct-1"))
        .expect("spawn explicit diagnostic worker")
        .join()
        .expect("gate-cost diagnostic worker must not panic");
}

#[test]
#[ignore = "manual gate-cost diagnosis only; builds the existing 64-level path but never preprocesses or proves"]
fn gate_cost_model_reports_sixty_four_note_levels() {
    assert!(
        crate::cost_trace::enabled(),
        "set TSP2_TEST_GATE_COST_MODEL=1 for the deliberate diagnostic run"
    );
    std::thread::Builder::new()
        .name("tsp2-note-64-gate-cost-model".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(|| report_direct_path_cost(MerkleSegmentTree::Note, 64, "merkle/note/direct-64"))
        .expect("spawn explicit diagnostic worker")
        .join()
        .expect("gate-cost diagnostic worker must not panic");
}

/// Exercise the actual single-context path and its TSP-2 anchor.
fn direct_chain_with_anchor_is_valid(
    tree: MerkleSegmentTree,
    sibling_to_change: Option<usize>,
    change_anchor: bool,
    change_index: bool,
) -> bool {
    use crate::{
        relation::anchor::{AnchorWitness, state_extension_root_reference},
        relation::full::constrain_anchor_from_roots,
    };

    let (chain, expected_root) = chain_fixture(tree);
    let initial = chain.witnesses[0];
    let binding = chain.public_inputs[0];
    let mut siblings: [[u8; SHA384_DIGEST_BYTES]; 64] = std::array::from_fn(|level| {
        chain.witnesses[level / SEGMENT_LEVELS].siblings[level % SEGMENT_LEVELS]
    });
    if let Some(level) = sibling_to_change {
        siblings[level][0] ^= 1;
    }
    let continuation_blindings: MerkleSegmentContinuationBlindings =
        std::array::from_fn(|segment| chain.witnesses[segment].output_link_blinding);
    let mut anchor = AnchorWitness::zero();
    match tree {
        MerkleSegmentTree::Note => anchor.note_tree_cursor = u128::from(initial.leaf_index) + 1,
        MerkleSegmentTree::RecipientRecordLog => {
            anchor.recipient_record_log_cursor = u128::from(initial.leaf_index) + 1
        }
    }
    let other_root = [0x5d; SHA384_DIGEST_BYTES];
    let (note_root, recipient_root) = match tree {
        MerkleSegmentTree::Note => (expected_root, other_root),
        MerkleSegmentTree::RecipientRecordLog => (other_root, expected_root),
    };
    let mut expected_anchor = state_extension_root_reference(note_root, recipient_root, &anchor);
    if change_anchor {
        expected_anchor[0] ^= 1;
    }

    let mut context = Context::<QM31>::new(0);
    let statement = constant_bytes(&mut context, &binding.transfer_statement_digest);
    let shared_k = constant_bytes(&mut context, &binding.shared_opaque_k);
    let index = if change_index {
        initial.leaf_index ^ (1_u64 << 63)
    } else {
        initial.leaf_index
    };
    let index = private_bytes(&mut context, &index.to_be_bytes());
    let input = private_bytes(&mut context, &initial.input_node);
    let initial_link = constant_bytes(&mut context, &binding.input_link_commitment);
    let path = constrain_merkle_segment_chain_from_initial(
        &mut context,
        tree,
        &statement,
        &shared_k,
        &index,
        &input,
        &initial_link,
        &siblings,
        &continuation_blindings,
    );
    let expected_root = constant_bytes(&mut context, &expected_root);
    require_equal_bytes(&mut context, &path.root, &expected_root);
    let other_root = constant_bytes(&mut context, &other_root);
    let expected_anchor = constant_bytes(&mut context, &expected_anchor);
    let index_slices = [&index[..]];
    let no_indices: [&[Byte]; 0] = [];
    let (note_root, note_indices, recipient_root, recipient_indices): (
        &[Byte],
        &[&[Byte]],
        &[Byte],
        &[&[Byte]],
    ) = match tree {
        MerkleSegmentTree::Note => (&path.root, &index_slices, &other_root, &no_indices),
        MerkleSegmentTree::RecipientRecordLog => {
            (&other_root, &no_indices, &path.root, &index_slices)
        }
    };
    constrain_anchor_from_roots(
        &mut context,
        anchor,
        note_root,
        note_indices,
        recipient_root,
        recipient_indices,
        &expected_anchor,
    );
    context.finalize(false).is_circuit_valid()
}

#[test]
#[ignore = "qualification-only: constructs the full 64-level note path and TSP-2 anchor constraints"]
fn direct_full_note_path_binds_anchor() {
    assert!(direct_chain_with_anchor_is_valid(
        MerkleSegmentTree::Note,
        None,
        false,
        false,
    ));
}

#[test]
#[ignore = "qualification-only: constructs the full 64-level note path and TSP-2 anchor constraints"]
fn direct_full_note_path_rejects_modified_last_sibling() {
    assert!(!direct_chain_with_anchor_is_valid(
        MerkleSegmentTree::Note,
        Some(63),
        false,
        false,
    ));
}

#[test]
#[ignore = "qualification-only: constructs full 64-level generic paths and TSP-2 anchor constraints"]
fn direct_chain_binds_valid_root_and_rejects_path_and_anchor_changes() {
    for tree in [
        MerkleSegmentTree::Note,
        MerkleSegmentTree::RecipientRecordLog,
    ] {
        assert!(direct_chain_with_anchor_is_valid(tree, None, false, false));
        assert!(!direct_chain_with_anchor_is_valid(
            tree,
            Some(0),
            false,
            false
        ));
        assert!(!direct_chain_with_anchor_is_valid(
            tree,
            Some(63),
            false,
            false
        ));
        assert!(!direct_chain_with_anchor_is_valid(tree, None, true, false));
        assert!(!direct_chain_with_anchor_is_valid(tree, None, false, true));
    }
}
