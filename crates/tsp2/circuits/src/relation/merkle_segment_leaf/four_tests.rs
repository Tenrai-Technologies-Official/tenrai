use super::*;
use circuits::{ivalue::qm31_from_u32s, ops::guess};
use stwo::core::fields::qm31::QM31;

const INDICES: [u64; 4] = [0, 1, 1 << 63, u64::MAX];

fn tree(lane: usize) -> MerkleSegmentTree {
    if lane < 2 {
        MerkleSegmentTree::Note
    } else {
        MerkleSegmentTree::RecipientRecordLog
    }
}

fn leaf(lane: usize, salt: u8) -> [u8; SHA384_DIGEST_BYTES] {
    std::array::from_fn(|byte| {
        (lane as u8)
            .wrapping_mul(61)
            .wrapping_add(byte as u8)
            .wrapping_add(salt)
    })
}

fn siblings(lane: usize) -> [[u8; SHA384_DIGEST_BYTES]; 64] {
    std::array::from_fn(|level| leaf(lane, level as u8 + 1))
}

fn native_step(
    lane: usize,
    current: [u8; SHA384_DIGEST_BYTES],
    sibling: [u8; SHA384_DIGEST_BYTES],
    height: u8,
) -> [u8; SHA384_DIGEST_BYTES] {
    let (left, right) = if direction_from_leaf_index(INDICES[lane], height) {
        (sibling, current)
    } else {
        (current, sibling)
    };
    domain_hash_reference(
        tree(lane).branch_domain(),
        &[
            &tree(lane).branch_version().to_be_bytes(),
            &[height],
            &left,
            &right,
        ],
    )
}

fn finish<V: IValue>(mut context: Context<V>) -> FinalizedContext<V> {
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

fn one_level<V: IValue>(
    height: u8,
    salt: u8,
    bind_roots: bool,
    changed_root_lane: Option<usize>,
) -> FinalizedContext<V> {
    let mut context = Context::<V>::new(N_RESERVED);
    let indices = INDICES.map(|index| private_bytes(&mut context, &index.to_be_bytes()));
    let current: [Vec<Byte>; 4] =
        std::array::from_fn(|lane| private_bytes(&mut context, &leaf(lane, salt)));
    let links: [Vec<Byte>; 4] =
        std::array::from_fn(|lane| private_bytes(&mut context, &leaf(lane, 0x80)));
    let paths: [[[u8; SHA384_DIGEST_BYTES]; 64]; 4] = std::array::from_fn(siblings);
    let inputs = std::array::from_fn(|lane| MerkleChainInput {
        tree: tree(lane),
        leaf_index: &indices[lane],
        input_node: &current[lane],
        initial_link_commitment: &links[lane],
        siblings: &paths[lane],
    });
    let actual = constrain_merkle_step_four(&mut context, &inputs, &current, height);
    if bind_roots {
        for lane in 0..4 {
            let mut expected = native_step(
                lane,
                leaf(lane, salt),
                paths[lane][usize::from(height - 1)],
                height,
            );
            if changed_root_lane == Some(lane) {
                expected[lane] ^= 1;
            }
            let expected = constant_bytes(&mut context, &expected);
            require_equal_bytes(&mut context, &actual[lane], &expected);
        }
    }
    finish(context)
}

#[test]
fn four_membership_levels_match_native_tree_grammars_and_direction_edges() {
    for height in [1, 32, 64] {
        assert!(one_level::<QM31>(height, 19, true, None).is_circuit_valid());
    }
}

#[test]
fn four_membership_levels_reject_a_changed_root_in_every_lane() {
    for lane in 0..4 {
        assert!(!one_level::<QM31>(64, 19, true, Some(lane)).is_circuit_valid());
    }
}

#[test]
fn four_membership_topology_is_independent_of_witness_values() {
    let reference = one_level::<NoValue>(32, 0, false, None);
    for salt in [0, 19, 255] {
        let assignment = one_level::<QM31>(32, salt, false, None);
        assert!(assignment.is_circuit_valid());
        assert_eq!(reference.circuit(), assignment.circuit());
    }
}

#[test]
fn four_membership_levels_reject_a_nonboolean_source_bit() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let indices = INDICES.map(|index| private_bytes(&mut context, &index.to_be_bytes()));
    let mut current: [Vec<Byte>; 4] =
        std::array::from_fn(|lane| private_bytes(&mut context, &leaf(lane, 19)));
    current[2][0][0] = guess(&mut context, qm31_from_u32s(2, 0, 0, 0));
    let links: [Vec<Byte>; 4] =
        std::array::from_fn(|lane| private_bytes(&mut context, &leaf(lane, 0x80)));
    let paths: [[[u8; SHA384_DIGEST_BYTES]; 64]; 4] = std::array::from_fn(siblings);
    let inputs = std::array::from_fn(|lane| MerkleChainInput {
        tree: tree(lane),
        leaf_index: &indices[lane],
        input_node: &current[lane],
        initial_link_commitment: &links[lane],
        siblings: &paths[lane],
    });
    let _ = constrain_merkle_step_four(&mut context, &inputs, &current, 1);
    assert!(!finish(context).is_circuit_valid());
}

#[test]
#[ignore = "bounded integration: four complete 64-level paths in one generic context"]
fn four_complete_membership_paths_match_native_roots() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let indices = INDICES.map(|index| private_bytes(&mut context, &index.to_be_bytes()));
    let nodes: [Vec<Byte>; 4] =
        std::array::from_fn(|lane| private_bytes(&mut context, &leaf(lane, 19)));
    let links: [Vec<Byte>; 4] =
        std::array::from_fn(|lane| private_bytes(&mut context, &leaf(lane, 0x80)));
    let paths: [[[u8; SHA384_DIGEST_BYTES]; 64]; 4] = std::array::from_fn(siblings);
    let inputs = std::array::from_fn(|lane| MerkleChainInput {
        tree: tree(lane),
        leaf_index: &indices[lane],
        input_node: &nodes[lane],
        initial_link_commitment: &links[lane],
        siblings: &paths[lane],
    });
    let actual = constrain_merkle_chains_four_from_initial(&mut context, inputs);
    for lane in 0..4 {
        let mut expected = leaf(lane, 19);
        for height in 1..=64 {
            expected = native_step(lane, expected, paths[lane][usize::from(height - 1)], height);
        }
        let expected = constant_bytes(&mut context, &expected);
        require_equal_bytes(&mut context, &actual[lane].root, &expected);
        require_equal_bytes(
            &mut context,
            &actual[lane].initial_link_commitment,
            &links[lane],
        );
    }
    assert!(finish(context).is_circuit_valid());
}
