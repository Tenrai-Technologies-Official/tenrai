use circuit_common::N_RESERVED;
use circuits::{
    context::{Context, FinalizedContext},
    ivalue::IValue,
};
use stwo::core::fields::qm31::QM31;

use crate::{
    hash::sha384::{
        Byte, SHA384_DIGEST_BYTES, constant_bytes, domain_hash_reference, private_bytes,
    },
    relation::merkle_limbs::{
        MerkleGadget, constrain_limb_merkle_path, private_byte, with_merkle_gadget,
    },
    relation::merkle_segment_leaf::{
        MerkleChainInput, MerkleSegmentTree, constrain_merkle_chains_four_from_initial,
    },
};

const INDICES: [u64; 4] = [0, 0x8000_0000_0000_0001, 0x1234_5678_9abc_def0, u64::MAX];

fn tree(lane: usize) -> MerkleSegmentTree {
    if lane < 2 {
        MerkleSegmentTree::Note
    } else {
        MerkleSegmentTree::RecipientRecordLog
    }
}

fn digest(lane: usize, salt: u8) -> [u8; SHA384_DIGEST_BYTES] {
    std::array::from_fn(|byte| {
        (lane as u8)
            .wrapping_mul(61)
            .wrapping_add(byte as u8)
            .wrapping_add(salt)
    })
}

fn siblings(lane: usize) -> [[u8; SHA384_DIGEST_BYTES]; 64] {
    std::array::from_fn(|level| digest(lane, level as u8 + 1))
}

fn native_root(lane: usize) -> [u8; SHA384_DIGEST_BYTES] {
    let path = siblings(lane);
    let mut current = digest(lane, 19);
    for height in 1_u8..=64 {
        let sibling = path[usize::from(height - 1)];
        let (left, right) = if (INDICES[lane] >> (height - 1)) & 1 == 1 {
            (sibling, current)
        } else {
            (current, sibling)
        };
        let version = tree(lane).branch_version().to_be_bytes();
        current = domain_hash_reference(
            tree(lane).branch_domain(),
            &[&version, &[height], &left, &right],
        );
    }
    current
}

fn finish<Value: IValue>(mut context: Context<Value>) -> FinalizedContext<Value> {
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

fn path_context(lane: usize) -> (Context<QM31>, Vec<Byte>) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let index = private_bytes(&mut context, &INDICES[lane].to_be_bytes());
    let node = private_bytes(&mut context, &digest(lane, 19));
    let root = constrain_limb_merkle_path(&mut context, tree(lane), &index, &node, &siblings(lane));
    (context, root)
}

#[test]
fn limb_paths_reach_the_native_root_on_both_trees() {
    for lane in 0..4 {
        let (mut context, root) = path_context(lane);
        let expected = constant_bytes(&mut context, &native_root(lane));
        for (left, right) in root.iter().flatten().zip(expected.iter().flatten()) {
            circuits::ops::eq(&mut context, *left, *right);
        }
        assert!(finish(context).is_circuit_valid(), "lane {lane}");
    }
}

#[test]
fn limb_paths_do_not_reach_another_root() {
    let lane = 2;
    let (mut context, root) = path_context(lane);
    let mut other = native_root(lane);
    other[17] ^= 4;
    let expected = constant_bytes(&mut context, &other);
    for (left, right) in root.iter().flatten().zip(expected.iter().flatten()) {
        circuits::ops::eq(&mut context, *left, *right);
    }
    assert!(!finish(context).is_circuit_valid());
}

#[test]
fn the_chain_entry_gives_the_same_roots_with_both_gadgets() {
    let build = |gadget: MerkleGadget| {
        with_merkle_gadget(gadget, || {
            let mut context = Context::<QM31>::new(N_RESERVED);
            let indices = INDICES.map(|index| private_bytes(&mut context, &index.to_be_bytes()));
            let nodes: [Vec<Byte>; 4] =
                std::array::from_fn(|lane| private_bytes(&mut context, &digest(lane, 19)));
            let links: [Vec<Byte>; 4] =
                std::array::from_fn(|lane| private_bytes(&mut context, &digest(lane, 0x80)));
            let paths: [[[u8; SHA384_DIGEST_BYTES]; 64]; 4] = std::array::from_fn(siblings);
            let inputs = std::array::from_fn(|lane| MerkleChainInput {
                tree: tree(lane),
                leaf_index: &indices[lane],
                input_node: &nodes[lane],
                initial_link_commitment: &links[lane],
                siblings: &paths[lane],
            });
            let chains = constrain_merkle_chains_four_from_initial(&mut context, inputs);
            let roots: Vec<Vec<u8>> = chains
                .iter()
                .map(|chain| {
                    chain
                        .root
                        .iter()
                        .map(|byte| {
                            byte.iter().fold(0_u8, |acc, bit| {
                                (acc << 1) | (context.get(*bit).to_m31_array()[0].0 & 1) as u8
                            })
                        })
                        .collect()
                })
                .collect();
            let gates =
                context.circuit.add.len() + context.circuit.sub.len() + context.circuit.mul.len();
            assert!(finish(context).is_circuit_valid());
            (roots, gates)
        })
    };
    let (bits, bit_gates) = build(MerkleGadget::Bits);
    let (limbs, limb_gates) = build(MerkleGadget::Limbs);
    assert_eq!(bits, limbs);
    for lane in 0..4 {
        assert_eq!(limbs[lane], native_root(lane));
    }
    println!("bit gadget {bit_gates} gates, limb gadget {limb_gates} gates");
    assert!(limb_gates < bit_gates);
}

#[test]
fn a_boundary_byte_cannot_run_into_the_constant_byte_next_to_it() {
    for (value, valid) in [
        (0, true),
        (255, true),
        (256, false),
        (65_535, false),
        (70_000, false),
    ] {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let _ = private_byte(&mut context, value);
        assert_eq!(finish(context).is_circuit_valid(), valid, "value {value}");
    }
}
