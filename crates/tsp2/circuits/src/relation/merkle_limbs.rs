use std::cell::Cell;

use circuits::{
    context::{Context, Var},
    eval,
    ivalue::IValue,
    ops::{add, eq},
};
use stwo::core::fields::qm31::QM31;

use crate::{
    hash::sha384::{
        Bit, Byte, SHA384_DIGEST_BYTES, digest_bytes_of_limbs, digest_limbs_of_bytes,
        domain_hash_preimage, require_boolean_bytes, sha384_of_padded_limbs, sha512_padded_message,
        u64_be_direction_bit,
        word_ops::{private_limb, require_u16},
    },
    relation::merkle_segment_leaf::MerkleSegmentTree,
};

const DIGEST_LIMBS: usize = 24;

/// Merkle hash gadgets with the same input encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MerkleGadget {
    Bits,
    Limbs,
}

thread_local! {
    static MERKLE_GADGET: Cell<MerkleGadget> = const { Cell::new(MerkleGadget::Bits) };
}

pub(crate) fn merkle_gadget() -> MerkleGadget {
    MERKLE_GADGET.with(Cell::get)
}

/// Builds a relation with the given gadget, which stays the bit gadget otherwise.
pub(crate) fn with_merkle_gadget<R>(gadget: MerkleGadget, build: impl FnOnce() -> R) -> R {
    let previous = MERKLE_GADGET.with(|cell| cell.replace(gadget));
    let result = build();
    MERKLE_GADGET.with(|cell| cell.set(previous));
    result
}

/// The padded branch message with zero bytes in place of both children.
struct BranchLayout {
    constants: Vec<u32>,
    left: usize,
    right: usize,
}

impl BranchLayout {
    fn new(tree: MerkleSegmentTree, height: u8) -> Self {
        let version = tree.branch_version().to_be_bytes();
        let zero = [0_u8; SHA384_DIGEST_BYTES];
        let parts: [&[u8]; 4] = [&version, &[height], &zero, &zero];
        let preimage = domain_hash_preimage(tree.branch_domain(), &parts);
        let right = preimage.len() - SHA384_DIGEST_BYTES;
        let left = right - 8 - SHA384_DIGEST_BYTES;
        let padded = sha512_padded_message(&preimage);
        let constants = padded
            .chunks_exact(2)
            .map(|pair| (u32::from(pair[0]) << 8) | u32::from(pair[1]))
            .collect();
        Self {
            constants,
            left,
            right,
        }
    }
}

fn limb_value<Value: IValue>(context: &Context<Value>, limb: Var) -> u32 {
    context.get(limb).m31_to_u32().unpack_u32() & 0xffff
}

/// A private value below 256. The range check of its multiple by 256 removes
/// the upper byte, so that it cannot run into a neighbouring constant byte.
pub(crate) fn private_byte<Value: IValue>(context: &mut Context<Value>, value: u32) -> Var {
    let byte = private_limb(context, Value::from_qm31(QM31::from(value)));
    let shifted = eval!(context, (byte) * (256));
    require_u16(context, shifted);
    byte
}

/// The bytes of a digest as limbs of a message in which it starts on an odd byte:
/// `d0`, `d1 d2`, `d3 d4`, ..., `d47 00`.
fn shifted_digest<Value: IValue>(
    context: &mut Context<Value>,
    digest: &[Var; DIGEST_LIMBS],
) -> Vec<Var> {
    let mut shifted = Vec::with_capacity(DIGEST_LIMBS + 1);
    let mut previous = None;
    for &limb in digest {
        let value = limb_value(context, limb);
        let high = private_byte(context, value >> 8);
        let low = private_byte(context, value & 0xff);
        let rebuilt = eval!(context, ((high) * (256)) + (low));
        eq(context, rebuilt, limb);
        shifted.push(match previous {
            Some(byte) => eval!(context, ((byte) * (256)) + (high)),
            None => high,
        });
        previous = Some(low);
    }
    let last = previous.expect("a digest has limbs");
    shifted.push(eval!(context, (last) * (256)));
    shifted
}

/// The sibling in the same form. It only enters this one message, so its inner
/// limbs need no bytes: the hash reads them as message limbs.
fn shifted_sibling<Value: IValue>(
    context: &mut Context<Value>,
    sibling: &[u8; SHA384_DIGEST_BYTES],
) -> Vec<Var> {
    let mut shifted = Vec::with_capacity(DIGEST_LIMBS + 1);
    shifted.push(private_byte(context, u32::from(sibling[0])));
    for pair in sibling[1..SHA384_DIGEST_BYTES - 1].chunks_exact(2) {
        let value = (u32::from(pair[0]) << 8) | u32::from(pair[1]);
        shifted.push(private_limb(context, Value::from_qm31(QM31::from(value))));
    }
    let last = private_byte(context, u32::from(sibling[SHA384_DIGEST_BYTES - 1]));
    shifted.push(eval!(context, (last) * (256)));
    shifted
}

fn aligned_sibling<Value: IValue>(
    context: &mut Context<Value>,
    sibling: &[u8; SHA384_DIGEST_BYTES],
) -> Vec<Var> {
    sibling
        .chunks_exact(2)
        .map(|pair| {
            let value = (u32::from(pair[0]) << 8) | u32::from(pair[1]);
            private_limb(context, Value::from_qm31(QM31::from(value)))
        })
        .collect()
}

/// One branch: the same message bytes as the bit gadget, with the two children
/// placed by a single product per limb.
pub(crate) fn constrain_limb_merkle_step<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    direction: Bit,
    current: &[Var; DIGEST_LIMBS],
    sibling: &[u8; SHA384_DIGEST_BYTES],
    height: u8,
) -> [Var; DIGEST_LIMBS] {
    let layout = BranchLayout::new(tree, height);
    let (current, sibling) = if layout.left % 2 == 1 {
        (
            shifted_digest(context, current),
            shifted_sibling(context, sibling),
        )
    } else {
        (current.to_vec(), aligned_sibling(context, sibling))
    };
    let mut message: Vec<Var> = layout
        .constants
        .iter()
        .map(|&value| context.constant(QM31::from(value)))
        .collect();
    for (index, (&own, &other)) in current.iter().zip(&sibling).enumerate() {
        let difference = eval!(context, (other) - (own));
        let swap = eval!(context, (direction) * (difference));
        let left = eval!(context, (own) + (swap));
        let right = eval!(context, (other) - (swap));
        let left_limb = layout.left / 2 + index;
        let right_limb = layout.right / 2 + index;
        message[left_limb] = add(context, message[left_limb], left);
        message[right_limb] = add(context, message[right_limb], right);
    }
    sha384_of_padded_limbs(context, &message)
}

/// A complete 64-level path; the leaf index bits stay the caller's handles.
pub(crate) fn constrain_limb_merkle_path<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    leaf_index: &[Byte],
    input_node: &[Byte],
    siblings: &[[u8; SHA384_DIGEST_BYTES]; 64],
) -> Vec<Byte> {
    require_boolean_bytes(context, leaf_index);
    require_boolean_bytes(context, input_node);
    let mut current = digest_limbs_of_bytes(context, input_node);
    for height in 1..=64 {
        let direction = u64_be_direction_bit(leaf_index, height);
        let sibling = &siblings[usize::from(height - 1)];
        current = constrain_limb_merkle_step(context, tree, direction, &current, sibling, height);
    }
    digest_bytes_of_limbs(context, &current)
}
