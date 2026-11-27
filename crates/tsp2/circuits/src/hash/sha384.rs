//! SHA-384 constraints over boolean arithmetic; the backend has no such gadget.

use circuit_common::N_RESERVED;
use circuits::{
    context::{Context, FinalizedContext, Var},
    eval,
    ivalue::IValue,
    ops::{Guess, eq, from_partial_evals},
    wrappers::{M31Wrapper, U16Wrapper},
};
use sha2::{Digest, Sha384};
use stwo::core::{fields::m31::M31, fields::qm31::QM31};

mod four;
pub(crate) use four::constrained_sha384_four_from_canonical_preimages;
pub(crate) use four::{digest_bytes_of_limbs, digest_limbs_of_bytes, sha384_of_padded_limbs};

pub(crate) mod word_ops;

#[cfg(test)]
use crate::cost_trace::{
    GateCounts, Reporter as GateCostReporter, Sha512Operation, begin_sha512_operation_tally,
    enabled as gate_cost_model_enabled, finish_sha512_operation_tally,
    next_sha512_compression_ordinal, record_sha512_operation,
};

mod merkle;
pub(crate) use merkle::*;
mod compress;
use compress::*;
mod carry;
pub(crate) use carry::*;

/// SHA-512's fixed compression-block width.
pub(crate) const SHA512_BLOCK_BYTES: usize = 128;
pub(crate) const SHA384_DIGEST_BYTES: usize = 48;
const SHA384_WORD_BITS: usize = 64;
const SHA384_ROUNDS: usize = 80;

const SHA512_WORD_LIMBS: usize = 4;
const SHA512_LIMB_BITS: usize = SHA384_WORD_BITS / SHA512_WORD_LIMBS;
const _: () = assert!(7 * ((1_u32 << SHA512_LIMB_BITS) - 1) + 6 < stwo::core::fields::m31::P);
pub(crate) const NOTE_TREE_LEVELS: u8 = 64;
pub(crate) const NOTE_TREE_MEMBERSHIP_LEVELS: usize = NOTE_TREE_LEVELS as usize;
const NOTE_LEAF_VERSION: u16 = 2;
const NOTE_LEAF_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_LEAF_V4_LINEAGE_V1";
const NOTE_LEAF_PREIMAGE_BYTES: usize = 242;
const NOTE_BRANCH_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_BRANCH_V4_LINEAGE_V1";
const NOTE_BRANCH_PREIMAGE_BYTES: usize = 181;

pub(crate) const SHA384_INITIAL_STATE: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

pub(crate) const SHA512_ROUND_CONSTANTS: [u64; SHA384_ROUNDS] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

pub(crate) type Bit = Var;
pub(crate) type Byte = [Bit; 8];
type Word = [Bit; SHA384_WORD_BITS];
type DigestWords = [Word; 6];

/// Private source values used by the first relation primitive.
///
/// All four fields remain witness material.
#[derive(Clone, Copy)]
pub(crate) struct NoteLeafWitness {
    pub(crate) leaf_index: u64,
    pub(crate) note_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) capsule_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) creation_lineage_commitment: [u8; SHA384_DIGEST_BYTES],
}

/// Private child values for one fixed-height TSP-2 note-tree branch.
#[derive(Clone, Copy)]
pub(crate) struct NoteBranchWitness {
    pub(crate) height: u8,
    pub(crate) left: [u8; SHA384_DIGEST_BYTES],
    pub(crate) right: [u8; SHA384_DIGEST_BYTES],
}

/// Private material for one adjacent TSP-2 note-tree membership step.
///
/// Only the resulting parent root is a claim. The leaf index, source-note
/// fields, sibling, and the direction derived from that index stay private.
#[derive(Clone, Copy)]
pub(crate) struct NoteLeafBranchWitness {
    pub(crate) leaf: NoteLeafWitness,
    pub(crate) height: u8,
    pub(crate) sibling: [u8; SHA384_DIGEST_BYTES],
}

/// A private note leaf, its index and all 64 siblings.
/// The same index enters the leaf hash and selects every branch direction.
#[derive(Clone, Copy)]
pub(crate) struct NoteMembershipWitness {
    pub(crate) leaf: NoteLeafWitness,
    pub(crate) siblings: [[u8; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
}

/// Builds the canonical preimage used by the TSP-2 core note tree.
pub(crate) fn note_leaf_preimage(witness: NoteLeafWitness) -> [u8; NOTE_LEAF_PREIMAGE_BYTES] {
    let version = NOTE_LEAF_VERSION.to_be_bytes();
    domain_hash_preimage(
        NOTE_LEAF_DOMAIN,
        &[
            &version,
            &witness.leaf_index.to_be_bytes(),
            &witness.note_commitment,
            &witness.capsule_digest,
            &witness.creation_lineage_commitment,
        ],
    )
    .try_into()
    .expect("the TSP-2 note-leaf preimage has a fixed width")
}

/// Host reference for differential tests of the note leaf hash.
pub(crate) fn note_leaf_hash_reference(witness: NoteLeafWitness) -> [u8; SHA384_DIGEST_BYTES] {
    Sha384::digest(note_leaf_preimage(witness)).into()
}

/// Builds the canonical preimage used by one TSP-2 note-tree branch.
pub(crate) fn note_branch_preimage(witness: NoteBranchWitness) -> [u8; NOTE_BRANCH_PREIMAGE_BYTES] {
    let version = NOTE_LEAF_VERSION.to_be_bytes();
    domain_hash_preimage(
        NOTE_BRANCH_DOMAIN,
        &[&version, &[witness.height], &witness.left, &witness.right],
    )
    .try_into()
    .expect("the TSP-2 note-branch preimage has a fixed width")
}

/// Host reference for differential tests of the note branch hash.
pub(crate) fn note_branch_hash_reference(witness: NoteBranchWitness) -> [u8; SHA384_DIGEST_BYTES] {
    Sha384::digest(note_branch_preimage(witness)).into()
}

/// Host-side reference for one canonical TSP-2 membership step.
///
/// This follows the core convention: at branch height one the low index bit
/// selects the side, then each following height consumes the next bit.
pub(crate) fn note_leaf_branch_root_reference(
    witness: NoteLeafBranchWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let leaf = note_leaf_hash_reference(witness.leaf);
    let branch = if note_branch_direction_from_leaf_index(witness.leaf.leaf_index, witness.height) {
        NoteBranchWitness {
            height: witness.height,
            left: witness.sibling,
            right: leaf,
        }
    } else {
        NoteBranchWitness {
            height: witness.height,
            left: leaf,
            right: witness.sibling,
        }
    };
    note_branch_hash_reference(branch)
}

/// Host reference for all 64 branch hashes. Each hash binds its height.
pub(crate) fn note_membership_root_reference(
    witness: NoteMembershipWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let mut current = note_leaf_hash_reference(witness.leaf);
    for (level, sibling) in witness.siblings.iter().enumerate() {
        let height = u8::try_from(level + 1).expect("fixed TSP-2 note-tree height fits u8");
        current = if note_branch_direction_from_leaf_index(witness.leaf.leaf_index, height) {
            note_branch_hash_reference(NoteBranchWitness {
                height,
                left: *sibling,
                right: current,
            })
        } else {
            note_branch_hash_reference(NoteBranchWitness {
                height,
                left: current,
                right: *sibling,
            })
        };
    }
    current
}

/// Builds a concrete fixed-leaf assignment and returns its eight raw claim
/// words.  The first four words encode the 48 digest bytes as canonical u24
/// limbs; the remaining four are zero, matching the direct verifier boundary.
pub(crate) fn build_note_leaf_assignment(
    witness: NoteLeafWitness,
) -> (FinalizedContext<QM31>, [Var; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = note_leaf_claim(&mut context, witness);
    context.set_outputs(&claim);
    (context.finalize(false), claim)
}

/// Builds only the fixed-leaf topology. It shares no witness material with the concrete assignment;
/// values establish the same fixed shape.
pub(crate) fn build_note_leaf_topology() -> FinalizedContext<circuits::ivalue::NoValue> {
    let mut context = Context::<circuits::ivalue::NoValue>::new(N_RESERVED);
    let claim = note_leaf_claim(
        &mut context,
        NoteLeafWitness {
            leaf_index: 0,
            note_commitment: [0; SHA384_DIGEST_BYTES],
            capsule_digest: [0; SHA384_DIGEST_BYTES],
            creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
        },
    );
    context.set_outputs(&claim);
    context.finalize(false)
}

/// Builds one concrete fixed-height TSP-2 note-tree branch assignment.
pub(crate) fn build_note_branch_assignment(
    witness: NoteBranchWitness,
) -> (FinalizedContext<QM31>, [Var; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = note_branch_claim(&mut context, witness);
    context.set_outputs(&claim);
    (context.finalize(false), claim)
}

/// Builds only the topology for a particular fixed TSP-2 branch height.
///
/// A membership circuit fixes every level's height in its circuit shape, so
/// callers must build its matching topology with the same constant.
pub(crate) fn build_note_branch_topology(
    height: u8,
) -> FinalizedContext<circuits::ivalue::NoValue> {
    let mut context = Context::<circuits::ivalue::NoValue>::new(N_RESERVED);
    let claim = note_branch_claim(
        &mut context,
        NoteBranchWitness {
            height,
            left: [0; SHA384_DIGEST_BYTES],
            right: [0; SHA384_DIGEST_BYTES],
        },
    );
    context.set_outputs(&claim);
    context.finalize(false)
}

/// Prove one leaf-to-parent step. Derive the branch direction from the
/// leaf's index bytes and expose the parent claim.
pub(crate) fn build_note_leaf_branch_assignment(
    witness: NoteLeafBranchWitness,
) -> (FinalizedContext<QM31>, [Var; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = note_leaf_branch_claim(&mut context, witness);
    context.set_outputs(&claim);
    (context.finalize(false), claim)
}

/// Builds the matching fixed-height leaf-to-parent membership topology.
pub(crate) fn build_note_leaf_branch_topology(
    height: u8,
) -> FinalizedContext<circuits::ivalue::NoValue> {
    let mut context = Context::<circuits::ivalue::NoValue>::new(N_RESERVED);
    let claim = note_leaf_branch_claim(
        &mut context,
        NoteLeafBranchWitness {
            leaf: NoteLeafWitness {
                leaf_index: 0,
                note_commitment: [0; SHA384_DIGEST_BYTES],
                capsule_digest: [0; SHA384_DIGEST_BYTES],
                creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
            },
            height,
            sibling: [0; SHA384_DIGEST_BYTES],
        },
    );
    context.set_outputs(&claim);
    context.finalize(false)
}

/// Build a fixed-depth assignment with all 64 SHA-384 branches.
pub(crate) fn build_note_membership_assignment(
    witness: NoteMembershipWitness,
) -> (FinalizedContext<QM31>, [Var; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = note_membership_claim(&mut context, witness);
    context.set_outputs(&claim);
    (context.finalize(false), claim)
}

/// Builds the matching complete fixed-depth TSP-2 membership topology.
pub(crate) fn build_note_membership_topology() -> FinalizedContext<circuits::ivalue::NoValue> {
    let mut context = Context::<circuits::ivalue::NoValue>::new(N_RESERVED);
    let claim = note_membership_claim(
        &mut context,
        NoteMembershipWitness {
            leaf: NoteLeafWitness {
                leaf_index: 0,
                note_commitment: [0; SHA384_DIGEST_BYTES],
                capsule_digest: [0; SHA384_DIGEST_BYTES],
                creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
            },
            siblings: [[0; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
        },
    );
    context.set_outputs(&claim);
    context.finalize(false)
}

fn note_leaf_claim<Value: IValue>(
    context: &mut Context<Value>,
    witness: NoteLeafWitness,
) -> [Var; N_RESERVED] {
    let version = constant_bytes(context, &NOTE_LEAF_VERSION.to_be_bytes());
    let leaf_index = private_bytes(context, &witness.leaf_index.to_be_bytes());
    let note_commitment = private_bytes(context, &witness.note_commitment);
    let capsule_digest = private_bytes(context, &witness.capsule_digest);
    let creation_lineage_commitment = private_bytes(context, &witness.creation_lineage_commitment);
    let digest = note_leaf_digest(
        context,
        &version,
        &leaf_index,
        &note_commitment,
        &capsule_digest,
        &creation_lineage_commitment,
    );
    digest_words_to_claim(context, digest)
}

fn note_branch_claim<Value: IValue>(
    context: &mut Context<Value>,
    witness: NoteBranchWitness,
) -> [Var; N_RESERVED] {
    let version = constant_bytes(context, &NOTE_LEAF_VERSION.to_be_bytes());
    let height = constant_bytes(context, &[witness.height]);
    let left = private_bytes(context, &witness.left);
    let right = private_bytes(context, &witness.right);
    let digest = constrained_domain_hash(
        context,
        NOTE_BRANCH_DOMAIN,
        &[&version, &height, &left, &right],
    );
    digest_words_to_claim(context, digest)
}

fn note_leaf_branch_claim<Value: IValue>(
    context: &mut Context<Value>,
    witness: NoteLeafBranchWitness,
) -> [Var; N_RESERVED] {
    let root = constrain_note_leaf_branch_root(context, witness);
    digest_bytes_to_claim(context, &root)
}

fn note_membership_claim<Value: IValue>(
    context: &mut Context<Value>,
    witness: NoteMembershipWitness,
) -> [Var; N_RESERVED] {
    let root = constrain_note_membership_root(context, witness);
    digest_bytes_to_claim(context, &root)
}

#[cfg(test)]
mod tests;
