//! Fixed eight-level TSP-2 membership segment. Each proof exposes a claim with
//! blinded commitments to its entry and exit nodes. The tree tag binds the claim
//! to the note tree or recipient-record log.
//!
//! SHA-384 binds each edge's index, node and blind to a single opening. Hiding
//! also requires independent, unpredictable 256-bit blinds and hash pseudorandomness.

use circuit_common::{
    N_RESERVED,
    finalize::{add_zk_blinding, pad_context},
};
use circuits::{
    context::{Context, FinalizedContext, Var},
    ivalue::{IValue, NoValue},
    ops::{eq, from_partial_evals},
    wrappers::M31Wrapper,
};
use stwo::core::fields::{m31::M31, qm31::QM31};

#[cfg(test)]
use crate::cost_trace::{Reporter as GateCostReporter, enabled as gate_cost_model_enabled};

use crate::{
    balance::BLINDING_ROWS,
    hash::sha384::{
        Byte, SHA384_DIGEST_BYTES, SHA512_BLOCK_BYTES, constant_bytes,
        constrain_sha384_from_public_prefix_midstate, constrained_domain_hash_bytes,
        constrained_domain_hash_claim, constrained_sha384_four_from_canonical_preimages,
        domain_hash_preimage, domain_hash_reference, private_bytes, select_branch_children,
        sha384_midstate_after_public_block, sha512_padded_message, u64_be_direction_bit,
    },
    relation::anchor::RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
    relation::merkle_limbs::{MerkleGadget, constrain_limb_merkle_path, merkle_gadget},
};

#[cfg(test)]
mod four_tests;

mod chain;
pub(crate) use chain::*;
mod terminal;
pub(crate) use terminal::*;

/// Both TSP-2 append-only trees have 64 levels, represented here by exactly
/// eight leaves of eight transitions each. Neither count is caller selectable.
const SEGMENT_LEVELS: usize = 8;
const SEGMENT_COUNT: u8 = 8;
const SEGMENT_COUNT_USIZE: usize = SEGMENT_COUNT as usize;
const SEGMENT_EDGE_COUNT: usize = SEGMENT_COUNT_USIZE + 1;
const LINK_BLINDING_BYTES: usize = 32;

/// Edge-one through edge-eight blinds retained by existing witnesses. The direct single-context
/// path does not allocate or constrain these blinds; it carries its intermediate nodes directly to
/// the final root. Separately verified segments still require independently blinded link
/// commitments.
pub(crate) type MerkleSegmentContinuationBlindings =
    [[u8; LINK_BLINDING_BYTES]; SEGMENT_COUNT_USIZE];

const NOTE_BRANCH_VERSION: u16 = 2;
const NOTE_BRANCH_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_BRANCH_V4_LINEAGE_V1";
const RECIPIENT_RECORD_LOG_BRANCH_VERSION: u16 = 1;

const MERKLE_SEGMENT_LINK_VERSION: u16 = 1;
const MERKLE_SEGMENT_LINK_DOMAIN: &[u8] = b"TRAI_TSP2_MERKLE_SEGMENT_LINK_V1";
const MERKLE_SEGMENT_CLAIM_VERSION: u16 = 1;
const MERKLE_SEGMENT_CLAIM_DOMAIN: &[u8] = b"TRAI_TSP2_MERKLE_SEGMENT_LEAF_CLAIM_V1";
const MERKLE_SEGMENT_TERMINAL_ANCHOR_CLAIM_VERSION: u16 = 1;
const MERKLE_SEGMENT_TERMINAL_ANCHOR_CLAIM_DOMAIN: &[u8] =
    b"TRAI_TSP2_MERKLE_SEGMENT_TERMINAL_ANCHOR_LEAF_CLAIM_V1";

/// The fixed framed `MERKLE_SEGMENT_LINK_DOMAIN` message has 294 bytes and
/// exactly three SHA-512 blocks after SHA-384 padding.  Its first full block
/// is public: it ends in the third byte of `shared_opaque_k`; the private
/// leaf index starts at byte 190.  This lets the verifier derive the first
/// compression state natively without changing the link's byte grammar.
const TERMINAL_LINK_PREIMAGE_BYTES: usize = 294;
const TERMINAL_LINK_BLOCK_COUNT: usize = 3;
const TERMINAL_LINK_LEAF_INDEX_OFFSET: usize = 190;
const TERMINAL_LINK_LEAF_INDEX_END: usize = TERMINAL_LINK_LEAF_INDEX_OFFSET + 8;
const TERMINAL_LINK_BLINDING_OFFSET: usize = 262;
const TERMINAL_LINK_BLINDING_END: usize = TERMINAL_LINK_BLINDING_OFFSET + LINK_BLINDING_BYTES;
const TERMINAL_LINK_REMAINING_BLOCKS: usize = TERMINAL_LINK_BLOCK_COUNT - 1;

// The public-prefix optimization is safe only because these are the *only* private byte ranges in
// this fixed preimage.
const _: () = assert!(TERMINAL_LINK_LEAF_INDEX_OFFSET >= SHA512_BLOCK_BYTES);
const _: () = assert!(TERMINAL_LINK_LEAF_INDEX_END <= 2 * SHA512_BLOCK_BYTES);
const _: () = assert!(TERMINAL_LINK_BLINDING_OFFSET >= 2 * SHA512_BLOCK_BYTES);
const _: () = assert!(TERMINAL_LINK_BLINDING_END <= 3 * SHA512_BLOCK_BYTES);
const _: () = assert!(TERMINAL_LINK_LEAF_INDEX_END <= TERMINAL_LINK_PREIMAGE_BYTES);
const _: () = assert!(TERMINAL_LINK_BLINDING_END <= TERMINAL_LINK_PREIMAGE_BYTES);

/// The two TSP-2 append-only 64-level Merkle trees that can use the fixed
/// segment relation. The tree tag is fixed by the circuit/public claim; it
/// is never a prover-controlled private choice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum MerkleSegmentTree {
    Note = 1,
    RecipientRecordLog = 2,
}

impl MerkleSegmentTree {
    pub(crate) const fn tag(self) -> u8 {
        self as u8
    }

    pub(crate) const fn branch_version(self) -> u16 {
        match self {
            Self::Note => NOTE_BRANCH_VERSION,
            Self::RecipientRecordLog => RECIPIENT_RECORD_LOG_BRANCH_VERSION,
        }
    }

    pub(crate) const fn branch_domain(self) -> &'static [u8] {
        match self {
            Self::Note => NOTE_BRANCH_DOMAIN,
            Self::RecipientRecordLog => RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
        }
    }
}

/// All private material for one fixed eight-level segment.
///
/// Each link opening binds the full `leaf_index` so linked segments share
/// the same private coordinate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentWitness {
    pub(crate) leaf_index: u64,
    pub(crate) input_node: [u8; SHA384_DIGEST_BYTES],
    pub(crate) siblings: [[u8; SHA384_DIGEST_BYTES]; SEGMENT_LEVELS],
    pub(crate) input_link_blinding: [u8; LINK_BLINDING_BYTES],
    pub(crate) output_link_blinding: [u8; LINK_BLINDING_BYTES],
}

impl MerkleSegmentWitness {
    fn topology_fixture() -> Self {
        Self {
            leaf_index: 0,
            input_node: [0; SHA384_DIGEST_BYTES],
            siblings: [[0; SHA384_DIGEST_BYTES]; SEGMENT_LEVELS],
            input_link_blinding: [0; LINK_BLINDING_BYTES],
            output_link_blinding: [0; LINK_BLINDING_BYTES],
        }
    }
}

/// `shared_opaque_k` is an opaque bundle-wide binding value, not a substitute for the fresh secret
/// blinds which hide link openings. The raw nodes and direction bits never occur in this public
/// shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentPublicInputs {
    pub(crate) tree: MerkleSegmentTree,
    pub(crate) transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) segment_index: u8,
    pub(crate) shared_opaque_k: [u8; SHA384_DIGEST_BYTES],
    pub(crate) input_link_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) output_link_commitment: [u8; SHA384_DIGEST_BYTES],
}

/// The bounded endpoint that binds a completed eight-segment path to its tree root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentTerminalAnchorPublicInputs {
    pub(crate) tree: MerkleSegmentTree,
    pub(crate) transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) shared_opaque_k: [u8; SHA384_DIGEST_BYTES],
    pub(crate) root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) final_link_commitment: [u8; SHA384_DIGEST_BYTES],
}

/// The private opening of a chain's final, edge-eight link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentTerminalAnchorWitness {
    pub(crate) leaf_index: u64,
    pub(crate) final_link_blinding: [u8; LINK_BLINDING_BYTES],
}

/// Fixed-width public claim emitted by the terminal membership endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentTerminalAnchorClaim {
    pub(crate) digest: [u8; SHA384_DIGEST_BYTES],
}

impl MerkleSegmentTerminalAnchorClaim {
    pub(crate) fn from_inputs(inputs: MerkleSegmentTerminalAnchorPublicInputs) -> Self {
        Self {
            digest: merkle_segment_terminal_anchor_claim_reference(inputs),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MerkleSegmentTerminalAnchorError {
    FinalLinkCommitmentMismatch,
}

/// Complete private material for one of the two fixed 64-level membership paths, represented as
/// exactly eight consecutive segments.
///
/// The first node must still be tied to the relevant note or recipient-record leaf by the
/// source-opening proof, and the last node must still be tied to the public anchor root by the
/// anchor proof. Keeping those two bindings outside this helper prevents a segment chain from ever
/// becoming a substitute for the complete source role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentChainWitness {
    pub(crate) leaf_index: u64,
    pub(crate) input_node: [u8; SHA384_DIGEST_BYTES],
    pub(crate) siblings: [[u8; SHA384_DIGEST_BYTES]; 64],
    /// There is one blind for the input edge, seven shared internal edges, and one output edge.
    /// Adjacent segments share exactly one blind only through their equal public link commitment.
    pub(crate) edge_link_blindings: [[u8; LINK_BLINDING_BYTES]; SEGMENT_EDGE_COUNT],
}

/// Values common to all eight private membership segments of one source.
///
/// `tree` is fixed for the whole chain. This prevents a valid note-tree segment and a valid
/// recipient-record-log segment from being spliced into the same membership proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentChainBinding {
    pub(crate) tree: MerkleSegmentTree,
    pub(crate) transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) shared_opaque_k: [u8; SHA384_DIGEST_BYTES],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentChain {
    pub(crate) witnesses: [MerkleSegmentWitness; SEGMENT_COUNT_USIZE],
    pub(crate) public_inputs: [MerkleSegmentPublicInputs; SEGMENT_COUNT_USIZE],
}

/// Carry the membership path in the source-opening context using the same index,
/// node and initial link handles. The caller binds `root` to the certified anchor.
pub(crate) struct ConstrainedMerkleSegmentChain {
    pub(crate) initial_link_commitment: Vec<Byte>,
    pub(crate) root: Vec<Byte>,
}

pub(crate) struct MerkleChainInput<'a> {
    pub(crate) tree: MerkleSegmentTree,
    pub(crate) leaf_index: &'a [Byte],
    pub(crate) input_node: &'a [Byte],
    pub(crate) initial_link_commitment: &'a [Byte],
    pub(crate) siblings: &'a [[u8; SHA384_DIGEST_BYTES]; 64],
}

/// Host-side diagnostics for canonical eight-segment assembly. Like the single-segment checks,
/// these are fixture/preflight diagnostics only; a proof bundle must enforce every equivalent
/// equality itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MerkleSegmentChainError {
    SegmentIndexMismatch {
        expected: u8,
        actual: u8,
    },
    TreeMismatch {
        segment_index: u8,
    },
    TransferStatementMismatch {
        segment_index: u8,
    },
    SharedOpaqueKMismatch {
        segment_index: u8,
    },
    LeafIndexMismatch {
        segment_index: u8,
    },
    SegmentInvalid {
        segment_index: u8,
        source: MerkleSegmentWitnessError,
    },
    AdjacentLinkMismatch {
        segment_index: u8,
    },
    FinalRootMismatch,
}

/// The only public generic-circuit output of this isolated segment leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MerkleSegmentPublicClaim {
    pub(crate) digest: [u8; SHA384_DIGEST_BYTES],
}

impl MerkleSegmentPublicClaim {
    pub(crate) fn from_inputs(inputs: MerkleSegmentPublicInputs) -> Self {
        Self {
            digest: merkle_segment_public_claim_reference(inputs),
        }
    }
}

/// Host validation is fixture diagnostics only.  It never substitutes for a
/// proof verifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MerkleSegmentWitnessError {
    SegmentIndexOutOfRange { segment_index: u8 },
    InputLinkCommitmentMismatch,
    OutputLinkCommitmentMismatch,
}

/// Validates the fixed segment grammar used by the circuit.
///
/// This executes exactly eight ordered TSP-2 branch hashes, starting at `8 * segment_index + 1`; it
/// neither accepts a caller-selected depth nor exposes the derived directions. The result remains
/// behind the output commitment.
pub(crate) fn validate_merkle_segment_witness(
    witness: MerkleSegmentWitness,
    public: MerkleSegmentPublicInputs,
) -> Result<(), MerkleSegmentWitnessError> {
    let input_edge = segment_input_edge(public.segment_index)?;
    let output_edge = segment_output_edge(public.segment_index)?;

    let expected_input = link_commitment_reference(
        public,
        input_edge,
        witness.leaf_index,
        witness.input_node,
        witness.input_link_blinding,
    );
    if expected_input != public.input_link_commitment {
        return Err(MerkleSegmentWitnessError::InputLinkCommitmentMismatch);
    }

    let output_node = segment_output_node_reference(witness, public.segment_index, public.tree)?;
    let expected_output = link_commitment_reference(
        public,
        output_edge,
        witness.leaf_index,
        output_node,
        witness.output_link_blinding,
    );
    if expected_output != public.output_link_commitment {
        return Err(MerkleSegmentWitnessError::OutputLinkCommitmentMismatch);
    }
    Ok(())
}

/// Splits one fixed-depth membership witness into its only permitted eight segment sequence.
///
/// The segment count, width, tree kind, statement binding, and opaque shared binding are all fixed
/// by this function. Callers cannot request a shorter path, reorder siblings, reuse
/// an edge blind at a different position, or choose a different grammar for an individual segment.
pub(crate) fn build_merkle_segment_chain(
    witness: MerkleSegmentChainWitness,
    binding: MerkleSegmentChainBinding,
) -> MerkleSegmentChain {
    let empty_witness = MerkleSegmentWitness {
        leaf_index: 0,
        input_node: [0; SHA384_DIGEST_BYTES],
        siblings: [[0; SHA384_DIGEST_BYTES]; SEGMENT_LEVELS],
        input_link_blinding: [0; LINK_BLINDING_BYTES],
        output_link_blinding: [0; LINK_BLINDING_BYTES],
    };
    let empty_public = MerkleSegmentPublicInputs {
        tree: binding.tree,
        transfer_statement_digest: binding.transfer_statement_digest,
        segment_index: 0,
        shared_opaque_k: binding.shared_opaque_k,
        input_link_commitment: [0; SHA384_DIGEST_BYTES],
        output_link_commitment: [0; SHA384_DIGEST_BYTES],
    };
    let mut witnesses = [empty_witness; SEGMENT_COUNT_USIZE];
    let mut public_inputs = [empty_public; SEGMENT_COUNT_USIZE];
    let mut current = witness.input_node;

    for index in 0..SEGMENT_COUNT_USIZE {
        let segment_index = u8::try_from(index).expect("the fixed segment index fits u8");
        let first_level = index * SEGMENT_LEVELS;
        let siblings = witness.siblings[first_level..first_level + SEGMENT_LEVELS]
            .try_into()
            .expect("the fixed eight-level slice has the exact segment width");
        let segment_witness = MerkleSegmentWitness {
            leaf_index: witness.leaf_index,
            input_node: current,
            siblings,
            input_link_blinding: witness.edge_link_blindings[index],
            output_link_blinding: witness.edge_link_blindings[index + 1],
        };
        let mut public = MerkleSegmentPublicInputs {
            tree: binding.tree,
            transfer_statement_digest: binding.transfer_statement_digest,
            segment_index,
            shared_opaque_k: binding.shared_opaque_k,
            input_link_commitment: [0; SHA384_DIGEST_BYTES],
            output_link_commitment: [0; SHA384_DIGEST_BYTES],
        };
        public.input_link_commitment = link_commitment_reference(
            public,
            segment_input_edge(segment_index)
                .expect("the fixed segment index is within the TSP-2 path"),
            segment_witness.leaf_index,
            segment_witness.input_node,
            segment_witness.input_link_blinding,
        );
        current = segment_output_node_reference(segment_witness, segment_index, binding.tree)
            .expect("the fixed segment index is within the TSP-2 path");
        public.output_link_commitment = link_commitment_reference(
            public,
            segment_output_edge(segment_index)
                .expect("the fixed segment index is within the TSP-2 path"),
            segment_witness.leaf_index,
            current,
            segment_witness.output_link_blinding,
        );
        witnesses[index] = segment_witness;
        public_inputs[index] = public;
    }

    MerkleSegmentChain {
        witnesses,
        public_inputs,
    }
}

#[cfg(test)]
mod tests;
