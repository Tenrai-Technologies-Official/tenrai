use super::*;

/// Build the terminal membership assignment. Verify it in the composite source
/// role. Compute the public claim from the verifier's inputs before constraining
/// the private path.
pub(crate) fn build_blinded_merkle_segment_terminal_anchor_assignment(
    witness: MerkleSegmentTerminalAnchorWitness,
    public: MerkleSegmentTerminalAnchorPublicInputs,
    blinding_seed: [u8; 32],
) -> (FinalizedContext<QM31>, [QM31; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = constrain_merkle_segment_terminal_anchor(&mut context, witness, public);
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, blinding_seed, BLINDING_ROWS);
    pad_context(&mut context);
    let claim = claim.map(|raw| context.get(raw));
    (context, claim)
}

/// Builds the matching topology for the terminal membership endpoint.
pub(crate) fn build_blinded_merkle_segment_terminal_anchor_topology(
    public: MerkleSegmentTerminalAnchorPublicInputs,
) -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let claim = constrain_merkle_segment_terminal_anchor(
        &mut context,
        MerkleSegmentTerminalAnchorWitness {
            leaf_index: 0,
            final_link_blinding: [0; LINK_BLINDING_BYTES],
        },
        public,
    );
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, [0; 32], BLINDING_ROWS);
    pad_context(&mut context);
    context
}

/// Builds one concrete, padded generic-circuit assignment with generic ZK blinding.
pub(crate) fn build_blinded_merkle_segment_assignment(
    witness: MerkleSegmentWitness,
    public: MerkleSegmentPublicInputs,
    blinding_seed: [u8; 32],
) -> (FinalizedContext<QM31>, [QM31; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = constrain_merkle_segment(&mut context, witness, public);
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, blinding_seed, BLINDING_ROWS);
    pad_context(&mut context);
    let claim = claim.map(|raw| context.get(raw));
    (context, claim)
}

pub(crate) fn build_blinded_merkle_segment_topology(
    public: MerkleSegmentPublicInputs,
) -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let claim = constrain_merkle_segment(
        &mut context,
        MerkleSegmentWitness::topology_fixture(),
        public,
    );
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, [0; 32], BLINDING_ROWS);
    pad_context(&mut context);
    context
}

fn constrain_merkle_segment<Value: IValue>(
    context: &mut Context<Value>,
    witness: MerkleSegmentWitness,
    public: MerkleSegmentPublicInputs,
) -> [Var; N_RESERVED] {
    let segment_start_height = segment_start_height(public.segment_index)
        .expect("the generic segment circuit has one fixed TSP-2 segment index");
    let input_edge = segment_input_edge(public.segment_index)
        .expect("the generic segment circuit has one fixed TSP-2 segment index");
    let output_edge = segment_output_edge(public.segment_index)
        .expect("the generic segment circuit has one fixed TSP-2 segment index");

    let statement = constant_bytes(context, &public.transfer_statement_digest);
    let segment_index = constant_bytes(context, &[public.segment_index]);
    let shared_k = constant_bytes(context, &public.shared_opaque_k);
    let input_link_commitment = constant_bytes(context, &public.input_link_commitment);
    let output_link_commitment = constant_bytes(context, &public.output_link_commitment);
    let link_version = constant_bytes(context, &MERKLE_SEGMENT_LINK_VERSION.to_be_bytes());
    let tree_tag = constant_bytes(context, &[public.tree.tag()]);
    let input_edge = constant_bytes(context, &[input_edge]);
    let output_edge = constant_bytes(context, &[output_edge]);

    let leaf_index = private_bytes(context, &witness.leaf_index.to_be_bytes());
    let mut current = private_bytes(context, &witness.input_node);
    let input_blinding = private_bytes(context, &witness.input_link_blinding);
    let constrained_input_link = constrained_link_commitment(
        context,
        &link_version,
        &tree_tag,
        &statement,
        &shared_k,
        &input_edge,
        &leaf_index,
        &current,
        &input_blinding,
    );
    require_equal_bytes(context, &constrained_input_link, &input_link_commitment);

    let branch_version = constant_bytes(context, &public.tree.branch_version().to_be_bytes());
    for (offset, sibling) in witness.siblings.iter().enumerate() {
        let height = u8::try_from(usize::from(segment_start_height) + offset)
            .expect("fixed TSP-2 segment height fits u8");
        let sibling = private_bytes(context, sibling);
        let direction = u64_be_direction_bit(&leaf_index, height);
        let (left, right) = select_branch_children(context, direction, &current, &sibling);
        let height = constant_bytes(context, &[height]);
        current = constrained_domain_hash_bytes(
            context,
            public.tree.branch_domain(),
            &[&branch_version, &height, &left, &right],
        );
    }

    let output_blinding = private_bytes(context, &witness.output_link_blinding);
    let constrained_output_link = constrained_link_commitment(
        context,
        &link_version,
        &tree_tag,
        &statement,
        &shared_k,
        &output_edge,
        &leaf_index,
        &current,
        &output_blinding,
    );
    require_equal_bytes(context, &constrained_output_link, &output_link_commitment);

    let claim_version = constant_bytes(context, &MERKLE_SEGMENT_CLAIM_VERSION.to_be_bytes());
    constrained_domain_hash_claim(
        context,
        MERKLE_SEGMENT_CLAIM_DOMAIN,
        &[
            &claim_version,
            &tree_tag,
            &statement,
            &segment_index,
            &shared_k,
            &input_link_commitment,
            &output_link_commitment,
        ],
    )
}

fn constrain_merkle_segment_terminal_anchor<Value: IValue>(
    context: &mut Context<Value>,
    witness: MerkleSegmentTerminalAnchorWitness,
    public: MerkleSegmentTerminalAnchorPublicInputs,
) -> [Var; N_RESERVED] {
    let final_link = constant_bytes(context, &public.final_link_commitment);
    let leaf_index = private_bytes(context, &witness.leaf_index.to_be_bytes());
    let blinding = private_bytes(context, &witness.final_link_blinding);
    let constrained_final_link =
        constrain_terminal_final_segment_link(context, public, &leaf_index, &blinding);
    require_equal_bytes(context, &constrained_final_link, &final_link);

    terminal_anchor_public_claim_constants(context, public)
}

/// Encodes the canonical native public claim as constant output slots.
///
/// This is sound only because every public input above is a verifier-owned circuit constant and the
/// verifier reconstructs the topology before accepting a proof. The proof still constrains the
/// private final-link opening; this avoids paying a second SHA-384 circuit to rehash data that the
/// verifier already owns in full.
fn terminal_anchor_public_claim_constants<Value: IValue>(
    context: &mut Context<Value>,
    public: MerkleSegmentTerminalAnchorPublicInputs,
) -> [Var; N_RESERVED] {
    let digest = MerkleSegmentTerminalAnchorClaim::from_inputs(public).digest;
    let mut claim = [context.zero(); N_RESERVED];
    for (word_index, bytes) in digest.chunks_exact(12).enumerate() {
        let limbs = std::array::from_fn(|limb_index| {
            let offset = limb_index * 3;
            let value = u32::from(bytes[offset])
                | (u32::from(bytes[offset + 1]) << 8)
                | (u32::from(bytes[offset + 2]) << 16);
            *M31Wrapper::const_m31(context, M31::from(value)).raw()
        });
        claim[word_index] = from_partial_evals(context, limbs);
    }
    claim
}

/// Independently reconstructs the terminal endpoint's canonical public claim for test-only byte
/// verifier.
#[cfg(test)]
pub(super) fn terminal_anchor_public_claim_words(
    public: MerkleSegmentTerminalAnchorPublicInputs,
) -> [QM31; N_RESERVED] {
    use circuits::ivalue::qm31_from_u32s;

    let digest = MerkleSegmentTerminalAnchorClaim::from_inputs(public).digest;
    let mut words = [qm31_from_u32s(0, 0, 0, 0); N_RESERVED];
    for (word_index, bytes) in digest.chunks_exact(12).enumerate() {
        let limb = |offset: usize| {
            u32::from(bytes[offset])
                | (u32::from(bytes[offset + 1]) << 8)
                | (u32::from(bytes[offset + 2]) << 16)
        };
        words[word_index] = qm31_from_u32s(limb(0), limb(3), limb(6), limb(9));
    }
    words
}

/// Decodes and verifies one terminal-anchor the proof against the caller's verifier-owned public
/// tuple.
///
/// This is terminal-specific rather than a generic proof API: it reconstructs the topology and
/// canonical output itself, so an attacker cannot supply a different preprocessed circuit or output
/// binding.
#[cfg(test)]
pub(crate) fn verify_terminal_anchor_bytes(
    proof_body: &[u8],
    public: MerkleSegmentTerminalAnchorPublicInputs,
    max_proof_bytes: usize,
) -> Result<(), String> {
    use circuit_common::preprocessed::PreprocessedCircuit;
    use circuits::{blake::HashValue, wrappers::U32Wrapper};

    let expected_public_output =
        HashValue(terminal_anchor_public_claim_words(public).map(U32Wrapper::new_unsafe));
    let preprocessed = {
        let mut topology = build_blinded_merkle_segment_terminal_anchor_topology(public);
        PreprocessedCircuit::preprocess_circuit(&mut topology)
    };
    crate::balance::byte_verifier::verify_bounded_component_bytes(
        proof_body,
        max_proof_bytes,
        &preprocessed,
        expected_public_output,
    )
}

pub(super) fn constrained_link_commitment<Value: IValue>(
    context: &mut Context<Value>,
    version: &[Byte],
    tree_tag: &[Byte],
    statement: &[Byte],
    shared_k: &[Byte],
    edge_index: &[Byte],
    leaf_index: &[Byte],
    node: &[Byte],
    blinding: &[Byte],
) -> Vec<Byte> {
    assert_eq!(version.len(), 2);
    assert_eq!(tree_tag.len(), 1);
    assert_eq!(statement.len(), SHA384_DIGEST_BYTES);
    assert_eq!(shared_k.len(), SHA384_DIGEST_BYTES);
    assert_eq!(edge_index.len(), 1);
    assert_eq!(leaf_index.len(), 8);
    assert_eq!(node.len(), SHA384_DIGEST_BYTES);
    assert_eq!(blinding.len(), LINK_BLINDING_BYTES);
    constrained_domain_hash_bytes(
        context,
        MERKLE_SEGMENT_LINK_DOMAIN,
        &[
            version, tree_tag, statement, shared_k, edge_index, leaf_index, node, blinding,
        ],
    )
}

/// Uses the canonical segment-link grammar with a fixed TSP-2 edge. The source
/// helper uses edge zero; separately constrained edges use the same
/// domain-separated byte grammar.
fn constrain_segment_link_from_parts<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    edge_index: u8,
    statement: &[Byte],
    shared_k: &[Byte],
    leaf_index: &[Byte],
    node: &[Byte],
    blinding: &[Byte],
) -> Vec<Byte> {
    assert!(
        edge_index <= SEGMENT_COUNT,
        "a fixed TSP-2 segment link has an edge between zero and eight"
    );
    let version = constant_bytes(context, &MERKLE_SEGMENT_LINK_VERSION.to_be_bytes());
    let tree_tag = constant_bytes(context, &[tree.tag()]);
    let edge = constant_bytes(context, &[edge_index]);
    constrained_link_commitment(
        context, &version, &tree_tag, statement, shared_k, &edge, leaf_index, node, blinding,
    )
}

/// Constrains precisely the edge-zero link consumed by the source-opening
/// core and emitted by membership segment zero.  Keeping the edge fixed here
/// prevents a source core from being accidentally bound to a middle or final
/// segment of an otherwise valid path.
pub(crate) fn constrain_initial_segment_link<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    statement: &[Byte],
    shared_k: &[Byte],
    leaf_index: &[Byte],
    node: &[Byte],
    blinding: &[Byte],
) -> Vec<Byte> {
    constrain_segment_link_from_parts(
        context, tree, 0, statement, shared_k, leaf_index, node, blinding,
    )
}

/// Constrains precisely the terminal edge-eight link for a root that already exists as caller-owned
/// in-context bytes.
///
/// Unlike the older terminal-only assignment helper below, this does not allocate a second leaf
/// index or substitute a host-public root.
#[allow(dead_code)] // Preserved for an explicitly bound external segment endpoint.
pub(crate) fn constrain_terminal_segment_link_from_parts<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    statement: &[Byte],
    shared_k: &[Byte],
    leaf_index: &[Byte],
    root: &[Byte],
    blinding: &[Byte],
) -> Vec<Byte> {
    constrain_segment_link_from_parts(
        context,
        tree,
        SEGMENT_COUNT,
        statement,
        shared_k,
        leaf_index,
        root,
        blinding,
    )
}

/// Compress the public first block natively. Constrain the remaining two padded
/// blocks using that SHA-384 midstate and the original message length.
/// The anchor independently binds the root.
pub(super) fn constrain_terminal_final_segment_link<Value: IValue>(
    context: &mut Context<Value>,
    public: MerkleSegmentTerminalAnchorPublicInputs,
    leaf_index: &[Byte],
    blinding: &[Byte],
) -> Vec<Byte> {
    assert_eq!(leaf_index.len(), 8);
    assert_eq!(blinding.len(), LINK_BLINDING_BYTES);
    let (midstate, remaining_blocks) =
        terminal_link_midstate_and_remaining_blocks(context, public, leaf_index, blinding);
    constrain_sha384_from_public_prefix_midstate(context, midstate, &remaining_blocks)
}

/// Builds the fixed framed terminal-link bytes.  This is shared by the
/// public-prefix optimization and its differential tests; the canonical
/// `final_segment_link_reference` remains the independent relation oracle.
pub(super) fn terminal_link_preimage(
    public: MerkleSegmentTerminalAnchorPublicInputs,
    leaf_index: [u8; 8],
    blinding: [u8; LINK_BLINDING_BYTES],
) -> [u8; TERMINAL_LINK_PREIMAGE_BYTES] {
    let version = MERKLE_SEGMENT_LINK_VERSION.to_be_bytes();
    let tree_tag = [public.tree.tag()];
    let edge = [SEGMENT_COUNT];
    domain_hash_preimage(
        MERKLE_SEGMENT_LINK_DOMAIN,
        &[
            &version,
            &tree_tag,
            &public.transfer_statement_digest,
            &public.shared_opaque_k,
            &edge,
            &leaf_index,
            &public.root,
            &blinding,
        ],
    )
    .try_into()
    .expect("the fixed terminal-link preimage has exactly 294 bytes")
}

/// Returns SHA-512's three canonical padded blocks for one terminal link.
///
/// The fixed length is checked here. A later grammar change must change its explicit version and
/// cannot silently turn this optimized fixed-shape relation into a different variable-length hash.
pub(super) fn terminal_link_padded_blocks(
    public: MerkleSegmentTerminalAnchorPublicInputs,
    leaf_index: [u8; 8],
    blinding: [u8; LINK_BLINDING_BYTES],
) -> [[u8; SHA512_BLOCK_BYTES]; TERMINAL_LINK_BLOCK_COUNT] {
    let preimage = terminal_link_preimage(public, leaf_index, blinding);
    let padded = sha512_padded_message(&preimage);
    assert_eq!(
        padded.len(),
        TERMINAL_LINK_BLOCK_COUNT * SHA512_BLOCK_BYTES,
        "the fixed terminal-link SHA-384 message must occupy exactly three SHA-512 blocks"
    );
    padded
        .chunks_exact(SHA512_BLOCK_BYTES)
        .map(|block| {
            block
                .try_into()
                .expect("a padded SHA-512 block has the fixed width")
        })
        .collect::<Vec<[u8; SHA512_BLOCK_BYTES]>>()
        .try_into()
        .expect("the fixed terminal-link message has exactly three blocks")
}

/// Constructs the verifier-owned first-block midstate and the two circuit
/// blocks.  Only the leaf-index bytes in block one and the link blind bytes
/// in block two are private; every other byte, including SHA-512 padding, is
/// a circuit constant reconstructed from `public`.
fn terminal_link_midstate_and_remaining_blocks<Value: IValue>(
    context: &mut Context<Value>,
    public: MerkleSegmentTerminalAnchorPublicInputs,
    leaf_index: &[Byte],
    blinding: &[Byte],
) -> (
    [u64; 8],
    [[Byte; SHA512_BLOCK_BYTES]; TERMINAL_LINK_REMAINING_BLOCKS],
) {
    assert_eq!(leaf_index.len(), 8);
    assert_eq!(blinding.len(), LINK_BLINDING_BYTES);
    const {
        assert!(
            TERMINAL_LINK_LEAF_INDEX_OFFSET >= SHA512_BLOCK_BYTES
                && TERMINAL_LINK_LEAF_INDEX_END <= 2 * SHA512_BLOCK_BYTES,
            "the complete private leaf-index range must fit only in suffix block one"
        );
    }
    const {
        assert!(
            TERMINAL_LINK_BLINDING_OFFSET >= 2 * SHA512_BLOCK_BYTES
                && TERMINAL_LINK_BLINDING_END <= 3 * SHA512_BLOCK_BYTES,
            "the complete private blind range must fit only in suffix block two"
        );
    }
    const {
        assert!(
            TERMINAL_LINK_BLINDING_END <= TERMINAL_LINK_PREIMAGE_BYTES,
            "all private bytes must be part of the canonical framed preimage"
        );
    }

    // Zero placeholders are safe only for constructing the public template:
    // both private intervals are replaced below before entering the circuit.
    let blocks = terminal_link_padded_blocks(public, [0; 8], [0; LINK_BLINDING_BYTES]);
    let midstate = sha384_midstate_after_public_block(&blocks[0]);

    let mut first_remaining: [Byte; SHA512_BLOCK_BYTES] = constant_bytes(context, &blocks[1])
        .try_into()
        .expect("one SHA-512 block has exactly 128 circuit bytes");
    let leaf_offset = TERMINAL_LINK_LEAF_INDEX_OFFSET - SHA512_BLOCK_BYTES;
    first_remaining[leaf_offset..leaf_offset + leaf_index.len()].copy_from_slice(leaf_index);

    let mut second_remaining: [Byte; SHA512_BLOCK_BYTES] = constant_bytes(context, &blocks[2])
        .try_into()
        .expect("one SHA-512 block has exactly 128 circuit bytes");
    let blind_offset = TERMINAL_LINK_BLINDING_OFFSET - 2 * SHA512_BLOCK_BYTES;
    second_remaining[blind_offset..blind_offset + blinding.len()].copy_from_slice(blinding);

    (midstate, [first_remaining, second_remaining])
}

pub(super) fn require_equal_bytes<Value: IValue>(
    context: &mut Context<Value>,
    left: &[Byte],
    right: &[Byte],
) {
    assert_eq!(left.len(), right.len());
    for (left, right) in left.iter().zip(right) {
        for bit in 0..8 {
            eq(context, left[bit], right[bit]);
        }
    }
}

pub(super) fn segment_start_height(segment_index: u8) -> Result<u8, MerkleSegmentWitnessError> {
    if segment_index >= SEGMENT_COUNT {
        return Err(MerkleSegmentWitnessError::SegmentIndexOutOfRange { segment_index });
    }
    Ok(segment_index * u8::try_from(SEGMENT_LEVELS).expect("fixed segment width fits u8") + 1)
}

pub(super) fn segment_input_edge(segment_index: u8) -> Result<u8, MerkleSegmentWitnessError> {
    segment_start_height(segment_index)?;
    Ok(segment_index)
}

pub(super) fn segment_output_edge(segment_index: u8) -> Result<u8, MerkleSegmentWitnessError> {
    segment_start_height(segment_index)?;
    Ok(segment_index + 1)
}

pub(super) fn direction_from_leaf_index(leaf_index: u64, height: u8) -> bool {
    debug_assert!((1..=64).contains(&height));
    ((leaf_index >> u32::from(height - 1)) & 1) == 1
}

pub(super) fn segment_output_node_reference(
    witness: MerkleSegmentWitness,
    segment_index: u8,
    tree: MerkleSegmentTree,
) -> Result<[u8; SHA384_DIGEST_BYTES], MerkleSegmentWitnessError> {
    let start_height = segment_start_height(segment_index)?;
    let mut current = witness.input_node;
    for (offset, sibling) in witness.siblings.iter().enumerate() {
        let height = u8::try_from(usize::from(start_height) + offset)
            .expect("fixed TSP-2 segment height fits u8");
        current = if direction_from_leaf_index(witness.leaf_index, height) {
            branch_hash_reference(tree, height, *sibling, current)
        } else {
            branch_hash_reference(tree, height, current, *sibling)
        };
    }
    Ok(current)
}

pub(super) fn branch_hash_reference(
    tree: MerkleSegmentTree,
    height: u8,
    left: [u8; SHA384_DIGEST_BYTES],
    right: [u8; SHA384_DIGEST_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = tree.branch_version().to_be_bytes();
    let height = [height];
    domain_hash_reference(tree.branch_domain(), &[&version, &height, &left, &right])
}

pub(super) fn link_commitment_reference(
    public: MerkleSegmentPublicInputs,
    edge_index: u8,
    leaf_index: u64,
    node: [u8; SHA384_DIGEST_BYTES],
    blinding: [u8; LINK_BLINDING_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = MERKLE_SEGMENT_LINK_VERSION.to_be_bytes();
    let tree_tag = [public.tree.tag()];
    let edge = [edge_index];
    let leaf_index = leaf_index.to_be_bytes();
    domain_hash_reference(
        MERKLE_SEGMENT_LINK_DOMAIN,
        &[
            &version,
            &tree_tag,
            &public.transfer_statement_digest,
            &public.shared_opaque_k,
            &edge,
            &leaf_index,
            &node,
            &blinding,
        ],
    )
}

/// Host-side reference for the edge-zero binding between a source-opening core and its first fixed
/// membership segment.
pub(crate) fn initial_segment_link_reference(
    tree: MerkleSegmentTree,
    transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    shared_opaque_k: [u8; SHA384_DIGEST_BYTES],
    leaf_index: u64,
    node: [u8; SHA384_DIGEST_BYTES],
    blinding: [u8; LINK_BLINDING_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let public = MerkleSegmentPublicInputs {
        tree,
        transfer_statement_digest,
        segment_index: 0,
        shared_opaque_k,
        input_link_commitment: [0; SHA384_DIGEST_BYTES],
        output_link_commitment: [0; SHA384_DIGEST_BYTES],
    };
    link_commitment_reference(public, 0, leaf_index, node, blinding)
}

/// Host-side reference for the final edge-eight link consumed by the TSP-2
/// anchor role; mirrors [`constrain_final_segment_link`] byte-for-byte.
pub(crate) fn final_segment_link_reference(
    tree: MerkleSegmentTree,
    transfer_statement_digest: [u8; SHA384_DIGEST_BYTES],
    shared_opaque_k: [u8; SHA384_DIGEST_BYTES],
    leaf_index: u64,
    root: [u8; SHA384_DIGEST_BYTES],
    blinding: [u8; LINK_BLINDING_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    let public = MerkleSegmentPublicInputs {
        tree,
        transfer_statement_digest,
        segment_index: SEGMENT_COUNT - 1,
        shared_opaque_k,
        input_link_commitment: [0; SHA384_DIGEST_BYTES],
        output_link_commitment: [0; SHA384_DIGEST_BYTES],
    };
    link_commitment_reference(public, SEGMENT_COUNT, leaf_index, root, blinding)
}

pub(super) fn merkle_segment_public_claim_reference(
    public: MerkleSegmentPublicInputs,
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = MERKLE_SEGMENT_CLAIM_VERSION.to_be_bytes();
    let tree_tag = [public.tree.tag()];
    let segment_index = [public.segment_index];
    domain_hash_reference(
        MERKLE_SEGMENT_CLAIM_DOMAIN,
        &[
            &version,
            &tree_tag,
            &public.transfer_statement_digest,
            &segment_index,
            &public.shared_opaque_k,
            &public.input_link_commitment,
            &public.output_link_commitment,
        ],
    )
}

pub(super) fn merkle_segment_terminal_anchor_claim_reference(
    public: MerkleSegmentTerminalAnchorPublicInputs,
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = MERKLE_SEGMENT_TERMINAL_ANCHOR_CLAIM_VERSION.to_be_bytes();
    let tree_tag = [public.tree.tag()];
    domain_hash_reference(
        MERKLE_SEGMENT_TERMINAL_ANCHOR_CLAIM_DOMAIN,
        &[
            &version,
            &tree_tag,
            &public.transfer_statement_digest,
            &public.shared_opaque_k,
            &public.root,
            &public.final_link_commitment,
        ],
    )
}
