use super::*;

fn chained_packed_sha512_compress_block<Value: IValue>(
    context: &mut Context<Value>,
    state: [PackedWord; 8],
    block: &[Byte],
) -> [PackedWord; 8] {
    packed_sha512_compress_block_with_round_sums(context, state, block, |context, words| {
        let [
            d,
            h,
            sigma_one,
            choose,
            round_constant,
            schedule,
            sigma_zero,
            majority,
        ] = words;
        let temp_one = packed_word_sum(context, &[h, sigma_one, choose, round_constant, schedule]);
        let temp_two = packed_word_sum(context, &[sigma_zero, majority]);
        let next_e = packed_word_sum(context, &[d, temp_one]);
        let next_a = packed_word_sum(context, &[temp_one, temp_two]);
        (next_e, next_a)
    })
}

#[test]
fn sha512_fused_round_compression_matches_chained_and_native_and_reduces_rows() {
    let block: [u8; SHA512_BLOCK_BYTES] = std::array::from_fn(|index| {
        (index as u8)
            .wrapping_mul(0x3d)
            .wrapping_add(0xa7)
            .rotate_left((index & 7) as u32)
    });
    let expected = sha512_compress_native(SHA384_INITIAL_STATE, &block);
    let mut costs = Vec::new();
    for fused in [false, true] {
        let mut context = Context::<QM31>::new(0);
        let before = GateCounts::capture(&context);
        let block = private_bytes(&mut context, &block);
        let state = SHA384_INITIAL_STATE.map(|word| packed_constant_word(&mut context, word));
        let output = if fused {
            packed_sha512_compress_block(&mut context, state, &block)
        } else {
            chained_packed_sha512_compress_block(&mut context, state, &block)
        };
        let cost = GateCounts::capture(&context).checked_delta_from(before);
        let finalized = context.finalize(false);
        assert!(finalized.is_circuit_valid());
        assert_eq!(
            output.map(|word| decode_word(&finalized, word.bits)),
            expected
        );
        costs.push((cost, finalized.circuit().n_qm31_ops_rows()));
    }
    let [(chained, chained_final), (fused, fused_final)] = costs[..] else {
        unreachable!()
    };
    eprintln!(
        "sha512 fused round compression: chained_qm31_rows={}, fused_qm31_rows={}, chained_final_rows={}, fused_final_rows={}, chained_gates={}, fused_gates={}",
        chained.qm31_ops_rows,
        fused.qm31_ops_rows,
        chained_final,
        fused_final,
        chained.gate_total,
        fused.gate_total,
    );
    assert!(fused.qm31_ops_rows < chained.qm31_ops_rows);
    assert!(fused_final < chained_final);
}

#[test]
fn sha512_fused_round_compression_matches_native_for_nonuniform_states() {
    for (case, state) in [
        [0_u64; 8],
        [u64::MAX; 8],
        std::array::from_fn(|index| {
            0x0123_4567_89ab_cdef_u64
                .wrapping_mul(index as u64 + 1)
                .rotate_left((index * 7) as u32)
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let block: [u8; SHA512_BLOCK_BYTES] = std::array::from_fn(|index| {
            (index as u8)
                .wrapping_mul(71)
                .wrapping_add((case as u8).wrapping_mul(53))
        });
        let expected = sha512_compress_native(state, &block);
        let mut context = Context::<QM31>::new(0);
        let state = state.map(|word| candidate_word(&mut context, word));
        let block = private_bytes(&mut context, &block);
        let output = packed_sha512_compress_block(&mut context, state, &block);
        let finalized = context.finalize(false);
        assert!(finalized.is_circuit_valid());
        assert_eq!(
            output.map(|word| decode_word(&finalized, word.bits)),
            expected
        );
    }
}

fn constrained_prefix_digest(
    prefix: [u8; SHA512_BLOCK_BYTES],
    suffix: &[u8],
) -> [u8; SHA384_DIGEST_BYTES] {
    let mut message = prefix.to_vec();
    message.extend_from_slice(suffix);
    let padded = sha512_padded_message(&message);
    assert_eq!(padded.len(), SHA512_BLOCK_BYTES * 2);
    let remaining: [u8; SHA512_BLOCK_BYTES] = padded[SHA512_BLOCK_BYTES..]
        .try_into()
        .expect("one fixed suffix block remains after the public prefix");

    let mut context = Context::<QM31>::new(N_RESERVED);
    let remaining = private_bytes(&mut context, &remaining);
    let remaining: [Byte; SHA512_BLOCK_BYTES] = remaining
        .try_into()
        .expect("a SHA-512 block has a fixed byte width");
    let digest = constrain_sha384_from_public_prefix_midstate(
        &mut context,
        sha384_midstate_after_public_block(&prefix),
        &[remaining],
    );
    let claim = digest_bytes_to_claim(&mut context, &digest);
    context.set_outputs(&claim);
    let finalized = context.finalize(false);
    finalized.validate_circuit();
    decode_claim(&finalized, claim)
}

fn constrained_prefix_digest_matches_claim(
    prefix: [u8; SHA512_BLOCK_BYTES],
    suffix: &[u8],
    claimed_digest: [u8; SHA384_DIGEST_BYTES],
) -> bool {
    let mut message = prefix.to_vec();
    message.extend_from_slice(suffix);
    let padded = sha512_padded_message(&message);
    assert_eq!(padded.len(), SHA512_BLOCK_BYTES * 2);
    let remaining: [u8; SHA512_BLOCK_BYTES] = padded[SHA512_BLOCK_BYTES..]
        .try_into()
        .expect("one fixed suffix block remains after the public prefix");

    let mut context = Context::<QM31>::new(0);
    let remaining: [Byte; SHA512_BLOCK_BYTES] = private_bytes(&mut context, &remaining)
        .try_into()
        .expect("a SHA-512 block has a fixed byte width");
    let computed = constrain_sha384_from_public_prefix_midstate(
        &mut context,
        sha384_midstate_after_public_block(&prefix),
        &[remaining],
    );
    let claimed = constant_bytes(&mut context, &claimed_digest);
    for (computed_byte, claimed_byte) in computed.iter().zip(claimed.iter()) {
        for (computed_bit, claimed_bit) in computed_byte.iter().zip(claimed_byte.iter()) {
            eq(&mut context, *computed_bit, *claimed_bit);
        }
    }
    context.finalize(false).is_circuit_valid()
}

#[test]
fn packed_sha384_public_prefix_path_matches_native_and_binds_a_suffix_bit() {
    let prefix = std::array::from_fn(|index| {
        (index as u8)
            .wrapping_mul(19)
            .wrapping_add(0x63)
            .rotate_left((index & 7) as u32)
    });
    let suffix = [
        0x7a, 0x13, 0xe4, 0x55, 0x09, 0xbc, 0x22, 0xf1, 0x6d, 0x80, 0x37, 0xca, 0x4e, 0x91, 0x2b,
        0xd8, 0x65,
    ];
    let mut message = prefix.to_vec();
    message.extend_from_slice(&suffix);
    let expected: [u8; SHA384_DIGEST_BYTES] = Sha384::digest(&message).into();
    assert_eq!(constrained_prefix_digest(prefix, &suffix), expected);

    let mut altered = suffix;
    altered[9] ^= 1;
    let mut altered_message = prefix.to_vec();
    altered_message.extend_from_slice(&altered);
    let altered_expected: [u8; SHA384_DIGEST_BYTES] = Sha384::digest(&altered_message).into();
    let altered_constrained = constrained_prefix_digest(prefix, &altered);
    assert_eq!(altered_constrained, altered_expected);
    assert_ne!(altered_constrained, expected);
}

#[test]
fn packed_sha384_public_prefix_path_rejects_a_tampered_digest_claim() {
    let prefix = std::array::from_fn(|index| {
        (index as u8)
            .wrapping_mul(29)
            .wrapping_add(0x17)
            .rotate_left((index & 7) as u32)
    });
    let suffix = [
        0x9c, 0x04, 0x6e, 0xf1, 0x83, 0x57, 0x2d, 0xa8, 0x11, 0xca, 0x70, 0x3b, 0xed, 0x42, 0x96,
        0x1f, 0xb5,
    ];
    let mut message = prefix.to_vec();
    message.extend_from_slice(&suffix);
    let expected: [u8; SHA384_DIGEST_BYTES] = Sha384::digest(&message).into();
    assert!(constrained_prefix_digest_matches_claim(
        prefix, &suffix, expected,
    ));

    let mut tampered = expected;
    tampered[SHA384_DIGEST_BYTES - 1] ^= 1;
    assert!(
        !constrained_prefix_digest_matches_claim(prefix, &suffix, tampered),
        "the packed production SHA-384 path must bind every claimed digest bit"
    );
}

#[test]
fn streaming_domain_hash_matches_the_canonical_preimage() {
    for domain_len in [0, 1, 31, 127, 128, 129] {
        let domain: Vec<u8> = (0..domain_len).map(|i| (i * 17) as u8).collect();
        for part_len in [0, 1, 47, 111, 112, 127, 128, 129, 255] {
            let first: Vec<u8> = (0..part_len).map(|i| (i * 29) as u8).collect();
            let second = [0x42_u8; 17];
            let cases: [&[&[u8]]; 4] = [
                &[],
                &[first.as_slice()],
                &[&[], first.as_slice(), &[]],
                &[first.as_slice(), &second],
            ];
            for parts in cases {
                let expected: [u8; SHA384_DIGEST_BYTES] =
                    Sha384::digest(domain_hash_preimage(&domain, parts)).into();
                assert_eq!(domain_hash_reference(&domain, parts), expected);
            }
        }
    }
}

pub(super) fn fixture() -> NoteLeafWitness {
    NoteLeafWitness {
        leaf_index: 7,
        note_commitment: [0x11; SHA384_DIGEST_BYTES],
        capsule_digest: [0x22; SHA384_DIGEST_BYTES],
        creation_lineage_commitment: [0x33; SHA384_DIGEST_BYTES],
    }
}

fn branch_fixture() -> NoteBranchWitness {
    NoteBranchWitness {
        height: 9,
        left: [0x33; SHA384_DIGEST_BYTES],
        right: [0x44; SHA384_DIGEST_BYTES],
    }
}

fn leaf_branch_fixture(leaf_index: u64) -> NoteLeafBranchWitness {
    NoteLeafBranchWitness {
        leaf: NoteLeafWitness {
            leaf_index,
            note_commitment: [0x11; SHA384_DIGEST_BYTES],
            capsule_digest: [0x22; SHA384_DIGEST_BYTES],
            creation_lineage_commitment: [0x33; SHA384_DIGEST_BYTES],
        },
        height: 1,
        sibling: [0x55; SHA384_DIGEST_BYTES],
    }
}

fn membership_fixture() -> NoteMembershipWitness {
    NoteMembershipWitness {
        // A full TSP-2 path must derive every branch direction from this value, not from an
        // externally supplied direction vector.
        leaf: NoteLeafWitness {
            leaf_index: 0xa5c3_7e19_d842_b60f,
            note_commitment: [0x11; SHA384_DIGEST_BYTES],
            capsule_digest: [0x22; SHA384_DIGEST_BYTES],
            creation_lineage_commitment: [0x33; SHA384_DIGEST_BYTES],
        },
        siblings: std::array::from_fn(|level| {
            std::array::from_fn(|byte| {
                (u8::try_from(level).expect("fixed tree depth fits u8"))
                    .wrapping_mul(37)
                    .wrapping_add(u8::try_from(byte).expect("digest width fits u8"))
                    .wrapping_add(0x41)
            })
        }),
    }
}

fn leaf_branch_golden_root(leaf_index: u64) -> [u8; SHA384_DIGEST_BYTES] {
    match leaf_index {
        6 => [
            0x81, 0x10, 0xbb, 0x2a, 0x89, 0xa0, 0xec, 0x82, 0xba, 0x8a, 0x05, 0x97, 0xa2, 0xe8,
            0x1f, 0x27, 0xff, 0x32, 0xd2, 0x1a, 0x20, 0x5d, 0xe4, 0x98, 0x86, 0x40, 0xb6, 0x09,
            0x24, 0x77, 0x7e, 0xdc, 0x98, 0x24, 0x8c, 0xe7, 0x28, 0x80, 0xf8, 0xd9, 0x76, 0xda,
            0x7a, 0x58, 0xc3, 0x11, 0x84, 0xee,
        ],
        7 => [
            0xf1, 0xc9, 0xf4, 0xb1, 0xc7, 0xb7, 0x68, 0xd5, 0xa1, 0x62, 0x24, 0x85, 0x1d, 0x8b,
            0x95, 0x12, 0x0e, 0xa1, 0x3f, 0x42, 0x74, 0x2a, 0x08, 0xd0, 0xa3, 0x28, 0x41, 0xdf,
            0x74, 0x49, 0x91, 0x4f, 0x9d, 0x61, 0xdc, 0x5b, 0x5c, 0xd1, 0xeb, 0xc2, 0x46, 0x76,
            0x23, 0xc5, 0xcf, 0x19, 0xed, 0x86,
        ],
        _ => panic!("only the two canonical direction fixtures have a golden root"),
    }
}

#[test]
fn note_leaf_preimage_has_the_core_framing() {
    let preimage = note_leaf_preimage(fixture());
    assert_eq!(preimage.len(), NOTE_LEAF_PREIMAGE_BYTES);
    assert_eq!(
        &preimage[..2],
        &(NOTE_LEAF_DOMAIN.len() as u16).to_be_bytes()
    );
    assert_eq!(&preimage[2..2 + NOTE_LEAF_DOMAIN.len()], NOTE_LEAF_DOMAIN);
    assert_eq!(
        note_leaf_hash_reference(fixture()),
        [
            0x97, 0x79, 0xb2, 0x28, 0x71, 0x70, 0x5e, 0xb0, 0x2d, 0xf4, 0x15, 0xae, 0xe6, 0x19,
            0xc6, 0x94, 0x1c, 0xf2, 0xd0, 0x43, 0x8a, 0xb2, 0xab, 0x19, 0xb8, 0x7f, 0x82, 0xc0,
            0x30, 0xa7, 0xf7, 0x14, 0x7f, 0xf8, 0xaf, 0x00, 0x79, 0x78, 0xd0, 0x1b, 0xc1, 0x6d,
            0x69, 0x61, 0xcb, 0x13, 0xaf, 0x4c,
        ]
    );
}

#[test]
fn note_leaf_circuit_binds_all_private_leaf_fields() {
    let witness = fixture();
    assert_circuit_digest(witness);

    let mut changed_index = witness;
    changed_index.leaf_index ^= 1;
    assert_circuit_digest(changed_index);
    assert_ne!(
        note_leaf_hash_reference(changed_index),
        note_leaf_hash_reference(witness)
    );

    let mut changed_commitment = witness;
    changed_commitment.note_commitment[0] ^= 1;
    assert_circuit_digest(changed_commitment);
    assert_ne!(
        note_leaf_hash_reference(changed_commitment),
        note_leaf_hash_reference(witness)
    );

    let mut changed_capsule = witness;
    changed_capsule.capsule_digest[47] ^= 1;
    assert_circuit_digest(changed_capsule);
    assert_ne!(
        note_leaf_hash_reference(changed_capsule),
        note_leaf_hash_reference(witness)
    );

    let mut changed_lineage = witness;
    changed_lineage.creation_lineage_commitment[23] ^= 1;
    assert_circuit_digest(changed_lineage);
    assert_ne!(
        note_leaf_hash_reference(changed_lineage),
        note_leaf_hash_reference(witness)
    );
}

#[test]
fn note_leaf_circuit_handles_nonuniform_bytes_and_index_edges() {
    assert_circuit_digest(NoteLeafWitness {
        leaf_index: 0,
        note_commitment: std::array::from_fn(|index| index as u8),
        capsule_digest: std::array::from_fn(|index| 0xff_u8.wrapping_sub(index as u8)),
        creation_lineage_commitment: std::array::from_fn(|index| (index as u8).wrapping_mul(11)),
    });
    assert_circuit_digest(NoteLeafWitness {
        leaf_index: u64::MAX,
        note_commitment: std::array::from_fn(|index| (index as u8).wrapping_mul(17)),
        capsule_digest: std::array::from_fn(|index| (index as u8).wrapping_mul(29)),
        creation_lineage_commitment: std::array::from_fn(|index| (index as u8).wrapping_mul(43)),
    });
}

#[test]
fn note_leaf_topology_matches_the_concrete_assignment() {
    let assignment = build_note_leaf_assignment(fixture()).0;
    let topology = build_note_leaf_topology();
    assert_eq!(assignment.circuit(), topology.circuit());
}

#[test]
fn note_branch_preimage_has_the_core_framing() {
    let preimage = note_branch_preimage(branch_fixture());
    assert_eq!(preimage.len(), NOTE_BRANCH_PREIMAGE_BYTES);
    assert_eq!(
        &preimage[..2],
        &(NOTE_BRANCH_DOMAIN.len() as u16).to_be_bytes()
    );
    assert_eq!(
        &preimage[2..2 + NOTE_BRANCH_DOMAIN.len()],
        NOTE_BRANCH_DOMAIN
    );
    assert_eq!(
        note_branch_hash_reference(branch_fixture()),
        [
            0xab, 0x41, 0x25, 0x95, 0x73, 0xbc, 0x8d, 0xc9, 0xf7, 0x48, 0x2c, 0x11, 0x36, 0xdc,
            0x14, 0x2f, 0x16, 0xb9, 0xcb, 0xe4, 0xd0, 0x0d, 0x98, 0xdf, 0xd6, 0x77, 0x16, 0x6d,
            0x70, 0xc6, 0x84, 0x2d, 0x02, 0xc3, 0x5f, 0x58, 0x95, 0x25, 0x22, 0x1a, 0x8d, 0x20,
            0x2b, 0x00, 0xe5, 0xe3, 0x80, 0xd3,
        ]
    );
}

#[test]
fn note_branch_circuit_binds_private_children_and_order() {
    let witness = branch_fixture();
    assert_branch_circuit_digest(witness);

    let mut changed_left = witness;
    changed_left.left[0] ^= 1;
    assert_branch_circuit_digest(changed_left);
    assert_ne!(
        note_branch_hash_reference(changed_left),
        note_branch_hash_reference(witness)
    );

    let mut changed_right = witness;
    changed_right.right[47] ^= 1;
    assert_branch_circuit_digest(changed_right);
    assert_ne!(
        note_branch_hash_reference(changed_right),
        note_branch_hash_reference(witness)
    );

    let reversed = NoteBranchWitness {
        height: witness.height,
        left: witness.right,
        right: witness.left,
    };
    assert_branch_circuit_digest(reversed);
    assert_ne!(
        note_branch_hash_reference(reversed),
        note_branch_hash_reference(witness)
    );
}

#[test]
fn note_branch_topology_matches_the_fixed_height_assignment() {
    let witness = branch_fixture();
    let assignment = build_note_branch_assignment(witness).0;
    let topology = build_note_branch_topology(witness.height);
    assert_eq!(assignment.circuit(), topology.circuit());
}

#[test]
fn one_level_note_membership_has_core_compatible_golden_vectors() {
    for leaf_index in [6, 7] {
        assert_eq!(
            note_leaf_branch_root_reference(leaf_branch_fixture(leaf_index)),
            leaf_branch_golden_root(leaf_index)
        );
    }
}

#[test]
fn one_level_note_membership_circuit_binds_the_private_index_direction() {
    let left = leaf_branch_fixture(6);
    let right = leaf_branch_fixture(7);
    assert_leaf_branch_circuit_root(left, leaf_branch_golden_root(6));
    assert_leaf_branch_circuit_root(right, leaf_branch_golden_root(7));
    assert_ne!(
        note_leaf_branch_root_reference(left),
        note_leaf_branch_root_reference(right),
        "the private index changes both the leaf hash and the canonical branch side"
    );
}

#[test]
fn one_level_note_membership_topology_matches_the_fixed_height_assignment() {
    let witness = leaf_branch_fixture(6);
    let assignment = build_note_leaf_branch_assignment(witness).0;
    let topology = build_note_leaf_branch_topology(witness.height);
    assert_eq!(assignment.circuit(), topology.circuit());
}

#[test]
fn fixed_depth_membership_binds_all_64_siblings_and_index_directions() {
    let witness = membership_fixture();
    let root = note_membership_root_reference(witness);
    assert_eq!(NOTE_TREE_MEMBERSHIP_LEVELS, 64);

    // These positions cover the first, an interior, and the final branch.
    // Mutating any one must change the fixed-depth root.
    for level in [0, 1, 17, 42, NOTE_TREE_MEMBERSHIP_LEVELS - 1] {
        let mut altered = witness;
        altered.siblings[level][level % SHA384_DIGEST_BYTES] ^= 1;
        assert_ne!(note_membership_root_reference(altered), root);
    }

    // The index is absorbed by the leaf hash and independently selects
    // every branch side.  Edge bits make an off-by-one direction bug
    // observable at both ends of the 64-level path.
    for bit in [0, 1, 31, 62, 63] {
        let mut altered = witness;
        altered.leaf.leaf_index ^= 1_u64 << bit;
        assert_ne!(note_membership_root_reference(altered), root);
    }

    let mut reordered = witness;
    reordered.siblings.swap(0, NOTE_TREE_MEMBERSHIP_LEVELS - 1);
    assert_ne!(note_membership_root_reference(reordered), root);
}

#[test]
fn fixed_depth_membership_matches_the_explicit_core_branch_iteration() {
    let witness = membership_fixture();
    let mut expected = note_leaf_hash_reference(witness.leaf);
    let mut index = witness.leaf.leaf_index;
    for (level, sibling) in witness.siblings.into_iter().enumerate() {
        let height = u8::try_from(level + 1).expect("fixed tree depth fits u8");
        expected = if index & 1 == 0 {
            note_branch_hash_reference(NoteBranchWitness {
                height,
                left: expected,
                right: sibling,
            })
        } else {
            note_branch_hash_reference(NoteBranchWitness {
                height,
                left: sibling,
                right: expected,
            })
        };
        index >>= 1;
    }
    assert_eq!(index, 0, "the fixed witness consumes all 64 index bits");
    assert_eq!(note_membership_root_reference(witness), expected);
}

#[test]
#[ignore = "candidate-backend qualification: constrains all 64 SHA-384 membership branches"]
fn fixed_depth_membership_circuit_matches_the_host_reference() {
    let witness = membership_fixture();
    let expected_root = note_membership_root_reference(witness);
    let (assignment, claim) = build_note_membership_assignment(witness);
    assignment.validate_circuit();
    assert_eq!(decode_claim(&assignment, claim), expected_root);

    let topology = build_note_membership_topology();
    assert_eq!(assignment.circuit(), topology.circuit());
}

fn assert_circuit_digest(witness: NoteLeafWitness) {
    let (assignment, claim) = build_note_leaf_assignment(witness);
    assignment.validate_circuit();
    assert_eq!(
        decode_claim(&assignment, claim),
        note_leaf_hash_reference(witness)
    );
}

fn assert_branch_circuit_digest(witness: NoteBranchWitness) {
    let (assignment, claim) = build_note_branch_assignment(witness);
    assignment.validate_circuit();
    assert_eq!(
        decode_claim(&assignment, claim),
        note_branch_hash_reference(witness)
    );
}

fn assert_leaf_branch_circuit_root(
    witness: NoteLeafBranchWitness,
    expected_root: [u8; SHA384_DIGEST_BYTES],
) {
    let (assignment, claim) = build_note_leaf_branch_assignment(witness);
    assignment.validate_circuit();
    assert_eq!(decode_claim(&assignment, claim), expected_root);
}

#[test]
fn boolean_byte_boundary_rejects_a_non_boolean_handle() {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let mut byte: Byte = constant_bytes(&mut context, &[0])[0];
    let non_boolean = M31Wrapper::<QM31>::from_m31(M31::from(2_u32))
        .guess(&mut context)
        .raw()
        .to_owned();
    byte[0] = non_boolean;
    require_boolean_bytes(&mut context, &[byte]);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    assert!(!context.finalize(false).is_circuit_valid());
}
