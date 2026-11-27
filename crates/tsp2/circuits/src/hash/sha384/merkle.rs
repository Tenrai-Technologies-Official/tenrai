use super::*;

/// Constrains one TSP-2 leaf-to-parent membership step and returns the private parent-root bytes. A
/// composed the relation can consume the same bytes without first turning them into a separate
/// public claim.
pub(crate) fn constrain_note_leaf_branch_root<Value: IValue>(
    context: &mut Context<Value>,
    witness: NoteLeafBranchWitness,
) -> Vec<Byte> {
    let leaf_index = private_bytes(context, &witness.leaf.leaf_index.to_be_bytes());
    let note_commitment = private_bytes(context, &witness.leaf.note_commitment);
    let capsule_digest = private_bytes(context, &witness.leaf.capsule_digest);
    let creation_lineage_commitment =
        private_bytes(context, &witness.leaf.creation_lineage_commitment);
    constrain_note_leaf_branch_root_from_parts(
        context,
        &leaf_index,
        &note_commitment,
        &capsule_digest,
        &creation_lineage_commitment,
        witness.height,
        &witness.sibling,
    )
}

/// Derive the private membership root. Reuse the leaf's index handles for all
/// 64 branch selectors.
pub(crate) fn constrain_note_membership_root<Value: IValue>(
    context: &mut Context<Value>,
    witness: NoteMembershipWitness,
) -> Vec<Byte> {
    let leaf_index = private_bytes(context, &witness.leaf.leaf_index.to_be_bytes());
    let note_commitment = private_bytes(context, &witness.leaf.note_commitment);
    let capsule_digest = private_bytes(context, &witness.leaf.capsule_digest);
    let creation_lineage_commitment =
        private_bytes(context, &witness.leaf.creation_lineage_commitment);
    constrain_note_membership_root_from_parts(
        context,
        &leaf_index,
        &note_commitment,
        &capsule_digest,
        &creation_lineage_commitment,
        &witness.siblings,
    )
}

/// Derive the private leaf hash from the opening handles for segment zero.
pub(crate) fn constrain_note_leaf_hash_from_parts<Value: IValue>(
    context: &mut Context<Value>,
    leaf_index: &[Byte],
    note_commitment: &[Byte],
    capsule_digest: &[Byte],
    creation_lineage_commitment: &[Byte],
) -> Vec<Byte> {
    assert_eq!(leaf_index.len(), 8);
    assert_eq!(note_commitment.len(), SHA384_DIGEST_BYTES);
    assert_eq!(capsule_digest.len(), SHA384_DIGEST_BYTES);
    assert_eq!(creation_lineage_commitment.len(), SHA384_DIGEST_BYTES);
    let version = constant_bytes(context, &NOTE_LEAF_VERSION.to_be_bytes());
    digest_words_to_bytes(note_leaf_digest(
        context,
        &version,
        leaf_index,
        note_commitment,
        capsule_digest,
        creation_lineage_commitment,
    ))
}

/// Constrains a complete fixed-depth TSP-2 membership path from already allocated leaf fields.
pub(crate) fn constrain_note_membership_root_from_parts<Value: IValue>(
    context: &mut Context<Value>,
    leaf_index: &[Byte],
    note_commitment: &[Byte],
    capsule_digest: &[Byte],
    creation_lineage_commitment: &[Byte],
    siblings: &[[u8; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
) -> Vec<Byte> {
    assert_eq!(leaf_index.len(), 8);
    assert_eq!(note_commitment.len(), SHA384_DIGEST_BYTES);
    assert_eq!(capsule_digest.len(), SHA384_DIGEST_BYTES);
    assert_eq!(creation_lineage_commitment.len(), SHA384_DIGEST_BYTES);

    let version = constant_bytes(context, &NOTE_LEAF_VERSION.to_be_bytes());
    let mut current = constrain_note_leaf_hash_from_parts(
        context,
        leaf_index,
        note_commitment,
        capsule_digest,
        creation_lineage_commitment,
    );
    for (level, sibling) in siblings.iter().enumerate() {
        let height = u8::try_from(level + 1).expect("fixed TSP-2 note-tree height fits u8");
        let sibling = private_bytes(context, sibling);
        let direction = leaf_index_direction_bit(leaf_index, height);
        let (left, right) = select_branch_children(context, direction, &current, &sibling);
        let height = constant_bytes(context, &[height]);
        current = digest_words_to_bytes(constrained_domain_hash(
            context,
            NOTE_BRANCH_DOMAIN,
            &[&version, &height, &left, &right],
        ));
    }
    current
}

/// Bind the existing note commitment and lineage handles to the first branch.
pub(crate) fn constrain_note_leaf_branch_root_from_parts<Value: IValue>(
    context: &mut Context<Value>,
    leaf_index: &[Byte],
    note_commitment: &[Byte],
    capsule_digest: &[Byte],
    creation_lineage_commitment: &[Byte],
    height: u8,
    sibling: &[u8; SHA384_DIGEST_BYTES],
) -> Vec<Byte> {
    assert_eq!(leaf_index.len(), 8);
    assert_eq!(note_commitment.len(), SHA384_DIGEST_BYTES);
    assert_eq!(capsule_digest.len(), SHA384_DIGEST_BYTES);
    assert_eq!(creation_lineage_commitment.len(), SHA384_DIGEST_BYTES);
    let version = constant_bytes(context, &NOTE_LEAF_VERSION.to_be_bytes());
    let leaf = note_leaf_digest(
        context,
        &version,
        leaf_index,
        note_commitment,
        capsule_digest,
        creation_lineage_commitment,
    );
    let sibling = private_bytes(context, sibling);
    let direction = leaf_index_direction_bit(leaf_index, height);
    let leaf = digest_words_to_bytes(leaf);
    let (left, right) = select_branch_children(context, direction, &leaf, &sibling);
    let height = constant_bytes(context, &[height]);
    let root = constrained_domain_hash(
        context,
        NOTE_BRANCH_DOMAIN,
        &[&version, &height, &left, &right],
    );
    digest_words_to_bytes(root)
}

pub(super) fn note_leaf_digest<Value: IValue>(
    context: &mut Context<Value>,
    version: &[Byte],
    leaf_index: &[Byte],
    note_commitment: &[Byte],
    capsule_digest: &[Byte],
    creation_lineage_commitment: &[Byte],
) -> DigestWords {
    constrained_domain_hash(
        context,
        NOTE_LEAF_DOMAIN,
        &[
            version,
            leaf_index,
            note_commitment,
            capsule_digest,
            creation_lineage_commitment,
        ],
    )
}

pub(super) fn note_branch_direction_from_leaf_index(leaf_index: u64, height: u8) -> bool {
    assert!(
        (1..=NOTE_TREE_LEVELS).contains(&height),
        "TSP-2 note-tree branch height must be in 1..=64"
    );
    ((leaf_index >> u32::from(height - 1)) & 1) == 1
}

/// Returns the private low-to-high branch-direction bit from an eight-byte big-endian TSP-2 tree
/// index. Both note and recipient-record trees use this fixed-width index convention.
pub(crate) fn u64_be_direction_bit(index: &[Byte], height: u8) -> Bit {
    assert_eq!(index.len(), 8);
    assert!(
        (1..=NOTE_TREE_LEVELS).contains(&height),
        "TSP-2 note-tree branch height must be in 1..=64"
    );
    let level = usize::from(height - 1);
    let byte = 7 - (level / 8);
    let bit = 7 - (level % 8);
    index[byte][bit]
}

fn leaf_index_direction_bit(leaf_index: &[Byte], height: u8) -> Bit {
    u64_be_direction_bit(leaf_index, height)
}

/// Selects canonical left/right branch children from a private direction bit.
/// It is shared by the fixed TSP-2 note and recipient-record membership paths.
pub(crate) fn select_branch_children<Value: IValue>(
    context: &mut Context<Value>,
    direction: Bit,
    leaf: &[Byte],
    sibling: &[Byte],
) -> (Vec<Byte>, Vec<Byte>) {
    assert_eq!(leaf.len(), SHA384_DIGEST_BYTES);
    assert_eq!(sibling.len(), SHA384_DIGEST_BYTES);
    let left = leaf
        .iter()
        .zip(sibling)
        .map(|(leaf, sibling)| {
            std::array::from_fn(|bit| bit_choose(context, direction, sibling[bit], leaf[bit]))
        })
        .collect();
    let right = leaf
        .iter()
        .zip(sibling)
        .map(|(leaf, sibling)| {
            std::array::from_fn(|bit| bit_choose(context, direction, leaf[bit], sibling[bit]))
        })
        .collect();
    (left, right)
}

pub(crate) fn domain_hash_preimage(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(
        &u16::try_from(domain.len())
            .expect("fixed SHA-384 domain fits u16")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(
        &u64::try_from(parts.len())
            .expect("fixed SHA-384 part count fits u64")
            .to_be_bytes(),
    );
    for part in parts {
        bytes.extend_from_slice(
            &u64::try_from(part.len())
                .expect("fixed SHA-384 part length fits u64")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(part);
    }
    bytes
}

pub(super) fn constrained_domain_hash<Value: IValue>(
    context: &mut Context<Value>,
    domain: &[u8],
    parts: &[&[Byte]],
) -> DigestWords {
    let mut message = Vec::new();
    append_constant_bytes(
        context,
        &mut message,
        &u16::try_from(domain.len())
            .expect("fixed SHA-384 domain fits u16")
            .to_be_bytes(),
    );
    append_constant_bytes(context, &mut message, domain);
    append_constant_bytes(
        context,
        &mut message,
        &u64::try_from(parts.len())
            .expect("fixed SHA-384 part count fits u64")
            .to_be_bytes(),
    );
    for part in parts {
        append_constant_bytes(
            context,
            &mut message,
            &u64::try_from(part.len())
                .expect("fixed SHA-384 part length fits u64")
                .to_be_bytes(),
        );
        message.extend_from_slice(part);
    }
    sha384(context, &message)
}

/// Constrain a domain-separated SHA-384 digest inside the enclosing relation.
/// Keep the 48 digest bytes private.
pub(crate) fn constrained_domain_hash_bytes<Value: IValue>(
    context: &mut Context<Value>,
    domain: &[u8],
    parts: &[&[Byte]],
) -> Vec<Byte> {
    digest_words_to_bytes(constrained_domain_hash(context, domain, parts))
}

/// Constrains a domain-separated SHA-384 digest and returns its canonical eight-slot claim
/// representation.
pub(crate) fn constrained_domain_hash_claim<Value: IValue>(
    context: &mut Context<Value>,
    domain: &[u8],
    parts: &[&[Byte]],
) -> [Var; N_RESERVED] {
    let digest = constrained_domain_hash(context, domain, parts);
    digest_words_to_claim(context, digest)
}

/// Host-side reference for a domain-separated SHA-384 digest used by a matching constrained the
/// relation.
pub(crate) fn domain_hash_reference(domain: &[u8], parts: &[&[u8]]) -> [u8; SHA384_DIGEST_BYTES] {
    // Stream the framing into the hash to avoid copying private witness bytes.
    let mut digest = Sha384::new();
    digest.update(
        u16::try_from(domain.len())
            .expect("fixed SHA-384 domain fits u16")
            .to_be_bytes(),
    );
    digest.update(domain);
    digest.update(
        u64::try_from(parts.len())
            .expect("fixed SHA-384 part count fits u64")
            .to_be_bytes(),
    );
    for part in parts {
        digest.update(
            u64::try_from(part.len())
                .expect("fixed SHA-384 part length fits u64")
                .to_be_bytes(),
        );
        digest.update(part);
    }
    digest.finalize().into()
}

pub(super) fn append_constant_bytes<Value: IValue>(
    context: &mut Context<Value>,
    destination: &mut Vec<Byte>,
    bytes: &[u8],
) {
    destination.extend(constant_bytes(context, bytes));
}

/// Allocates fixed-width private bytes once for a composed the relation.
pub(crate) fn private_bytes<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[u8],
) -> Vec<Byte> {
    bytes
        .iter()
        .copied()
        .map(|byte| private_byte(context, byte))
        .collect()
}

/// Requires every supplied byte handle to be a canonical vector of Boolean bits.
pub(crate) fn require_boolean_bytes<Value: IValue>(context: &mut Context<Value>, bytes: &[Byte]) {
    for byte in bytes {
        for bit in byte {
            require_bit(context, *bit);
        }
    }
}

/// Allocates a private big-endian `u16` once as boolean bytes and returns the range-bounded limb
/// consumed by the balance relation with those same bits. This avoids a second, unbound encoding in
/// compositions.
pub(crate) fn private_u16_be<Value: IValue>(
    context: &mut Context<Value>,
    value: u16,
) -> (U16Wrapper<Var>, [Byte; 2]) {
    let bytes: [Byte; 2] = private_bytes(context, &value.to_be_bytes())
        .try_into()
        .expect("a u16 has exactly two bytes");
    (constrained_u16_be_from_bytes(context, &bytes), bytes)
}

/// Pack two constrained big-endian bytes as a `u16`. Reuse statement byte
/// handles when the balance relation needs their value.
pub(crate) fn constrained_u16_be_from_bytes<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[Byte; 2],
) -> U16Wrapper<Var> {
    U16Wrapper::new_unsafe(pack_u16_be(context, bytes))
}

/// Allocates fixed-width constants for a composed the relation.
pub(crate) fn constant_bytes<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[u8],
) -> Vec<Byte> {
    bytes
        .iter()
        .copied()
        .map(|byte| constant_byte(context, byte))
        .collect()
}

pub(super) fn private_byte<Value: IValue>(context: &mut Context<Value>, value: u8) -> Byte {
    std::array::from_fn(|bit| private_bit(context, (value & (1 << (7 - bit))) != 0))
}

pub(super) fn constant_byte<Value: IValue>(context: &mut Context<Value>, value: u8) -> Byte {
    std::array::from_fn(|bit| constant_bit(context, (value & (1 << (7 - bit))) != 0))
}

pub(super) fn private_bit<Value: IValue>(context: &mut Context<Value>, value: bool) -> Bit {
    let bit = M31Wrapper::<Value>::from_m31(M31::from(u32::from(value))).guess(context);
    let raw = *bit.raw();
    require_bit(context, raw);
    raw
}

pub(super) fn constant_bit<Value: IValue>(context: &mut Context<Value>, value: bool) -> Bit {
    M31Wrapper::const_m31(context, M31::from(u32::from(value)))
        .raw()
        .to_owned()
}

fn require_bit<Value: IValue>(context: &mut Context<Value>, bit: Bit) {
    context.require_boolean_once(bit);
}

/// Both inputs must already be scalar Boolean wires.
pub(crate) fn bit_xor<Value: IValue>(context: &mut Context<Value>, left: Bit, right: Bit) -> Bit {
    // On Boolean inputs, (left - right)^2 is exactly left XOR right.
    let difference = eval!(context, (left) - (right));
    eval!(context, (difference) * (difference))
}

/// Return XOR and its shared AND product for the carry equation.
pub(super) fn bit_xor_with_product<Value: IValue>(
    context: &mut Context<Value>,
    left: Bit,
    right: Bit,
) -> (Bit, Bit) {
    let xor = bit_xor(context, left, right);
    let product = eval!(context, (left) * (right));
    (xor, product)
}

pub(super) fn bit_choose<Value: IValue>(
    context: &mut Context<Value>,
    x: Bit,
    y: Bit,
    z: Bit,
) -> Bit {
    // The Boolean selector `z + x * (y - z)` needs one multiplication.
    let y_minus_z = eval!(context, (y) - (z));
    let selected_delta = eval!(context, (x) * (y_minus_z));
    eval!(context, (z) + (selected_delta))
}

pub(super) fn bit_majority<Value: IValue>(
    context: &mut Context<Value>,
    a: Bit,
    b: Bit,
    c: Bit,
) -> Bit {
    // The Boolean terms `a & b` and `c & (a XOR b)` are disjoint.
    // Their sum gives the SHA-512 majority bit using the existing XOR product.
    let (a_xor_b, a_and_b) = bit_xor_with_product(context, a, b);
    let c_when_different = eval!(context, (c) * (a_xor_b));
    eval!(context, (a_and_b) + (c_when_different))
}
