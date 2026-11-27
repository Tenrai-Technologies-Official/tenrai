//! The TSP-2 anchor and the recipient-membership grammar.

use crate::hash::sha384::{SHA384_DIGEST_BYTES, domain_hash_reference};

pub(crate) const TREE_DEPTH: usize = 64;
pub(crate) const OWNER_SPEND_LOCK_BYTES: usize = 41;
pub(crate) const ML_KEM768_PUBLIC_KEY_BYTES: usize = 1_184;
pub(crate) const RECIPIENT_RECORD_BYTES: usize =
    2 + ML_KEM768_PUBLIC_KEY_BYTES + SHA384_DIGEST_BYTES;
// The recipient log hashes the serialized state as one framed part.
// Use explicit wire offsets so the generic circuit
// and the fixed SHA batch commit to the same bytes.
pub(crate) const RECIPIENT_LOG_ROOT_OFFSET: usize = 2 + SHA384_DIGEST_BYTES + 2;
pub(crate) const RECIPIENT_LOG_CURSOR_OFFSET: usize =
    RECIPIENT_LOG_ROOT_OFFSET + SHA384_DIGEST_BYTES;
pub(crate) const RECIPIENT_LOG_STATE_BYTES: usize =
    RECIPIENT_LOG_CURSOR_OFFSET + 16 + TREE_DEPTH * SHA384_DIGEST_BYTES;

const NOTE_TREE_STATE_VERSION: u16 = 2;
const PRIVATE_NOTE_LOG_STATE_VERSION: u16 = 2;
const RECIPIENT_RECORD_LOG_STATE_VERSION: u16 = 1;
const RECIPIENT_RECORD_LOG_LEAF_VERSION: u16 = 1;
const RECIPIENT_RECORD_VERSION: u16 = 1;
const RECIPIENT_REGISTRY_BUNDLE_VERSION: u16 = 1;
const STATE_EXTENSION_FORMAT_VERSION: u16 = 4;

pub(crate) const NOTE_TREE_STATE_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_STATE_V4_LINEAGE_V1";
pub(crate) const PRIVATE_NOTE_LOG_STATE_DOMAIN: &[u8] = b"TRAI_TSP2_PRIVATE_NOTE_LOG_V4_STATE";
pub(crate) const RECIPIENT_RECORD_LOG_STATE_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_STATE_V1";
pub(crate) const RECIPIENT_REGISTRY_BUNDLE_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_REGISTRY_V4_BUNDLE_V1";
pub(crate) const STATE_EXTENSION_ROOT_DOMAIN: &[u8] = b"TRAI_TSP2_STATE_EXTENSION_ROOT_V4";
pub(crate) const RECIPIENT_REGISTRY_KEY_DOMAIN: &[u8] = b"TRAI_TSP2_RECIPIENT_KEY_V1";
pub(crate) const RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN: &[u8] = b"TRAI_TSP2_RECIPIENT_RECORD_V1";
pub(crate) const RECIPIENT_RECORD_LOG_LEAF_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_LEAF_V1";
pub(crate) const RECIPIENT_RECORD_LOG_BRANCH_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_BRANCH_V1";

const NOTE_TREE_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_NOTE_TREE_DESCRIPTOR_V4_LINEAGE_V1";
const PRIVATE_NOTE_LOG_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_PRIVATE_NOTE_LOG_V4_DESCRIPTOR_V3";
const RECIPIENT_RECORD_LOG_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_RECORD_LOG_V4_DESCRIPTOR_V1";
const RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_REGISTRY_V4_DESCRIPTOR_V1";

const NOTE_TREE_DESCRIPTOR: &[u8] = b"TSP2-NOTE-TREE-DESCRIPTOR\x00\
descriptor_version:u16be=2\x00\
tree:append-only-binary-merkle\x00\
depth:u8be=64\x00\
leaf:version:u16be+index:u64be+note_commitment:hash384+capsule_digest:hash384+creation_lineage_commitment:hash384\x00\
empty_leaf:version:u16be\x00\
branch:version:u16be+height:u8be+left:hash384+right:hash384\x00\
state:version:u16be+descriptor_digest:hash384+depth:u8be+frontier_nodes:u8be+tree_root:hash384+next_leaf_index:u128be+frontier:[64]hash384\x00\
frontier:canonical-left-completed-subtrees;unused-levels=empty-subtree-hash\x00\
leaf_index:private-circuit-witness-not-wire-or-public-source-reference\x00";

const PRIVATE_NOTE_LOG_DESCRIPTOR: &[u8] = b"TSP2-PRIVATE-NOTE-LOG-DESCRIPTOR\x00\
descriptor_version:u16be=3\x00\
note_tree:exact_v4_append_only_note_commitment_and_capsule_digest_and_creation_lineage_commitment_tree+transitively_bound_descriptor_digest\x00\
recovery_entry:index:u64be+note_commitment:hash384+capsule_digest:hash384+creation_lineage(version:u16be+admission_anchor_height:u64be+admission_anchor_digest:hash384+suite_binding_digest:hash384)\x00\
segment:fixed_binary_merkle+entries:u16be=256+contiguous_global_indices\x00\
manifest:append_only_sealed_segments_mmr+tail_segment+cursor\x00\
recovery:complete_prefix_scan_must_match_cursor_and_manifest_state;partial_scan_is_not_zero_balance\x00\
privacy:spends_publish_only_nullifiers;no_source_leaf_or_segment_coordinate_on_wire\x00\
activation:rules_with_private_transfers\x00";

const RECIPIENT_RECORD_LOG_DESCRIPTOR: &[u8] = b"TSP2-RECIPIENT-RECORD-LOG-DESCRIPTOR\x00\
descriptor_version:u16be=1\x00\
tree:append-only-binary-merkle\x00\
depth:u8be=64\x00\
leaf:version:u16be+record_index:u64be+owner_lock41+recipient_record_v1\x00\
recipient_record_v1:version:u16be+ml_kem_768_public_key+owner_auth_commitment_hash384\x00\
empty_leaf:version:u16be\x00\
branch:leaf_version:u16be+height:u8be+left:hash384+right:hash384\x00\
state:version:u16be+descriptor_digest:hash384+depth:u8be+frontier_nodes:u8be+tree_root:hash384+next_record_index:u128be+frontier:[64]hash384+full_cursor_frontier63_equals_tree_root\x00\
membership:private_record_index+owner_lock41+recipient_record_v1+siblings:[64]hash384\x00\
index:never_wire_or_public_source_reference\x00";

const RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR: &[u8] = b"TSP2-RECIPIENT-REGISTRY-V4-DESCRIPTOR\x00\
descriptor_version:u16be=1\x00\
index:keyed_patricia_owner_lock_to_recipient_record_v1\x00\
index_role:registration_absence_and_exactly_once_immutable_owner_record\x00\
record_log:append_only_fixed_depth_64_recipient_record_log_v4\x00\
record_log_role:only_zk_recipient_membership_source\x00\
record_log_leaf:record_index+owner_lock41+recipient_record_v1\x00\
transition:authorized_registration_updates_index_and_record_log_atomically\x00\
registration_mlkem768:canonical_key+all_9_transposed_matrix_entries_have_256_fips_samplentt_coefficients_in_5_shake128_blocks\x00\
samplentt:rho=last32_key_bytes+shake128(rho||row_u8||column_u8)+rate168+prefix840+parse_3_bytes_as_two_le12_candidates+accept_lt3329_in_order\x00\
bundle_root:version+descriptor_digest+index_root+record_log_state_commitment\x00\
state:version:u16be+descriptor_digest:hash384+index_root:hash384+recipient_record_log_state\x00\
finality:only_complete_locally_finalized_v4_extension_may_select_bundle_root\x00\
activation:rules_with_private_transfers\x00";

/// One private membership path for the immutable recipient record selected by
/// a source or output.  Its index and path never enter the public statement.
#[derive(Clone, Copy)]
pub(crate) struct RecipientMembershipWitness {
    pub(crate) record_index: u64,
    pub(crate) owner_spend_lock: [u8; OWNER_SPEND_LOCK_BYTES],
    pub(crate) ml_kem768_public_key: [u8; ML_KEM768_PUBLIC_KEY_BYTES],
    pub(crate) owner_authorization_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) siblings: [[u8; SHA384_DIGEST_BYTES]; TREE_DEPTH],
}

impl RecipientMembershipWitness {
    pub(crate) const fn zero() -> Self {
        Self {
            record_index: 0,
            owner_spend_lock: [0; OWNER_SPEND_LOCK_BYTES],
            ml_kem768_public_key: [0; ML_KEM768_PUBLIC_KEY_BYTES],
            owner_authorization_commitment: [0; SHA384_DIGEST_BYTES],
            siblings: [[0; SHA384_DIGEST_BYTES]; TREE_DEPTH],
        }
    }
}

/// The private, finalized state material that binds source note membership
/// and recipient membership to the statement's historic `private_state_root`.
///
/// The fixed state encodings are kept private: the verifier sees the public
/// statement's root, never a source location, registry record index, or
/// frontier node.
#[derive(Clone, Copy)]
pub(crate) struct AnchorWitness {
    pub(crate) note_tree_cursor: u128,
    pub(crate) note_tree_frontier: [[u8; SHA384_DIGEST_BYTES]; TREE_DEPTH],
    pub(crate) recovery_log_state_commitment: [u8; SHA384_DIGEST_BYTES],
    pub(crate) recipient_registry_index_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) recipient_record_log_cursor: u128,
    pub(crate) recipient_record_log_frontier: [[u8; SHA384_DIGEST_BYTES]; TREE_DEPTH],
    pub(crate) permanent_nullifier_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) inbox_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) compute_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) source_recipients: [RecipientMembershipWitness; 2],
    pub(crate) output_recipients: [RecipientMembershipWitness; 2],
}

impl AnchorWitness {
    pub(crate) const fn zero() -> Self {
        Self {
            note_tree_cursor: 0,
            note_tree_frontier: [[0; SHA384_DIGEST_BYTES]; TREE_DEPTH],
            recovery_log_state_commitment: [0; SHA384_DIGEST_BYTES],
            recipient_registry_index_root: [0; SHA384_DIGEST_BYTES],
            recipient_record_log_cursor: 0,
            recipient_record_log_frontier: [[0; SHA384_DIGEST_BYTES]; TREE_DEPTH],
            permanent_nullifier_root: [0; SHA384_DIGEST_BYTES],
            inbox_root: [0; SHA384_DIGEST_BYTES],
            compute_root: [0; SHA384_DIGEST_BYTES],
            source_recipients: [RecipientMembershipWitness::zero(); 2],
            output_recipients: [RecipientMembershipWitness::zero(); 2],
        }
    }
}

pub(crate) fn note_tree_descriptor_digest() -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(NOTE_TREE_DESCRIPTOR_DOMAIN, &[NOTE_TREE_DESCRIPTOR])
}

pub(crate) fn private_note_log_descriptor_digest() -> [u8; SHA384_DIGEST_BYTES] {
    let note_tree_descriptor = note_tree_descriptor_digest();
    domain_hash_reference(
        PRIVATE_NOTE_LOG_DESCRIPTOR_DOMAIN,
        &[PRIVATE_NOTE_LOG_DESCRIPTOR, &note_tree_descriptor],
    )
}

pub(crate) fn recipient_record_log_descriptor_digest() -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        RECIPIENT_RECORD_LOG_DESCRIPTOR_DOMAIN,
        &[RECIPIENT_RECORD_LOG_DESCRIPTOR],
    )
}

pub(crate) fn recipient_registry_descriptor_digest() -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR_DOMAIN,
        &[RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR],
    )
}

pub(crate) fn recipient_record_bytes(
    membership: &RecipientMembershipWitness,
) -> [u8; RECIPIENT_RECORD_BYTES] {
    let mut bytes = [0; RECIPIENT_RECORD_BYTES];
    bytes[..2].copy_from_slice(&RECIPIENT_RECORD_VERSION.to_be_bytes());
    let key_end = 2 + ML_KEM768_PUBLIC_KEY_BYTES;
    bytes[2..key_end].copy_from_slice(&membership.ml_kem768_public_key);
    bytes[key_end..].copy_from_slice(&membership.owner_authorization_commitment);
    bytes
}

pub(crate) fn recipient_map_key_reference(
    owner_spend_lock: &[u8; OWNER_SPEND_LOCK_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(RECIPIENT_REGISTRY_KEY_DOMAIN, &[owner_spend_lock])
}

pub(crate) fn recipient_record_digest_reference(
    membership: &RecipientMembershipWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let key = recipient_map_key_reference(&membership.owner_spend_lock);
    let record = recipient_record_bytes(membership);
    domain_hash_reference(
        RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
        &[&membership.owner_spend_lock, &key, &record],
    )
}

pub(crate) fn recipient_record_leaf_reference(
    membership: &RecipientMembershipWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let record = recipient_record_bytes(membership);
    domain_hash_reference(
        RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
        &[
            &RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
            &membership.record_index.to_be_bytes(),
            &membership.owner_spend_lock,
            &record,
        ],
    )
}

pub(crate) fn recipient_record_membership_root_reference(
    membership: &RecipientMembershipWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let mut current = recipient_record_leaf_reference(membership);
    for (level, sibling) in membership.siblings.iter().enumerate() {
        let height = u8::try_from(level + 1).expect("fixed TSP-2 record-log height fits u8");
        let (left, right) = if (membership.record_index >> level) & 1 == 0 {
            (current, *sibling)
        } else {
            (*sibling, current)
        };
        current = recipient_record_branch_reference(height, left, right);
    }
    current
}

pub(crate) fn recipient_record_branch_reference(
    height: u8,
    left: [u8; SHA384_DIGEST_BYTES],
    right: [u8; SHA384_DIGEST_BYTES],
) -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
        &[
            &RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
            &[height],
            &left,
            &right,
        ],
    )
}

pub(crate) fn note_tree_state_parts(
    note_tree_root: [u8; SHA384_DIGEST_BYTES],
    anchor: &AnchorWitness,
) -> Vec<Vec<u8>> {
    vec![
        NOTE_TREE_STATE_VERSION.to_be_bytes().to_vec(),
        note_tree_descriptor_digest().to_vec(),
        vec![u8::try_from(TREE_DEPTH).expect("fixed TSP-2 tree depth fits u8")],
        vec![u8::try_from(TREE_DEPTH).expect("fixed TSP-2 frontier count fits u8")],
        note_tree_root.to_vec(),
        anchor.note_tree_cursor.to_be_bytes().to_vec(),
        flatten_frontier(&anchor.note_tree_frontier),
    ]
}

pub(crate) fn private_note_log_state_parts(
    note_tree_state_commitment: [u8; SHA384_DIGEST_BYTES],
    anchor: &AnchorWitness,
) -> Vec<Vec<u8>> {
    vec![
        PRIVATE_NOTE_LOG_STATE_VERSION.to_be_bytes().to_vec(),
        private_note_log_descriptor_digest().to_vec(),
        note_tree_state_commitment.to_vec(),
        anchor.recovery_log_state_commitment.to_vec(),
    ]
}

pub(crate) fn recipient_record_log_state_parts(
    record_log_root: [u8; SHA384_DIGEST_BYTES],
    anchor: &AnchorWitness,
) -> Vec<Vec<u8>> {
    let mut bytes = Vec::with_capacity(RECIPIENT_LOG_STATE_BYTES);
    bytes.extend_from_slice(&RECIPIENT_RECORD_LOG_STATE_VERSION.to_be_bytes());
    bytes.extend_from_slice(&recipient_record_log_descriptor_digest());
    bytes.push(u8::try_from(TREE_DEPTH).expect("fixed TSP-2 tree depth fits u8"));
    bytes.push(u8::try_from(TREE_DEPTH).expect("fixed TSP-2 frontier count fits u8"));
    bytes.extend_from_slice(&record_log_root);
    bytes.extend_from_slice(&anchor.recipient_record_log_cursor.to_be_bytes());
    bytes.extend_from_slice(&flatten_frontier(&anchor.recipient_record_log_frontier));
    assert_eq!(bytes.len(), RECIPIENT_LOG_STATE_BYTES);
    vec![bytes]
}

pub(crate) fn recipient_registry_bundle_parts(
    record_log_state_commitment: [u8; SHA384_DIGEST_BYTES],
    anchor: &AnchorWitness,
) -> Vec<Vec<u8>> {
    vec![
        RECIPIENT_REGISTRY_BUNDLE_VERSION.to_be_bytes().to_vec(),
        recipient_registry_descriptor_digest().to_vec(),
        anchor.recipient_registry_index_root.to_vec(),
        record_log_state_commitment.to_vec(),
    ]
}

pub(crate) fn state_extension_parts(
    private_note_log_state_commitment: [u8; SHA384_DIGEST_BYTES],
    recipient_registry_bundle_root: [u8; SHA384_DIGEST_BYTES],
    anchor: &AnchorWitness,
) -> Vec<Vec<u8>> {
    let mut bytes = Vec::with_capacity(2 + (5 * SHA384_DIGEST_BYTES));
    bytes.extend_from_slice(&STATE_EXTENSION_FORMAT_VERSION.to_be_bytes());
    bytes.extend_from_slice(&private_note_log_state_commitment);
    bytes.extend_from_slice(&anchor.permanent_nullifier_root);
    bytes.extend_from_slice(&anchor.inbox_root);
    bytes.extend_from_slice(&recipient_registry_bundle_root);
    bytes.extend_from_slice(&anchor.compute_root);
    vec![bytes]
}

/// Reconstructs the complete TSP-2 extension root from a private anchor witness. This is used only
/// to construct and test fixed witnesses; the selected direct AIR must constrain the same five
/// hashes separately.
pub(crate) fn state_extension_root_reference(
    note_tree_root: [u8; SHA384_DIGEST_BYTES],
    record_log_root: [u8; SHA384_DIGEST_BYTES],
    anchor: &AnchorWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let note_tree_state = domain_hash_parts(
        NOTE_TREE_STATE_DOMAIN,
        note_tree_state_parts(note_tree_root, anchor),
    );
    let private_note_log = domain_hash_parts(
        PRIVATE_NOTE_LOG_STATE_DOMAIN,
        private_note_log_state_parts(note_tree_state, anchor),
    );
    let record_log_state = domain_hash_parts(
        RECIPIENT_RECORD_LOG_STATE_DOMAIN,
        recipient_record_log_state_parts(record_log_root, anchor),
    );
    let registry_bundle = domain_hash_parts(
        RECIPIENT_REGISTRY_BUNDLE_DOMAIN,
        recipient_registry_bundle_parts(record_log_state, anchor),
    );
    domain_hash_parts(
        STATE_EXTENSION_ROOT_DOMAIN,
        state_extension_parts(private_note_log, registry_bundle, anchor),
    )
}

fn domain_hash_parts(domain: &[u8], parts: Vec<Vec<u8>>) -> [u8; SHA384_DIGEST_BYTES] {
    let slices = parts.iter().map(Vec::as_slice).collect::<Vec<_>>();
    domain_hash_reference(domain, &slices)
}

fn flatten_frontier(frontier: &[[u8; SHA384_DIGEST_BYTES]; TREE_DEPTH]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(TREE_DEPTH * SHA384_DIGEST_BYTES);
    for node in frontier {
        bytes.extend_from_slice(node);
    }
    bytes
}

#[cfg(test)]
mod tests;
