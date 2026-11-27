//! Decode the wallet's `tenrai-tsp2-prover-input-1` transfer record.
//! Check the field widths, note openings and authenticated paths before proving.

use serde_json::Value;

use crate::hash::sha384::{NoteLeafWitness, NoteMembershipWitness, SHA384_DIGEST_BYTES};
use crate::relation::anchor::{AnchorWitness, RecipientMembershipWitness};
use crate::relation::source_leaf::{
    OWNER_AUTHORIZATION_SECRET_BYTES, ReceivedSourceContext, SourceSpendWitness,
    source_from_opening, source_nullifier_reference,
};

/// The format name of the record this module reads.
pub const PROVER_INPUT_FORMAT: &str = "tenrai-tsp2-prover-input-1";

const CAPSULE_BYTES: usize = 1420;
const OPENING_BYTES: usize = 240;

pub(crate) fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, String> {
    value
        .get(name)
        .ok_or_else(|| format!("the prover input has no field {name}"))
}

pub(crate) fn hex<const N: usize>(value: &Value, name: &str) -> Result<[u8; N], String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{name} is not a hex string"))?;
    if text.len() != 2 * N
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!("{name} is not {N} bytes of lowercase hexadecimal"));
    }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
            .map_err(|_| format!("{name} is not hex"))?;
    }
    Ok(bytes)
}

pub(crate) fn hashes<const N: usize>(
    value: &Value,
    name: &str,
) -> Result<[[u8; SHA384_DIGEST_BYTES]; N], String> {
    let entries = value
        .as_array()
        .ok_or_else(|| format!("{name} is not a list"))?;
    if entries.len() != N {
        return Err(format!("{name} has {} entries, not {N}", entries.len()));
    }
    let mut out = [[0; SHA384_DIGEST_BYTES]; N];
    for (index, entry) in entries.iter().enumerate() {
        out[index] = hex(entry, name)?;
    }
    Ok(out)
}

pub(crate) fn count(value: &Value, name: &str) -> Result<u64, String> {
    value
        .as_u64()
        .ok_or_else(|| format!("{name} is not a count"))
}

pub(crate) fn decimal(value: &Value, name: &str) -> Result<u128, String> {
    value
        .as_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| format!("{name} is not a decimal amount"))
}

pub(crate) fn recipient(record: &Value, name: &str) -> Result<RecipientMembershipWitness, String> {
    Ok(RecipientMembershipWitness {
        record_index: count(field(record, "record_index")?, name)?,
        owner_spend_lock: hex(field(record, "owner_spend_lock")?, name)?,
        ml_kem768_public_key: hex(field(record, "ml_kem768_public_key")?, name)?,
        owner_authorization_commitment: hex(
            field(record, "owner_authorization_commitment")?,
            name,
        )?,
        siblings: hashes(field(record, "siblings")?, name)?,
    })
}

/// The anchor's note-log and registry state below its TSP-2 root, as the record states it.
pub(crate) fn anchor(data: &Value) -> Result<AnchorWitness, String> {
    let mut anchor = AnchorWitness::zero();
    anchor.note_tree_cursor = decimal(field(data, "note_tree_cursor")?, "note_tree_cursor")?;
    anchor.note_tree_frontier = hashes(field(data, "note_tree_frontier")?, "note_tree_frontier")?;
    anchor.recovery_log_state_commitment = hex(
        field(data, "recovery_log_state_commitment")?,
        "recovery_log_state_commitment",
    )?;
    anchor.recipient_registry_index_root = hex(
        field(data, "recipient_registry_index_root")?,
        "recipient_registry_index_root",
    )?;
    anchor.recipient_record_log_cursor = decimal(
        field(data, "recipient_record_log_cursor")?,
        "recipient_record_log_cursor",
    )?;
    anchor.recipient_record_log_frontier = hashes(
        field(data, "recipient_record_log_frontier")?,
        "recipient_record_log_frontier",
    )?;
    anchor.permanent_nullifier_root = hex(
        field(data, "permanent_nullifier_root")?,
        "permanent_nullifier_root",
    )?;
    anchor.inbox_root = hex(field(data, "inbox_root")?, "inbox_root")?;
    anchor.compute_root = hex(field(data, "compute_root")?, "compute_root")?;
    Ok(anchor)
}

/// The wallet's source notes, opened with its own keys, and the anchor they are proven against.
pub(crate) struct Sources<const N: usize> {
    pub(crate) sources: [SourceSpendWitness; N],
    pub(crate) anchor: AnchorWitness,
    pub(crate) chain_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) private_state_root: [u8; SHA384_DIGEST_BYTES],
}

/// Refuses an output whose stated commitment or capsule digest is not the one the witness rebuilt.
pub(crate) fn require_output_digests(
    entry: &Value,
    index: usize,
    commitment: [u8; SHA384_DIGEST_BYTES],
    capsule_digest: [u8; SHA384_DIGEST_BYTES],
) -> Result<(), String> {
    if hex::<SHA384_DIGEST_BYTES>(field(entry, "note_commitment")?, "note_commitment")?
        != commitment
    {
        return Err(format!(
            "output {index} has another note commitment than the input states"
        ));
    }
    if hex::<SHA384_DIGEST_BYTES>(field(entry, "capsule_digest")?, "capsule_digest")?
        != capsule_digest
    {
        return Err(format!(
            "output {index} has another capsule digest than the input states"
        ));
    }
    Ok(())
}

/// The `N` source notes from the openings the wallet decrypted, in ascending nullifier order;
/// `note_links` and `record_links` are fresh random values for the internal path links.
pub(crate) fn sources<const N: usize>(
    input: &Value,
    note_links: [[u8; 32]; N],
    record_links: [[u8; 32]; N],
) -> Result<Sources<N>, String> {
    let owner_secret: [u8; OWNER_AUTHORIZATION_SECRET_BYTES] = hex(
        field(input, "owner_authorization_secret")?,
        "owner_authorization_secret",
    )?;
    let sender = recipient(
        field(input, "recipient_membership")?,
        "recipient_membership",
    )?;

    let mut anchor = anchor(field(input, "anchor")?)?;
    anchor.source_recipients = [sender; 2];

    let chain_id = hex(field(input, "chain_id")?, "chain_id")?;
    let private_state_root = hex(
        field(input, "expected_private_state_root")?,
        "expected_private_state_root",
    )?;
    let entries = field(input, "sources")?
        .as_array()
        .ok_or("sources is not a list")?;
    if entries.len() != N {
        return Err(format!(
            "the input spends {} notes, this circuit {N}",
            entries.len()
        ));
    }
    let mut opened = Vec::with_capacity(N);
    for (index, source) in entries.iter().enumerate() {
        let membership = NoteMembershipWitness {
            leaf: NoteLeafWitness {
                leaf_index: count(field(source, "leaf_index")?, "leaf_index")?,
                note_commitment: hex(field(source, "note_commitment")?, "note_commitment")?,
                capsule_digest: hex(field(source, "capsule_digest")?, "capsule_digest")?,
                creation_lineage_commitment: hex(
                    field(source, "creation_lineage_commitment")?,
                    "creation_lineage_commitment",
                )?,
            },
            siblings: hashes(field(source, "note_siblings")?, "note_siblings")?,
        };
        let context = ReceivedSourceContext {
            chain_id,
            expected_private_state_root: private_state_root,
            anchor,
            membership,
            recipient_membership: sender,
            creation_admission_anchor_height: count(
                field(source, "creation_admission_anchor_height")?,
                "creation_admission_anchor_height",
            )?,
            creation_admission_anchor_digest: hex(
                field(source, "creation_admission_anchor_digest")?,
                "creation_admission_anchor_digest",
            )?,
            note_segment_input_link_blinding: note_links[index],
            recipient_segment_input_link_blinding: record_links[index],
        };
        let capsule: [u8; CAPSULE_BYTES] = hex(field(source, "capsule")?, "capsule")?;
        let opening: [u8; OPENING_BYTES] = hex(field(source, "note_opening")?, "note_opening")?;
        let note = source_from_opening(&capsule, &opening, &owner_secret, context)
            .map_err(|_| format!("source {index} is not the wallet's note under this anchor"))?;
        let nullifier: [u8; SHA384_DIGEST_BYTES] =
            hex(field(source, "expected_nullifier")?, "expected_nullifier")?;
        if source_nullifier_reference(note) != nullifier {
            return Err(format!(
                "source {index} has another nullifier than the input states"
            ));
        }
        opened.push(note);
    }
    let sources: [SourceSpendWitness; N] = opened.try_into().map_err(|_| "the source count")?;
    if sources
        .windows(2)
        .any(|pair| source_nullifier_reference(pair[0]) >= source_nullifier_reference(pair[1]))
    {
        return Err("the sources are not in ascending nullifier order".into());
    }
    Ok(Sources {
        sources,
        anchor,
        chain_id,
        private_state_root,
    })
}
