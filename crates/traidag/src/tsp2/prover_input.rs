//! Canonical local TRANSFER prover input. It contains the owner secret,
//! spent openings and output construction secrets. Zeroize it on drop.

use zeroize::Zeroizing;

use super::{
    Tsp2NoteNullifier, Tsp2PublicTransferOutput, Tsp2RecipientRecord,
    Tsp2RecipientRegistryBundleState, Tsp2StateRecord,
    capsule::{TSP2_CAPSULE_BYTES, Tsp2Capsule, Tsp2CapsuleConstructionWitness},
    note_opening::TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES,
    private_note_log::Tsp2PrivateNoteLogEntry,
    relation::Tsp2TransferRelationContext,
    resource::Tsp2ResourceSchedule,
};
use tenrai_primitives::{Hash384, SpendLock};

/// The format name the prover reads.
pub(crate) const TSP2_PROVER_INPUT_FORMAT: &str = "tenrai-tsp2-prover-input-1";
const NONCE_OFFSET: usize = 4 + 48 + 1088;
const NONCE_BYTES: usize = 24;
const _: () = assert!(NONCE_OFFSET + NONCE_BYTES < TSP2_CAPSULE_BYTES);

/// One note the account spends: its log entry, its note-tree path, its capsule and the plaintext the
/// wallet decrypted from it.
pub(crate) struct Tsp2ProverSource<'a> {
    pub(crate) leaf_index: u64,
    pub(crate) entry: &'a Tsp2PrivateNoteLogEntry,
    pub(crate) siblings: &'a [Hash384],
    pub(crate) capsule: &'a Tsp2Capsule,
    pub(crate) opening: &'a [u8; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES],
    pub(crate) nullifier: Tsp2NoteNullifier,
}

/// A recipient record and its path in the record log.
pub(crate) struct Tsp2ProverRecipient<'a> {
    pub(crate) record_index: u64,
    pub(crate) owner: SpendLock,
    pub(crate) record: &'a Tsp2RecipientRecord,
    pub(crate) siblings: &'a [Hash384],
}

/// One output the wallet sealed with `Tsp2Capsule::seal_for_proving` to `recipient`.
pub(crate) struct Tsp2ProverOutput<'a> {
    pub(crate) value_atoms: u128,
    pub(crate) note_blinding: [u8; 32],
    pub(crate) recipient: Tsp2ProverRecipient<'a>,
    pub(crate) capsule: &'a Tsp2Capsule,
    pub(crate) construction: &'a Tsp2CapsuleConstructionWitness,
}

fn hashes(path: &[Hash384]) -> Vec<String> {
    path.iter()
        .map(|hash| hex::encode(hash.as_bytes()))
        .collect()
}

pub(super) fn recipient(recipient: &Tsp2ProverRecipient<'_>) -> serde_json::Value {
    serde_json::json!({
        "record_index": recipient.record_index,
        "owner_spend_lock": hex::encode(recipient.owner.as_bytes()),
        "ml_kem768_public_key": hex::encode(recipient.record.ml_kem_public_key()),
        "owner_authorization_commitment": hex::encode(recipient.record.owner_auth_commitment().as_hash384().as_bytes()),
        "siblings": hashes(recipient.siblings),
    })
}

/// The anchor's note-log and registry state below its TSP-2 root.
pub(super) fn anchor(
    predecessor: &Tsp2StateRecord,
    registry: &Tsp2RecipientRegistryBundleState,
) -> serde_json::Value {
    let note_log = predecessor.private_note_log_state();
    let note_state = note_log.note_tree();
    let record_state = registry.record_log_state();
    let extension = predecessor.extension();
    serde_json::json!({
        "note_tree_cursor": note_state.next_leaf_index().to_string(),
        "note_tree_frontier": hashes(note_state.frontier()),
        "recovery_log_state_commitment": hex::encode(note_log.recovery_log().state_commitment().as_bytes()),
        "recipient_registry_index_root": hex::encode(registry.index_root().as_bytes()),
        "recipient_record_log_cursor": record_state.next_record_index().to_string(),
        "recipient_record_log_frontier": hashes(record_state.frontier()),
        "permanent_nullifier_root": hex::encode(extension.permanent_nullifier_root().as_bytes()),
        "inbox_root": hex::encode(extension.inbox_root().as_bytes()),
        "compute_root": hex::encode(extension.compute_root().as_bytes()),
    })
}

/// One note the account spends, with the plaintext it decrypted.
pub(super) fn source(source: &Tsp2ProverSource<'_>) -> serde_json::Value {
    let lineage = source.entry.creation_lineage();
    let lineage_bytes = lineage.canonical_bytes();
    serde_json::json!({
        "leaf_index": source.leaf_index,
        "note_commitment": hex::encode(source.entry.note_commitment().as_bytes()),
        "capsule_digest": hex::encode(source.entry.capsule_digest().as_bytes()),
        "creation_lineage_commitment": hex::encode(lineage.commitment().as_bytes()),
        "creation_admission_anchor_height": lineage.admission_anchor_height(),
        "creation_admission_anchor_digest": hex::encode(&lineage_bytes[10..58]),
        "note_siblings": hashes(source.siblings),
        "capsule": hex::encode(source.capsule.canonical_bytes()),
        "note_opening": hex::encode(source.opening),
        "expected_nullifier": hex::encode(source.nullifier.as_hash384().as_bytes()),
    })
}

/// One output with the seed and nonce its capsule was sealed with.
pub(super) fn output(
    output: &Tsp2ProverOutput<'_>,
    note_id: Hash384,
    public: Tsp2PublicTransferOutput,
) -> serde_json::Value {
    let capsule = output.capsule.canonical_bytes();
    serde_json::json!({
        "value_atoms": output.value_atoms.to_string(),
        "note_id": hex::encode(note_id.as_bytes()),
        "note_blinding": hex::encode(output.note_blinding),
        "encapsulation_seed": hex::encode(output.construction.encapsulation_seed()),
        "nonce": hex::encode(&capsule[NONCE_OFFSET..NONCE_OFFSET + NONCE_BYTES]),
        "note_commitment": hex::encode(public.note_commitment().as_bytes()),
        "capsule_digest": hex::encode(public.capsule_digest().as_bytes()),
        "capsule": hex::encode(capsule),
        "recipient_membership": recipient(&output.recipient),
    })
}

/// Writes the prover input of the transfer `relation` describes, for the sender `sender` spending
/// `sources` to `outputs`, in the statement's output order.
#[allow(clippy::too_many_arguments)]
pub(crate) fn tsp2_prover_input(
    predecessor: &Tsp2StateRecord,
    registry: &Tsp2RecipientRegistryBundleState,
    owner_secret: &[u8; 32],
    sender: &Tsp2ProverRecipient<'_>,
    sources: [Tsp2ProverSource<'_>; 2],
    relation: &Tsp2TransferRelationContext,
    schedule: Tsp2ResourceSchedule,
    outputs: [Tsp2ProverOutput<'_>; 2],
) -> Zeroizing<String> {
    let sources: Vec<serde_json::Value> = sources.iter().map(source).collect();
    let statement = relation.statement();
    let anchor_fields = statement.anchor();
    let outputs: Vec<serde_json::Value> = outputs
        .iter()
        .enumerate()
        .map(|(index, prover_output)| {
            output(
                prover_output,
                relation.outputs()[index].note_id(),
                statement.outputs()[index],
            )
        })
        .collect();
    let record = serde_json::json!({
        "format": TSP2_PROVER_INPUT_FORMAT,
        "chain_id": hex::encode(predecessor.chain_id().as_bytes()),
        "expected_private_state_root": hex::encode(predecessor.extension().root().as_bytes()),
        "owner_authorization_secret": hex::encode(owner_secret),
        "recipient_membership": recipient(sender),
        "anchor": anchor(predecessor, registry),
        "sources": sources,
        "transfer": {
            "statement": hex::encode(statement.canonical_bytes()),
            "statement_digest": hex::encode(statement.digest().as_bytes()),
            "resource_schedule": hex::encode(schedule.canonical_bytes()),
            "resource_schedule_digest": hex::encode(schedule.digest().as_bytes()),
            "rules_hash": hex::encode(statement.rules_hash().as_bytes()),
            "protocol_version": statement.protocol_version(),
            "suite_binding_digest": hex::encode(statement.suite_binding_digest().as_bytes()),
            "valid_from_height": statement.valid_from_height(),
            "valid_until_height": statement.valid_until_height(),
            "fee_atoms": statement.public_fee_atoms().to_string(),
            "intent_nonce": hex::encode(statement.intent_nonce().as_bytes()),
            "anchor": {
                "height": anchor_fields.height(),
                "cut_id": hex::encode(anchor_fields.cut_id().as_bytes()),
                "state_root": hex::encode(anchor_fields.state_root().as_bytes()),
            },
            "outputs": outputs,
        },
    });
    Zeroizing::new(
        serde_json::to_string_pretty(&record).expect("the prover input serializes") + "\n",
    )
}
