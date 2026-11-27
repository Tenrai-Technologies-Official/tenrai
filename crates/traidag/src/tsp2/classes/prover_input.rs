//! Canonical local ENTER and EXIT prover inputs. They contain note openings
//! or creation secrets and are zeroized on drop.

use zeroize::Zeroizing;

use super::{
    Tsp2RecipientRegistryBundleState, Tsp2StateRecord,
    class_statement::{Tsp2ClassPrefix, Tsp2EnterStatement, Tsp2ExitStatement},
    prover_input::{
        Tsp2ProverOutput, Tsp2ProverRecipient, Tsp2ProverSource, anchor, output, recipient, source,
    },
    resource::Tsp2ResourceSchedule,
};
use tenrai_primitives::Hash384;

/// The format of an ENTER's prover input.
pub(crate) const TSP2_ENTER_INPUT_FORMAT: &str = "tenrai-tsp2-enter-input-1";
/// The format of an EXIT's prover input.
pub(crate) const TSP2_EXIT_INPUT_FORMAT: &str = "tenrai-tsp2-exit-input-1";

/// The statement fields every class shares.
fn prefix_fields(
    prefix: &Tsp2ClassPrefix,
    record: &mut serde_json::Map<String, serde_json::Value>,
) {
    let anchor = prefix.anchor;
    let fields = serde_json::json!({
        "rules_hash": hex::encode(prefix.rules_hash.as_bytes()),
        "protocol_version": prefix.protocol_version,
        "suite_binding_digest": hex::encode(prefix.suite_binding_digest.as_bytes()),
        "resource_schedule_digest": hex::encode(prefix.resource_schedule_digest.as_bytes()),
        "valid_from_height": prefix.valid_from_height,
        "valid_until_height": prefix.valid_until_height,
        "fee_atoms": prefix.fee_atoms.to_string(),
        "intent_nonce": hex::encode(prefix.intent_nonce),
        "anchor": {
            "height": anchor.height(),
            "cut_id": hex::encode(anchor.cut_id().as_bytes()),
            "state_root": hex::encode(anchor.state_root().as_bytes()),
        },
    });
    if let serde_json::Value::Object(fields) = fields {
        record.extend(fields);
    }
}

fn finish(record: serde_json::Value) -> Zeroizing<String> {
    Zeroizing::new(
        serde_json::to_string_pretty(&record).expect("the prover input serializes") + "\n",
    )
}

/// Writes the prover input of the ENTER `statement`, its outputs in statement order with the note
/// ids the statement's intent gives them.
pub(crate) fn tsp2_enter_prover_input(
    predecessor: &Tsp2StateRecord,
    registry: &Tsp2RecipientRegistryBundleState,
    statement: &Tsp2EnterStatement,
    note_ids: &[Hash384],
    schedule: Tsp2ResourceSchedule,
    outputs: &[Tsp2ProverOutput<'_>],
) -> Zeroizing<String> {
    let outputs: Vec<serde_json::Value> = outputs
        .iter()
        .zip(note_ids)
        .zip(statement.outputs())
        .map(|((prover_output, note_id), public)| output(prover_output, *note_id, *public))
        .collect();
    let mut enter = serde_json::Map::new();
    prefix_fields(statement.prefix(), &mut enter);
    enter.extend(
        [
            ("statement", hex::encode(statement.canonical_bytes()).into()),
            (
                "statement_digest",
                hex::encode(statement.digest().as_bytes()).into(),
            ),
            (
                "resource_schedule",
                hex::encode(schedule.canonical_bytes()).into(),
            ),
            (
                "entered_atoms",
                statement.entered_atoms().to_string().into(),
            ),
            (
                "inputs_digest",
                hex::encode(statement.inputs_digest().as_bytes()).into(),
            ),
            ("outputs", outputs.into()),
        ]
        .map(|(name, value): (&str, serde_json::Value)| (name.to_owned(), value)),
    );
    finish(serde_json::json!({
        "format": TSP2_ENTER_INPUT_FORMAT,
        "chain_id": hex::encode(predecessor.chain_id().as_bytes()),
        "expected_private_state_root": hex::encode(predecessor.extension().root().as_bytes()),
        "anchor": anchor(predecessor, registry),
        "note_tree_root": hex::encode(predecessor.private_note_log_state().note_tree().tree_root().as_bytes()),
        "enter": enter,
    }))
}

/// Writes the prover input of the EXIT `statement` for the account whose record is `sender`,
/// spending `sources` in the statement's ascending nullifier order.
pub(crate) fn tsp2_exit_prover_input(
    predecessor: &Tsp2StateRecord,
    registry: &Tsp2RecipientRegistryBundleState,
    owner_secret: &[u8; 32],
    sender: &Tsp2ProverRecipient<'_>,
    sources: &[Tsp2ProverSource<'_>],
    statement: &Tsp2ExitStatement,
) -> Zeroizing<String> {
    let mut exit = serde_json::Map::new();
    prefix_fields(statement.prefix(), &mut exit);
    exit.extend(
        [
            ("statement", hex::encode(statement.canonical_bytes()).into()),
            (
                "statement_digest",
                hex::encode(statement.digest().as_bytes()).into(),
            ),
            ("amount_atoms", statement.amount_atoms().to_string().into()),
            (
                "destination",
                hex::encode(statement.destination().as_bytes()).into(),
            ),
        ]
        .map(|(name, value): (&str, serde_json::Value)| (name.to_owned(), value)),
    );
    finish(serde_json::json!({
        "format": TSP2_EXIT_INPUT_FORMAT,
        "chain_id": hex::encode(predecessor.chain_id().as_bytes()),
        "expected_private_state_root": hex::encode(predecessor.extension().root().as_bytes()),
        "owner_authorization_secret": hex::encode(owner_secret),
        "recipient_membership": recipient(sender),
        "anchor": anchor(predecessor, registry),
        "sources": sources.iter().map(source).collect::<Vec<_>>(),
        "exit": exit,
    }))
}
