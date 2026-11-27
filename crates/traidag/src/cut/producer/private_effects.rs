//! The transparent side of a cut's ENTERs and EXITs. Each ENTER spends its inputs, which must
//! still be unspent after the cut's work and hold exactly the amount it entered. Each EXIT creates
//! its output at its statement digest, or burns its amount when it pays the burn lock.

use std::collections::BTreeMap;

use tenrai_primitives::{Hash384, SpendLock};

use super::{ProducedCutError, merge_staged_nodes};
use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::NodeReader;
use crate::state::StagedNodeReader;
use crate::tsp2::chain::Tsp2CutOutcome;
use crate::{EmissionAccounting, OutPoint, UtxoMap, UtxoRecord, UtxoSource};

/// Applies the transparent effects of `outcome` to `utxos` and stages the nodes of the update.
pub(super) fn apply_private_effects<R>(
    utxos: UtxoMap,
    base: &R,
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
    outcome: &Tsp2CutOutcome,
    height: u64,
    accounting: &mut EmissionAccounting,
) -> Result<UtxoMap, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    if outcome.registration_funding().is_empty()
        && outcome.enters().is_empty()
        && outcome.exits().is_empty()
    {
        return Ok(utxos);
    }
    let mut burned = 0_u128;
    let update = {
        let reader = StagedNodeReader::new(base, staged);
        let mut overlay = utxos.overlay(&reader);
        for funding in outcome.registration_funding() {
            if funding.inputs().len() != funding.anchor_inputs().len() {
                return Err(ProducedCutError::PrivateRegistrationFunding);
            }
            let mut spent = 0_u128;
            for (outpoint, expected) in funding.inputs().iter().zip(funding.anchor_inputs()) {
                let record = overlay
                    .remove(*outpoint)?
                    .ok_or(ProducedCutError::PrivateRegistrationFunding)?;
                if record.amount() != expected.amount || record.lock() != expected.lock {
                    return Err(ProducedCutError::PrivateRegistrationFunding);
                }
                spent = spent
                    .checked_add(record.amount())
                    .ok_or(ProducedCutError::PrivateRegistrationFunding)?;
            }
            let mut change = 0_u128;
            let transaction = funding.transaction();
            for (index, output) in transaction.body().outputs().iter().enumerate() {
                change = change
                    .checked_add(output.amount)
                    .ok_or(ProducedCutError::PrivateRegistrationFunding)?;
                if output.lock == SpendLock::BURN {
                    burned = burned
                        .checked_add(output.amount)
                        .ok_or(ProducedCutError::PrivateRegistrationFunding)?;
                    continue;
                }
                let output_index = u32::try_from(index)
                    .map_err(|_| ProducedCutError::PrivateRegistrationFunding)?;
                overlay.insert(UtxoRecord::new(
                    OutPoint {
                        transaction_id: transaction.transaction_id(),
                        output_index,
                    },
                    output.amount,
                    output.lock,
                    height,
                    UtxoSource::Regular,
                )?)?;
            }
            if spent.checked_sub(change) != Some(funding.fee_atoms()) {
                return Err(ProducedCutError::PrivateRegistrationFunding);
            }
        }
        for enter in outcome.enters() {
            let mut spent = 0_u128;
            for outpoint in &enter.inputs {
                let record = overlay
                    .remove(*outpoint)?
                    .ok_or(ProducedCutError::PrivateEnterInputs)?;
                spent = spent
                    .checked_add(record.amount())
                    .ok_or(ProducedCutError::PrivateEnterInputs)?;
            }
            if spent != enter.entered_atoms {
                return Err(ProducedCutError::PrivateEnterInputs);
            }
        }
        for exit in outcome.exits() {
            if exit.destination == SpendLock::BURN {
                burned = burned
                    .checked_add(exit.amount_atoms)
                    .ok_or(ProducedCutError::PrivateExitOutputs)?;
                continue;
            }
            let outpoint = OutPoint {
                transaction_id: exit.statement_digest,
                output_index: 0,
            };
            overlay.insert(UtxoRecord::new(
                outpoint,
                exit.amount_atoms,
                exit.destination,
                height,
                UtxoSource::PrivateExit,
            )?)?;
        }
        overlay.finish()?
    };
    merge_staged_nodes(staged, update.nodes())?;
    accounting.burn_outputs(burned)?;
    Ok(utxos.apply(&update)?)
}

/// First-seen sponsor keys are published only when the same candidate spends their inputs.
pub(super) fn apply_registration_keys<R: NodeReader>(
    keys: crate::KeyRegistry,
    base: &R,
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
    outcome: &Tsp2CutOutcome,
) -> Result<crate::KeyRegistry, ProducedCutError> {
    let records: Vec<_> = outcome
        .registration_funding()
        .iter()
        .flat_map(|funding| funding.key_records())
        .collect();
    if records.is_empty() {
        return Ok(keys);
    }
    let failed = |error: crate::KeyRegistryError| {
        ProducedCutError::PrivateRegistrationKeys(error.to_string())
    };
    let nodes = crate::KEY_REGISTRY_SINGLE_INSERT_LIMITS
        .max_nodes
        .checked_mul(records.len())
        .ok_or_else(|| {
            ProducedCutError::PrivateRegistrationKeys("key staging budget overflows".to_owned())
        })?;
    let update = {
        let reader = StagedNodeReader::new(base, staged);
        let mut overlay = keys
            .overlay(
                &reader,
                crate::KeyRegistryOverlayLimits {
                    max_nodes: nodes,
                    max_changes: records.len(),
                },
            )
            .map_err(failed)?;
        for record in records {
            overlay.insert(record.clone()).map_err(failed)?;
        }
        overlay.finish().map_err(failed)?
    };
    merge_staged_nodes(staged, update.nodes())?;
    keys.apply(&update).map_err(failed)
}
