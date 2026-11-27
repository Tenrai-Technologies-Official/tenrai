//! Apply recipient registrations, TRANSFER, ENTER and EXIT in that order.
//! Sort each statement class by digest and append outputs in statement order.

use std::collections::{BTreeMap, BTreeSet};

use tenrai_primitives::{Hash384, SpendLock};
use tenrai_wire::OutPoint;
use thiserror::Error;

use super::{
    TSP2_STATE_EXTENSION_FORMAT_VERSION, Tsp2AdmissionAnchorContext, Tsp2NoteNullifier,
    Tsp2NullifierSet, Tsp2NullifierSetNodeReader, Tsp2NullifierSetOverlayLimits,
    Tsp2NullifierSetUpdate, Tsp2PrivateNoteLogState, Tsp2RecipientRecord, Tsp2RecipientRegistry,
    Tsp2RecipientRegistryBundleState, Tsp2RecipientRegistryNodeReader, Tsp2StateExtension,
    Tsp2StateRecord,
    capsule::{TSP2_CAPSULE_BYTES, Tsp2Capsule},
    class_admission::{
        Tsp2AdmittedEnter, Tsp2AdmittedExit, Tsp2AdmittedRegistration, VerifiedClassProof,
        tsp2_enter_circuit, tsp2_exit_circuit,
    },
    class_statement::Tsp2ClassPrefix,
    lane::Tsp2LaneState,
    note_tree::Tsp2NoteTreeSnapshotAccumulator,
    nullifier_set::{TSP2_NULLIFIER_SET_MAP_CONFIG, TSP2_NULLIFIER_SET_SINGLE_INSERT_LIMITS},
    private_note_log::Tsp2PrivateNoteLogEntry,
    profile::TSP2_MAX_REGISTRATIONS_PER_CUT,
    recipient_registry::{
        TSP2_RECIPIENT_REGISTRY_SINGLE_INSERT_LIMITS, Tsp2RecipientRegistryOverlayLimits,
        Tsp2RecipientRegistryUpdate,
    },
    recipient_registry_bundle::ensure_recipient_sampler_eligible,
    resource::{Tsp2FeeDistribution, Tsp2ResourceSchedule, Tsp2ResourceUsage},
    transition::{
        PreparedTsp2PrivateBatch, Tsp2PreparedBatchLimits,
        Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules,
    },
};
use crate::patricia::released_nodes;
use crate::state::StagedNodeReader;
use tenrai_tsp2_verifier::Tsp2Circuit;

const TREE_LEVELS: usize = 64;
const NULLIFIERS_PER_TRANSFER: usize = 2;
/// How far the walk for the nodes only the set between transfers and EXITs held may go.
const MAX_SUPERSEDED_NODE_WALK: usize = 65_536;

#[derive(Debug, Error)]
pub enum Tsp2CutTransitionError {
    #[error("the registry or lane state is not the predecessor's")]
    PredecessorBinding,
    #[error("the cut has too many private transfers")]
    TooManyTransfers,
    #[error("the cut has too many recipient registrations")]
    TooManyRegistrations,
    #[error("the registry rejected a registration: {0}")]
    Registry(String),
    #[error("the note log rejected an append: {0}")]
    NoteLog(String),
    #[error("the nullifier set rejected an insert: {0}")]
    Nullifiers(String),
    #[error("the private batch was rejected: {0}")]
    Batch(String),
    #[error("the lane total was rejected: {0}")]
    Lane(String),
    #[error("the successor extension was rejected: {0}")]
    Extension(String),
    #[error("an ENTER or EXIT was rejected: {0}")]
    Class(String),
}

/// What one cut's private stage reads.
pub(crate) struct Tsp2CutInput<'a, R> {
    pub(crate) predecessor: &'a Tsp2StateRecord,
    pub(crate) registry: &'a Tsp2RecipientRegistryBundleState,
    pub(crate) lane: Tsp2LaneState,
    pub(crate) reader: &'a R,
    pub(crate) schedule: Tsp2ResourceSchedule,
    pub(crate) registrations: &'a [&'a Tsp2AdmittedRegistration],
    pub(crate) transfers: &'a [Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<'a>],
    pub(crate) enters: &'a [&'a Tsp2AdmittedEnter],
    pub(crate) exits: &'a [&'a Tsp2AdmittedExit],
}

/// The transparent side of one executed ENTER: the outputs it spends and the total they must hold.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2CutEnter {
    pub statement_digest: Hash384,
    pub inputs: Vec<OutPoint>,
    pub entered_atoms: u128,
}

/// The transparent side of one executed EXIT: the output it creates at its statement digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2CutExit {
    pub statement_digest: Hash384,
    pub amount_atoms: u128,
    pub destination: SpendLock,
}

/// One note the cut appends, with the tree rows of its path.
pub(crate) struct Tsp2CutNote {
    pub(crate) leaf_index: u64,
    pub(crate) entry: Tsp2PrivateNoteLogEntry,
    pub(crate) capsule: Tsp2Capsule,
}

/// One record the cut appends to the record log, with the tree rows of its path.
pub(crate) struct Tsp2CutRecord {
    pub(crate) record_index: u64,
    pub(crate) owner: SpendLock,
    pub(crate) record: Tsp2RecipientRecord,
    pub(crate) branch_updates: [(u8, u64, Hash384); TREE_LEVELS],
}

/// The successor TSP-2 state of one cut and every row its install writes.
pub(crate) struct Tsp2CutTransition {
    pub(crate) extension: Tsp2StateExtension,
    pub(crate) note_log: Tsp2PrivateNoteLogState,
    pub(crate) registry: Tsp2RecipientRegistryBundleState,
    pub(crate) lane: Tsp2LaneState,
    pub(crate) notes: Vec<Tsp2CutNote>,
    pub(crate) records: Vec<Tsp2CutRecord>,
    pub(crate) nullifiers: Vec<Tsp2NoteNullifier>,
    pub(crate) nullifier_update: Option<Tsp2NullifierSetUpdate>,
    /// The EXIT nullifiers, inserted on top of the transfers' update.
    pub(crate) exit_nullifier_update: Option<Tsp2NullifierSetUpdate>,
    /// Nodes only the set between the transfers and the EXITs of the cut held.
    pub(crate) superseded_nullifier_nodes: BTreeSet<Hash384>,
    pub(crate) registry_update: Option<Tsp2RecipientRegistryUpdate>,
    pub(crate) executed: Vec<Hash384>,
    pub(crate) burned_fee_atoms: u128,
    pub(crate) distributable_fee_atoms: u128,
    pub(crate) registration_funding: Vec<super::funded_registration::Tsp2CutRegistrationFunding>,
    pub(crate) enters: Vec<Tsp2CutEnter>,
    pub(crate) exits: Vec<Tsp2CutExit>,
}

impl Tsp2CutTransition {
    pub(crate) fn activation() -> Result<Self, Tsp2CutTransitionError> {
        let registry = Tsp2RecipientRegistryBundleState::empty();
        let note_log = Tsp2PrivateNoteLogState::empty();
        let lane = Tsp2LaneState::empty();
        let extension = successor_extension(
            &note_log,
            Tsp2NullifierSet::empty().root(),
            lane,
            &registry,
            crate::disabled_compute_root(),
        )?;
        Ok(Self {
            extension,
            note_log,
            registry,
            lane,
            notes: Vec::new(),
            records: Vec::new(),
            nullifiers: Vec::new(),
            nullifier_update: None,
            exit_nullifier_update: None,
            superseded_nullifier_nodes: BTreeSet::new(),
            registry_update: None,
            executed: Vec::new(),
            burned_fee_atoms: 0,
            distributable_fee_atoms: 0,
            registration_funding: Vec::new(),
            enters: Vec::new(),
            exits: Vec::new(),
        })
    }

    /// Applies the cut's registrations and private batch to the predecessor.
    pub(crate) fn apply<R>(input: Tsp2CutInput<'_, R>) -> Result<Self, Tsp2CutTransitionError>
    where
        R: Tsp2RecipientRegistryNodeReader + Tsp2NullifierSetNodeReader,
    {
        let predecessor_extension = input.predecessor.extension();
        if input.registry.root() != predecessor_extension.recipient_registry_bundle_root()
            || input.lane.root() != predecessor_extension.inbox_root()
        {
            return Err(Tsp2CutTransitionError::PredecessorBinding);
        }
        if input.registrations.len() as u64 > TSP2_MAX_REGISTRATIONS_PER_CUT {
            return Err(Tsp2CutTransitionError::TooManyRegistrations);
        }
        let (registry, records, registry_update) = register(
            input.predecessor,
            input.registry,
            input.reader,
            input.registrations,
        )?;

        let mut appender = NoteAppender::new(input.predecessor.private_note_log_state())?;
        let mut nullifiers = Vec::new();
        let mut nullifier_update = None;
        let mut executed: Vec<Hash384> =
            in_digest_order(input.registrations, |registration| registration.id())?
                .into_iter()
                .map(Tsp2AdmittedRegistration::id)
                .collect();
        let mut seen = SeenOutputs::default();
        let mut usage = Tsp2ResourceUsage::new(0, 0, 0, 0, 0, 0, 0, 0);
        let (mut burned_fee_atoms, mut distributable_fee_atoms) = (0, 0);
        if !input.transfers.is_empty() {
            let prepared = PreparedTsp2PrivateBatch::prepare_schedule_bound(
                input.transfers,
                input.predecessor,
                input.reader,
                batch_limits(input.transfers.len())?,
                input.schedule,
            )
            .map_err(|error| Tsp2CutTransitionError::Batch(error.to_string()))?;
            for transfer in input.transfers {
                usage = add_usage(input.schedule, usage, transfer.resource_usage())?;
            }
            let fees = prepared.fee_distribution();
            burned_fee_atoms = fees.burned_fee_atoms();
            distributable_fee_atoms = fees.distributable_fee_atoms();
            executed.extend_from_slice(prepared.ordered_statement_digests());
            nullifiers.extend_from_slice(prepared.nullifiers());
            seen.nullifiers
                .extend(prepared.nullifiers().iter().copied());
            nullifier_update = Some(prepared.nullifier_update().clone());
            for output in prepared.ordered_outputs() {
                seen.output(output.note_commitment(), output.capsule_digest())?;
                let entry = output
                    .entry()
                    .map_err(|error| Tsp2CutTransitionError::NoteLog(error.to_string()))?;
                appender.append(entry, output.capsule().clone())?;
            }
        }
        let transfer_fee_atoms = burned_fee_atoms
            .checked_add(distributable_fee_atoms)
            .ok_or_else(|| Tsp2CutTransitionError::Lane("the outflow overflows".to_owned()))?;

        let registration_funding =
            in_digest_order(input.registrations, |registration| registration.id())?
                .into_iter()
                .map(Tsp2AdmittedRegistration::effect)
                .collect::<Vec<_>>();
        // These fees come from transparent funding, never from the confidential lane.
        let mut class_fees: Vec<u128> = registration_funding
            .iter()
            .map(|funding| funding.fee_atoms())
            .collect();
        let mut entered_note_atoms = 0_u128;
        let mut enters = Vec::new();
        for enter in in_digest_order(input.enters, |enter| enter.statement_digest())? {
            let statement = enter.statement();
            require_class_execution(
                statement.prefix(),
                enter.admission_context(),
                input.predecessor,
            )?;
            let circuit = tsp2_enter_circuit(statement.outputs().len());
            let proven = bound_usage(enter.proof(), input.schedule, statement.digest(), circuit)?;
            usage = add_usage(input.schedule, usage, proven)?;
            let (_, lineage) = enter.creation().map_err(class_error)?;
            for (output, capsule) in statement.outputs().iter().zip(enter.capsules()) {
                seen.output(output.note_commitment(), output.capsule_digest())?;
                let entry = Tsp2PrivateNoteLogEntry::new(
                    output.note_commitment(),
                    output.capsule_digest(),
                    lineage,
                )
                .map_err(|error| Tsp2CutTransitionError::NoteLog(error.to_string()))?;
                appender.append(entry, capsule.clone())?;
            }
            let notes = enter
                .entered_atoms()
                .checked_sub(enter.fee_atoms())
                .ok_or_else(|| class_error("an ENTER's fee exceeds what it enters"))?;
            entered_note_atoms = entered_note_atoms
                .checked_add(notes)
                .ok_or_else(|| class_error("the entered value overflows"))?;
            class_fees.push(enter.fee_atoms());
            executed.push(enter.statement_digest());
            enters.push(Tsp2CutEnter {
                statement_digest: enter.statement_digest(),
                inputs: enter.inputs().to_vec(),
                entered_atoms: enter.entered_atoms(),
            });
        }

        let mut exit_nullifiers = Vec::new();
        let mut exited_atoms = 0_u128;
        let mut exits = Vec::new();
        for exit in in_digest_order(input.exits, |exit| exit.statement_digest())? {
            let statement = exit.statement();
            require_class_execution(
                statement.prefix(),
                exit.admission_context(),
                input.predecessor,
            )?;
            let circuit = tsp2_exit_circuit(statement.nullifiers().len());
            let proven = bound_usage(exit.proof(), input.schedule, statement.digest(), circuit)?;
            usage = add_usage(input.schedule, usage, proven)?;
            for nullifier in exit.nullifiers() {
                if !seen.nullifiers.insert(*nullifier) {
                    return Err(class_error("a nullifier is spent twice in the cut"));
                }
                exit_nullifiers.push(*nullifier);
            }
            exited_atoms = exit
                .amount_atoms()
                .checked_add(exit.fee_atoms())
                .and_then(|left| exited_atoms.checked_add(left))
                .ok_or_else(|| class_error("the exited value overflows"))?;
            class_fees.push(exit.fee_atoms());
            executed.push(exit.statement_digest());
            exits.push(Tsp2CutExit {
                statement_digest: exit.statement_digest(),
                amount_atoms: exit.amount_atoms(),
                destination: exit.destination(),
            });
        }
        let (exit_nullifier_update, superseded_nullifier_nodes) = insert_exit_nullifiers(
            input.reader,
            nullifier_update.as_ref(),
            predecessor_extension.permanent_nullifier_root(),
            &exit_nullifiers,
        )?;
        nullifiers.extend_from_slice(&exit_nullifiers);

        let class_fee_distribution =
            Tsp2FeeDistribution::checked_aggregate_ordered_effective_envelope_fees(class_fees)
                .map_err(|error| class_error(error.to_string()))?;
        burned_fee_atoms = burned_fee_atoms
            .checked_add(class_fee_distribution.burned_fee_atoms())
            .ok_or_else(|| class_error("the burned fees overflow"))?;
        distributable_fee_atoms = distributable_fee_atoms
            .checked_add(class_fee_distribution.distributable_fee_atoms())
            .ok_or_else(|| class_error("the distributable fees overflow"))?;

        let nullifier_root = exit_nullifier_update
            .as_ref()
            .or(nullifier_update.as_ref())
            .map_or(predecessor_extension.permanent_nullifier_root(), |update| {
                update.root()
            });

        let left = transfer_fee_atoms
            .checked_add(exited_atoms)
            .ok_or_else(|| Tsp2CutTransitionError::Lane("the outflow overflows".to_owned()))?;
        let lane = input
            .lane
            .advance(entered_note_atoms, left)
            .map_err(|error| Tsp2CutTransitionError::Lane(error.to_string()))?;

        let NoteAppender {
            note_log, notes, ..
        } = appender;
        let extension = successor_extension(
            &note_log,
            nullifier_root,
            lane,
            &registry,
            predecessor_extension.compute_root(),
        )?;
        Ok(Self {
            extension,
            note_log,
            registry,
            lane,
            notes,
            records,
            nullifiers,
            nullifier_update,
            exit_nullifier_update,
            superseded_nullifier_nodes,
            registry_update,
            executed,
            burned_fee_atoms,
            distributable_fee_atoms,
            registration_funding,
            enters,
            exits,
        })
    }
}

fn class_error(error: impl ToString) -> Tsp2CutTransitionError {
    Tsp2CutTransitionError::Class(error.to_string())
}

/// The outputs and nullifiers a cut has taken so far; no two statements of one cut share one.
#[derive(Default)]
struct SeenOutputs {
    note_commitments: BTreeSet<Hash384>,
    capsule_digests: BTreeSet<Hash384>,
    nullifiers: BTreeSet<Tsp2NoteNullifier>,
}

impl SeenOutputs {
    fn output(
        &mut self,
        note_commitment: Hash384,
        capsule_digest: Hash384,
    ) -> Result<(), Tsp2CutTransitionError> {
        if !self.note_commitments.insert(note_commitment)
            || !self.capsule_digests.insert(capsule_digest)
        {
            return Err(class_error("an output repeats within the cut"));
        }
        Ok(())
    }
}

/// `items` in the order of their digests, refusing one named twice.
fn in_digest_order<'a, T>(
    items: &[&'a T],
    digest: impl Fn(&T) -> Hash384,
) -> Result<Vec<&'a T>, Tsp2CutTransitionError> {
    let mut ordered = items.to_vec();
    ordered.sort_unstable_by_key(|item| digest(item));
    if ordered
        .windows(2)
        .any(|pair| digest(pair[0]) == digest(pair[1]))
    {
        return Err(class_error("an item is named twice"));
    }
    Ok(ordered)
}

fn add_usage(
    schedule: Tsp2ResourceSchedule,
    current: Tsp2ResourceUsage,
    next: Tsp2ResourceUsage,
) -> Result<Tsp2ResourceUsage, Tsp2CutTransitionError> {
    schedule
        .add_to_cut_usage(current, next)
        .map_err(|error| Tsp2CutTransitionError::Batch(error.to_string()))
}

/// The resources of a verified ENTER or EXIT. The proof must be the one of exactly this statement,
/// verified under the key of the circuit of its shape, and charged under this schedule.
fn bound_usage(
    proof: VerifiedClassProof,
    schedule: Tsp2ResourceSchedule,
    statement_digest: Hash384,
    circuit: Option<Tsp2Circuit>,
) -> Result<Tsp2ResourceUsage, Tsp2CutTransitionError> {
    if proof.statement_digest() != statement_digest || Some(proof.circuit()) != circuit {
        return Err(class_error(
            "the proof is not the one of this statement and circuit",
        ));
    }
    if proof.schedule_digest() != schedule.digest() {
        return Err(class_error(
            "the proof was charged under another resource schedule",
        ));
    }
    Ok(proof.usage())
}

/// The fence a transfer has, for an ENTER or EXIT: the chain, rules and protocol of the
/// predecessor, a candidate height inside the validity window, and the anchor when the predecessor
/// is the anchor's cut.
fn require_class_execution(
    prefix: &Tsp2ClassPrefix,
    admission_context: Tsp2AdmissionAnchorContext,
    predecessor: &Tsp2StateRecord,
) -> Result<(), Tsp2CutTransitionError> {
    if predecessor.chain_id() != prefix.chain_id
        || predecessor.rules_hash() != prefix.rules_hash
        || predecessor.protocol_version() != prefix.protocol_version
    {
        return Err(class_error(
            "the statement belongs to another chain or rule set",
        ));
    }
    let candidate_height = predecessor
        .height()
        .checked_add(1)
        .ok_or_else(|| class_error("the candidate height overflows"))?;
    prefix
        .require_execution_height(candidate_height)
        .map_err(class_error)?;
    let anchor = admission_context.anchor();
    if predecessor.height() == anchor.height()
        && (predecessor.cut_id() != anchor.cut_id()
            || predecessor.state_root() != anchor.state_root()
            || predecessor.extension() != admission_context.extension())
    {
        return Err(class_error(
            "the predecessor at the anchor height is not the anchor",
        ));
    }
    Ok(())
}

/// Inserts the EXIT nullifiers on top of the set the transfers of the cut left. Returns the
/// update and the nodes of that set in between which the final set no longer holds; no state
/// ever names them, so they are not stored.
fn insert_exit_nullifiers<R: Tsp2NullifierSetNodeReader>(
    reader: &R,
    transfers: Option<&Tsp2NullifierSetUpdate>,
    predecessor_root: Hash384,
    nullifiers: &[Tsp2NoteNullifier],
) -> Result<(Option<Tsp2NullifierSetUpdate>, BTreeSet<Hash384>), Tsp2CutTransitionError> {
    if nullifiers.is_empty() {
        return Ok((None, BTreeSet::new()));
    }
    let staged: BTreeMap<Hash384, Vec<u8>> = transfers
        .into_iter()
        .flat_map(|update| update.storage_nodes())
        .map(|(id, bytes)| (id, bytes.to_vec()))
        .collect();
    let base = transfers.map_or(predecessor_root, |update| update.root());
    let staged_reader = StagedNodeReader::new(reader, &staged);
    let set = Tsp2NullifierSet::from_root(base);
    let failed = |error: String| Tsp2CutTransitionError::Nullifiers(error);
    let mut overlay = set
        .overlay(&staged_reader, nullifier_limits(nullifiers.len()))
        .map_err(|error| failed(error.to_string()))?;
    for nullifier in nullifiers {
        overlay
            .insert(*nullifier)
            .map_err(|error| failed(error.to_string()))?;
    }
    let update = overlay
        .finish()
        .map_err(|error| failed(error.to_string()))?;
    // This walk affects local storage only. Keep the nodes if it fails.
    let superseded = if staged.is_empty() {
        BTreeSet::new()
    } else {
        let mut all = staged.clone();
        all.extend(
            update
                .storage_nodes()
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
        released_nodes(
            TSP2_NULLIFIER_SET_MAP_CONFIG,
            &StagedNodeReader::new(reader, &all),
            base,
            update.root(),
            MAX_SUPERSEDED_NODE_WALK,
        )
        .map(|released| {
            released
                .into_iter()
                .filter(|id| staged.contains_key(id))
                .collect()
        })
        .unwrap_or_default()
    };
    Ok((Some(update), superseded))
}

fn successor_extension(
    note_log: &Tsp2PrivateNoteLogState,
    nullifier_root: Hash384,
    lane: Tsp2LaneState,
    registry: &Tsp2RecipientRegistryBundleState,
    compute_root: Hash384,
) -> Result<Tsp2StateExtension, Tsp2CutTransitionError> {
    Tsp2StateExtension::new(
        TSP2_STATE_EXTENSION_FORMAT_VERSION,
        note_log.state_commitment(),
        nullifier_root,
        lane.root(),
        registry.root(),
        compute_root,
    )
    .map_err(|error| Tsp2CutTransitionError::Extension(error.to_string()))
}

type RegisteredRows = (
    Tsp2RecipientRegistryBundleState,
    Vec<Tsp2CutRecord>,
    Option<Tsp2RecipientRegistryUpdate>,
);

/// Applies authorized registrations of this chain and these rules to the keyed index and the
/// record log together, by ascending identifier: their record indices do not depend on which
/// of them a pool received first.
fn register<R: Tsp2RecipientRegistryNodeReader>(
    predecessor: &Tsp2StateRecord,
    registry: &Tsp2RecipientRegistryBundleState,
    reader: &R,
    registrations: &[&Tsp2AdmittedRegistration],
) -> Result<RegisteredRows, Tsp2CutTransitionError> {
    if registrations.is_empty() {
        return Ok((registry.clone(), Vec::new(), None));
    }
    let failed = |error: String| Tsp2CutTransitionError::Registry(error);
    let index = Tsp2RecipientRegistry::from_root(registry.index_root());
    let limits = Tsp2RecipientRegistryOverlayLimits {
        max_nodes: TSP2_RECIPIENT_REGISTRY_SINGLE_INSERT_LIMITS
            .max_nodes
            .saturating_mul(registrations.len()),
        max_changes: registrations.len(),
    };
    let mut overlay = index
        .overlay(reader, limits)
        .map_err(|error| failed(error.to_string()))?;
    let mut record_log = registry.record_log_state().clone();
    let mut records = Vec::with_capacity(registrations.len());
    for registration in in_digest_order(registrations, |registration| registration.id())? {
        registration.require_execution(predecessor)?;
        if registration.chain_id() != predecessor.chain_id()
            || registration.rules_hash() != predecessor.rules_hash()
        {
            return Err(failed(
                "the registration belongs to another chain or rule set".to_owned(),
            ));
        }
        let (owner, record) = (registration.owner(), registration.record());
        ensure_recipient_sampler_eligible(record).map_err(|error| failed(error.to_string()))?;
        overlay
            .insert(owner, record.clone())
            .map_err(|error| failed(error.to_string()))?;
        let (record_index, branch_updates) = record_log
            .append_with_rows(owner, record.clone())
            .map_err(|error| failed(error.to_string()))?;
        records.push(Tsp2CutRecord {
            record_index,
            owner,
            record: record.clone(),
            branch_updates,
        });
    }
    let update = overlay
        .finish()
        .map_err(|error| failed(error.to_string()))?;
    let index = index
        .apply(&update)
        .map_err(|error| failed(error.to_string()))?;
    let successor = Tsp2RecipientRegistryBundleState::from_parts(index.root(), record_log)
        .map_err(|error| failed(error.to_string()))?;
    Ok((successor, records, Some(update)))
}

/// The note log and the tree rows of the notes appended so far.
struct NoteAppender {
    note_log: Tsp2PrivateNoteLogState,
    accumulator: Tsp2NoteTreeSnapshotAccumulator,
    notes: Vec<Tsp2CutNote>,
}

impl NoteAppender {
    fn new(note_log: &Tsp2PrivateNoteLogState) -> Result<Self, Tsp2CutTransitionError> {
        Ok(Self {
            note_log: note_log.clone(),
            accumulator: Tsp2NoteTreeSnapshotAccumulator::from_state(note_log.note_tree())
                .map_err(|error| Tsp2CutTransitionError::NoteLog(error.to_string()))?,
            notes: Vec::new(),
        })
    }

    fn append(
        &mut self,
        entry: Tsp2PrivateNoteLogEntry,
        capsule: Tsp2Capsule,
    ) -> Result<u64, Tsp2CutTransitionError> {
        let failed = |error: String| Tsp2CutTransitionError::NoteLog(error);
        self.note_log
            .append(entry)
            .map_err(|error| failed(error.to_string()))?;
        let (next, append) = self
            .accumulator
            .prepare_next_note(
                entry.note_commitment(),
                entry.capsule_digest(),
                entry.creation_lineage().commitment(),
            )
            .map_err(|error| failed(error.to_string()))?;
        self.accumulator = next;
        if self.accumulator.state() != self.note_log.note_tree() {
            return Err(failed(
                "the note tree rows disagree with the log".to_owned(),
            ));
        }
        let leaf_index = append.leaf_index();
        self.notes.push(Tsp2CutNote {
            leaf_index,
            entry,
            capsule,
        });
        Ok(leaf_index)
    }
}

fn nullifier_limits(count: usize) -> Tsp2NullifierSetOverlayLimits {
    Tsp2NullifierSetOverlayLimits {
        max_nodes: TSP2_NULLIFIER_SET_SINGLE_INSERT_LIMITS
            .max_nodes
            .saturating_mul(count),
        max_changes: count,
    }
}

fn batch_limits(transfers: usize) -> Result<Tsp2PreparedBatchLimits, Tsp2CutTransitionError> {
    let max_transfers =
        u16::try_from(transfers).map_err(|_| Tsp2CutTransitionError::TooManyTransfers)?;
    let capsule_bytes = u64::from(max_transfers)
        .checked_mul(2)
        .and_then(|count| {
            count.checked_mul(u64::try_from(TSP2_CAPSULE_BYTES).expect("capsule width fits"))
        })
        .ok_or(Tsp2CutTransitionError::TooManyTransfers)?;
    Tsp2PreparedBatchLimits::new(
        max_transfers,
        nullifier_limits(transfers.saturating_mul(NULLIFIERS_PER_TRANSFER)),
        capsule_bytes,
    )
    .map_err(|error| Tsp2CutTransitionError::Batch(error.to_string()))
}

#[cfg(test)]
mod tests;
