//! The private state as a node holds it: the TSP-2 state of a finalized cut, read from the values the
//! cut committed, the artifacts it verifies, and the stage every cut runs on them.

use tenrai_primitives::{
    Hash384, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS, sha384_domain_hash,
};
use tenrai_tsp2_verifier::Tsp2Verifier;
use thiserror::Error;

use super::nullifier_set::TSP2_NULLIFIER_SET_MAP_CONFIG;
use super::recipient_record_log::Tsp2RecordLogReplay;
use super::{
    TSP2_RECIPIENT_REGISTRY_MAP_CONFIG, Tsp2AdmissionAnchorContext, Tsp2NoteNullifier,
    Tsp2NullifierSet, Tsp2NullifierSetNodeReader, Tsp2PrivateNoteLogEntryBytes,
    Tsp2PrivateNoteLogState, Tsp2RecipientRecord, Tsp2RecipientRegistry,
    Tsp2RecipientRegistryBundleState, Tsp2RecipientRegistryNodeReader, Tsp2StateExtension,
    Tsp2StateRecord,
    class_admission::{Tsp2AdmittedEnter, Tsp2AdmittedExit, Tsp2AdmittedRegistration},
    cut_transition::{Tsp2CutInput, Tsp2CutTransition, Tsp2CutTransitionError},
    envelope::Tsp2ArtifactFrame,
    lane::Tsp2LaneState,
    profile::Tsp2Profile,
    relation::Tsp2TransferRelationContext,
    transition::{Tsp2VerifiedTransfer, VerifiedTsp2Proof},
    verifier_input::Tsp2VerifierInstance,
};
use crate::patricia::{MapValue, PatriciaConfig};
use crate::{FinalizedHead, RuleSchedule, RuleSetId, StateCommitment};

pub use super::cut_transition::{Tsp2CutEnter, Tsp2CutExit};
pub use super::funded_registration::Tsp2CutRegistrationFunding;

const PRIVATE_EXECUTION_DOMAIN: &[u8] = b"TRAI_TSP2_V4_EXECUTION_V1";

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2ChainStateError {
    #[error("the private state value {0} of the cut is missing")]
    MissingValue(&'static str),
    #[error("the private state value {0} of the cut is malformed")]
    MalformedValue(&'static str),
    #[error("the private state does not bind the finalized cut: {0}")]
    Binding(String),
}

/// The lowest height a statement executed after `head` may anchor to: its validity reaches at most
/// [`MAX_TRANSACTION_VALIDITY_CUTS`] past its anchor. None before private transfers started.
pub fn tsp2_anchor_floor(rules: RuleSchedule, head: u64) -> Option<u64> {
    let from = rules.private_transfers_from()?;
    (head >= from).then(|| {
        from.max(
            head.saturating_add(1)
                .saturating_sub(MAX_TRANSACTION_VALIDITY_CUTS),
        )
    })
}

/// The values a compute root names, each checked against the root that names it: all a node needs
/// beside the nodes of the two private maps to run the next cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2CommittedValues {
    extension: Tsp2StateExtension,
    note_log: Tsp2PrivateNoteLogState,
    registry: Tsp2RecipientRegistryBundleState,
    lane: Tsp2LaneState,
}

impl Tsp2CommittedValues {
    /// How many records the log these values commit holds.
    pub fn record_count(&self) -> u128 {
        self.registry.record_log_state().next_record_index()
    }

    /// How many notes the log these values commit holds.
    pub fn note_count(&self) -> u128 {
        self.note_log.note_tree().next_leaf_index()
    }

    pub fn permanent_nullifier_root(&self) -> Hash384 {
        self.extension.permanent_nullifier_root()
    }

    /// Checks a public raw nullifier against the root this certified private state commits.
    pub fn contains_nullifier<R: crate::patricia::NodeReader>(
        &self,
        reader: &R,
        nullifier: Tsp2NoteNullifier,
    ) -> Result<bool, Tsp2ChainStateError> {
        Tsp2NullifierSet::from_root(self.permanent_nullifier_root())
            .contains(reader, nullifier)
            .map_err(|error| Tsp2ChainStateError::Binding(error.to_string()))
    }

    /// Whether a complete recovery scan reconstructed the certified note log.
    pub fn holds_note_log(&self, replay: &super::Tsp2NoteLogReplay) -> bool {
        replay.matches(&self.note_log)
    }

    pub(crate) fn holds_record_log(&self, log: &Tsp2RecordLogReplay) -> bool {
        self.registry.record_log_state() == log.state()
    }

    /// Reads the values `compute_root` names through `value`, the values a node holds.
    pub fn read(
        compute_root: Hash384,
        mut value: impl FnMut(Hash384) -> Option<Vec<u8>>,
    ) -> Result<Self, Tsp2ChainStateError> {
        let mut fetch = |root, name| value(root).ok_or(Tsp2ChainStateError::MissingValue(name));
        let bytes = fetch(compute_root, "extension")?;
        let extension = Tsp2StateExtension::from_canonical_bytes(&bytes)
            .map_err(|_| Tsp2ChainStateError::MalformedValue("extension"))?;
        let bytes = fetch(extension.private_note_log_state_root(), "note log")?;
        let note_log = Tsp2PrivateNoteLogState::from_canonical_bytes(&bytes)
            .map_err(|_| Tsp2ChainStateError::MalformedValue("note log"))?;
        let bytes = fetch(extension.recipient_registry_bundle_root(), "registry")?;
        let registry = Tsp2RecipientRegistryBundleState::from_canonical_bytes(&bytes)
            .map_err(|_| Tsp2ChainStateError::MalformedValue("registry"))?;
        let bytes = fetch(extension.inbox_root(), "lane")?;
        let lane = Tsp2LaneState::from_canonical_bytes(&bytes)
            .map_err(|_| Tsp2ChainStateError::MalformedValue("lane"))?;
        if extension.root() != compute_root
            || note_log.state_commitment() != extension.private_note_log_state_root()
            || registry.root() != extension.recipient_registry_bundle_root()
            || lane.root() != extension.inbox_root()
        {
            return Err(Tsp2ChainStateError::Binding(
                "a value has another root".to_owned(),
            ));
        }
        Ok(Self {
            extension,
            note_log,
            registry,
            lane,
        })
    }

    /// Every value by its root, as a node stores them and a snapshot carries them.
    pub fn values(&self) -> [(Hash384, Vec<u8>); 4] {
        [
            (
                self.extension.root(),
                self.extension.canonical_bytes().to_vec(),
            ),
            (
                self.note_log.state_commitment(),
                self.note_log.canonical_bytes().to_vec(),
            ),
            (
                self.registry.root(),
                self.registry.canonical_bytes().to_vec(),
            ),
            (self.lane.root(), self.lane.canonical_bytes().to_vec()),
        ]
    }

    /// The root of the value whose content can come back in a later state: the private total.
    pub fn lane_root(&self) -> Hash384 {
        self.lane.root()
    }

    /// Each private map with the root this state holds it at.
    pub fn map_roots(&self) -> [(PatriciaConfig, Hash384); 2] {
        [
            (
                TSP2_NULLIFIER_SET_MAP_CONFIG,
                self.extension.permanent_nullifier_root(),
            ),
            (
                TSP2_RECIPIENT_REGISTRY_MAP_CONFIG,
                self.registry.index_root(),
            ),
        ]
    }

    /// What every leaf of the nullifier set must hold.
    pub(crate) fn check_nullifier_leaf(value: &MapValue) -> Result<(), Tsp2ChainStateError> {
        Tsp2NullifierSet::check_leaf(value)
            .map_err(|error| Tsp2ChainStateError::Binding(error.to_string()))
    }

    /// What every leaf of the registry index must hold.
    pub(crate) fn check_recipient_leaf(value: &MapValue) -> Result<(), Tsp2ChainStateError> {
        Tsp2RecipientRegistry::check_leaf(value)
            .map_err(|error| Tsp2ChainStateError::Binding(error.to_string()))
    }
}

/// The TSP-2 state of one finalized cut, checked against the cut's state commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2ChainState {
    head: FinalizedHead,
    state: StateCommitment,
    record: Tsp2StateRecord,
    registry: Tsp2RecipientRegistryBundleState,
    lane: Tsp2LaneState,
}

impl Tsp2ChainState {
    /// Reads the state the cut's compute root names through `value`, the node's committed values.
    pub fn read(
        head: FinalizedHead,
        state: StateCommitment,
        value: impl FnMut(Hash384) -> Option<Vec<u8>>,
    ) -> Result<Self, Tsp2ChainStateError> {
        let Tsp2CommittedValues {
            extension,
            note_log,
            registry,
            lane,
        } = Tsp2CommittedValues::read(state.compute_root(), value)?;
        let record = Tsp2StateRecord::for_finalized_state(head, &state, extension, note_log)
            .map_err(|error| Tsp2ChainStateError::Binding(error.to_string()))?;
        Ok(Self {
            head,
            state,
            record,
            registry,
            lane,
        })
    }

    pub const fn head(&self) -> FinalizedHead {
        self.head
    }

    pub const fn state(&self) -> &StateCommitment {
        &self.state
    }

    /// How many notes the note log holds.
    /// The root of the set of every nullifier published up to this cut.
    pub fn nullifier_root(&self) -> Hash384 {
        self.record.extension().permanent_nullifier_root()
    }

    pub fn note_count(&self) -> u128 {
        self.record.private_note_log_state().cursor()
    }

    /// How many recipient records the registry holds.
    pub fn record_count(&self) -> u128 {
        self.registry.record_log_state().next_record_index()
    }

    /// The value private notes hold.
    pub const fn confidential_atoms(&self) -> u128 {
        self.lane.confidential_atoms()
    }

    /// The canonical state record and registry state a wallet anchors its transfer to.
    pub fn record_bytes(&self) -> Vec<u8> {
        self.record.canonical_bytes().to_vec()
    }

    pub fn registry_bytes(&self) -> Vec<u8> {
        self.registry.canonical_bytes().to_vec()
    }

    /// The registered record of `owner`.
    pub fn recipient<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        owner: SpendLock,
    ) -> Result<Option<Tsp2RecipientRecord>, Tsp2ChainStateError> {
        Tsp2RecipientRegistry::from_root(self.registry.index_root())
            .get(reader, owner)
            .map_err(|error| Tsp2ChainStateError::Binding(error.to_string()))
    }

    /// Whether the permanent set holds `nullifier`.
    pub fn is_spent<R: Tsp2NullifierSetNodeReader>(
        &self,
        reader: &R,
        nullifier: Tsp2NoteNullifier,
    ) -> Result<bool, Tsp2ChainStateError> {
        self.nullifier_set()
            .contains(reader, nullifier)
            .map_err(|error| Tsp2ChainStateError::Binding(error.to_string()))
    }

    pub(crate) fn nullifier_set(&self) -> Tsp2NullifierSet {
        Tsp2NullifierSet::from_root(self.record.extension().permanent_nullifier_root())
    }

    pub(crate) fn admission_context(
        &self,
    ) -> Result<Tsp2AdmissionAnchorContext, Tsp2ArtifactError> {
        Tsp2AdmissionAnchorContext::from_finalized_state(
            self.head,
            self.state,
            self.record.extension(),
        )
        .map_err(|error| Tsp2ArtifactError::Anchor(error.to_string()))
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2ArtifactError {
    #[error("the artifact is malformed: {0}")]
    Malformed(String),
    #[error("the artifact does not fit its anchor: {0}")]
    Anchor(String),
    /// An output an ENTER spends is not in the node's finalized state.
    #[error("an input of the ENTER is not an unspent output")]
    InputSpent,
    #[error("the proof was refused: {0}")]
    Proof(String),
    #[error("the capsules do not bind to the outputs: {0}")]
    Capsules(String),
}

/// An artifact whose bytes parsed under the limits of the active profile. Its proof is unchecked.
pub struct Tsp2ParsedArtifact {
    frame: Tsp2ArtifactFrame,
}

impl Tsp2ParsedArtifact {
    pub fn parse(bytes: &[u8], profile: Tsp2Profile) -> Result<Self, Tsp2ArtifactError> {
        let frame = Tsp2ArtifactFrame::from_canonical_bytes(bytes, profile.max_proof_bytes())
            .map_err(|error| Tsp2ArtifactError::Malformed(error.to_string()))?;
        Ok(Self { frame })
    }

    pub fn fee_atoms(&self) -> u128 {
        self.frame.statement().public_fee_atoms()
    }

    /// The chain encoded by this canonical statement; parsing has not verified its proof.
    pub fn chain_id(&self) -> Hash384 {
        self.frame.statement().chain_id()
    }

    pub fn valid_from_height(&self) -> u64 {
        self.frame.statement().valid_from_height()
    }

    /// The commitment and the capsule digest of each note the transfer appends.
    pub fn outputs(&self) -> [(Hash384, Hash384); 2] {
        self.frame
            .statement()
            .outputs()
            .map(|output| (output.note_commitment(), output.capsule_digest()))
    }

    pub fn proof_len(&self) -> u64 {
        self.frame.proof_len()
    }

    /// The rules this transfer was proven under.
    pub fn rules(&self) -> RuleSetId {
        let statement = self.frame.statement();
        RuleSetId {
            protocol_version: statement.protocol_version(),
            params_hash: statement.rules_hash(),
        }
    }

    pub fn statement_digest(&self) -> Hash384 {
        self.frame.statement().digest()
    }

    /// The finalized cut the statement anchors to; the node looks its state up by this.
    pub fn anchor_height(&self) -> u64 {
        self.frame.statement().anchor().height()
    }

    pub fn anchor_cut_id(&self) -> Hash384 {
        self.frame.statement().anchor().cut_id()
    }

    pub fn anchor_state_root(&self) -> Hash384 {
        self.frame.statement().anchor().state_root()
    }

    pub fn nullifiers(&self) -> [Tsp2NoteNullifier; 2] {
        self.frame.statement().nullifiers()
    }

    pub fn valid_until_height(&self) -> u64 {
        self.frame.statement().valid_until_height()
    }

    /// Verifies the proof against the state of the anchor.
    pub fn verify(
        self,
        verifier: &Tsp2Verifier,
        profile: Tsp2Profile,
        anchor: &Tsp2ChainState,
    ) -> Result<Tsp2AdmittedTransfer, Tsp2ArtifactError> {
        let instance = self.instance(profile, anchor)?;
        let proof = VerifiedTsp2Proof::verify(verifier, &instance, &self.frame)
            .map_err(|error| Tsp2ArtifactError::Proof(error.to_string()))?;
        Tsp2AdmittedTransfer::new(instance, self.frame, proof)
    }

    pub(crate) fn instance(
        &self,
        profile: Tsp2Profile,
        anchor: &Tsp2ChainState,
    ) -> Result<Tsp2VerifierInstance, Tsp2ArtifactError> {
        let context = anchor.admission_context()?;
        let suite = profile
            .suite_binding()
            .bind_descriptor(profile.suite())
            .map_err(|error| Tsp2ArtifactError::Anchor(error.to_string()))?;
        let relation = Tsp2TransferRelationContext::new(self.frame.statement(), suite, context)
            .map_err(|error| Tsp2ArtifactError::Anchor(error.to_string()))?;
        Tsp2VerifierInstance::new(relation, anchor.record.clone(), profile.schedule())
            .map_err(|error| Tsp2ArtifactError::Anchor(error.to_string()))
    }

    pub(crate) fn into_frame(self) -> Tsp2ArtifactFrame {
        self.frame
    }
}

/// A transfer whose proof this node verified: all a cut needs to execute it.
pub struct Tsp2AdmittedTransfer {
    instance: Tsp2VerifierInstance,
    frame: Tsp2ArtifactFrame,
    proof: VerifiedTsp2Proof,
}

impl Tsp2AdmittedTransfer {
    pub(crate) fn new(
        instance: Tsp2VerifierInstance,
        frame: Tsp2ArtifactFrame,
        proof: VerifiedTsp2Proof,
    ) -> Result<Self, Tsp2ArtifactError> {
        let admitted = Self {
            instance,
            frame,
            proof,
        };
        admitted
            .bind()
            .map_err(|error| Tsp2ArtifactError::Capsules(error.to_string()))?;
        Ok(admitted)
    }

    fn bind(
        &self,
    ) -> Result<
        super::transition::Tsp2ScheduleBoundVerifiedTransferWithOutputCapsules<'_>,
        super::transition::Tsp2PreparedBatchError,
    > {
        Tsp2VerifiedTransfer::new(self.proof, self.instance.relation())?
            .bind_output_capsules(self.frame.capsules().clone())?
            .bind_scheduled_resources()
    }

    #[cfg(test)]
    pub(crate) fn bound_for_tests(
        &self,
    ) -> Result<
        super::transition::Tsp2VerifiedTransferWithOutputCapsules<'_>,
        super::transition::Tsp2PreparedBatchError,
    > {
        Tsp2VerifiedTransfer::new(self.proof, self.instance.relation())?
            .bind_output_capsules(self.frame.capsules().clone())
    }

    pub fn statement_digest(&self) -> Hash384 {
        self.instance.statement_digest()
    }

    pub fn nullifiers(&self) -> [Tsp2NoteNullifier; 2] {
        self.frame.statement().nullifiers()
    }

    pub fn fee_atoms(&self) -> u128 {
        self.frame.statement().public_fee_atoms()
    }

    /// The rules this transfer was proven under.
    pub fn rules(&self) -> RuleSetId {
        let statement = self.frame.statement();
        RuleSetId {
            protocol_version: statement.protocol_version(),
            params_hash: statement.rules_hash(),
        }
    }

    pub fn valid_from_height(&self) -> u64 {
        self.frame.statement().valid_from_height()
    }

    pub fn valid_until_height(&self) -> u64 {
        self.frame.statement().valid_until_height()
    }

    pub fn anchor_height(&self) -> u64 {
        self.frame.statement().anchor().height()
    }

    pub fn wire_len(&self) -> u64 {
        self.frame.canonical_len()
    }

    /// The canonical artifact bytes, as peers fetch them.
    pub fn artifact_bytes(&self) -> Vec<u8> {
        self.frame.canonical_bytes()
    }
}

/// One note a cut appended, as a node stores and serves it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2NoteRow {
    pub leaf_index: u64,
    pub entry: Tsp2PrivateNoteLogEntryBytes,
    pub capsule: Vec<u8>,
}

/// One recipient record a cut appended, with the branches of its path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RecordRow {
    pub record_index: u64,
    pub owner: SpendLock,
    pub record: Tsp2RecipientRecord,
    pub branches: Vec<(u8, u64, Hash384)>,
}

/// Private cut result and the records written when it is installed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2CutOutcome {
    compute_root: Hash384,
    confidential_atoms: u128,
    burned_fee_atoms: u128,
    distributable_fee_atoms: u128,
    executed: Vec<Hash384>,
    nullifiers: Vec<Tsp2NoteNullifier>,
    notes: Vec<Tsp2NoteRow>,
    records: Vec<Tsp2RecordRow>,
    registration_funding: Vec<Tsp2CutRegistrationFunding>,
    enters: Vec<Tsp2CutEnter>,
    exits: Vec<Tsp2CutExit>,
    state_nodes: Vec<(Hash384, Vec<u8>)>,
    state_values: Vec<(Hash384, Vec<u8>)>,
}

impl Tsp2CutOutcome {
    #[cfg(test)]
    pub(crate) fn with_enters(enters: Vec<Tsp2CutEnter>) -> Self {
        Self {
            compute_root: Hash384::ZERO,
            confidential_atoms: 0,
            burned_fee_atoms: 0,
            distributable_fee_atoms: 0,
            executed: Vec::new(),
            nullifiers: Vec::new(),
            notes: Vec::new(),
            records: Vec::new(),
            registration_funding: Vec::new(),
            enters,
            exits: Vec::new(),
            state_nodes: Vec::new(),
            state_values: Vec::new(),
        }
    }

    fn from_transition(transition: Tsp2CutTransition) -> Self {
        let Tsp2CutTransition {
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
        } = transition;
        let mut state_nodes: Vec<(Hash384, Vec<u8>)> = nullifier_update
            .iter()
            .chain(exit_nullifier_update.iter())
            .flat_map(|update| update.storage_nodes())
            .filter(|(id, _)| !superseded_nullifier_nodes.contains(id))
            .map(|(id, bytes)| (id, bytes.to_vec()))
            .collect();
        state_nodes.extend(
            registry_update
                .iter()
                .flat_map(|update| update.storage_nodes())
                .map(|(id, bytes)| (id, bytes.to_vec())),
        );
        let state_values = vec![
            (extension.root(), extension.canonical_bytes().to_vec()),
            (
                note_log.state_commitment(),
                note_log.canonical_bytes().to_vec(),
            ),
            (registry.root(), registry.canonical_bytes().to_vec()),
            (lane.root(), lane.canonical_bytes().to_vec()),
        ];
        Self {
            compute_root: extension.root(),
            confidential_atoms: lane.confidential_atoms(),
            burned_fee_atoms,
            distributable_fee_atoms,
            executed,
            nullifiers,
            notes: notes
                .into_iter()
                .map(|note| Tsp2NoteRow {
                    leaf_index: note.leaf_index,
                    entry: Tsp2PrivateNoteLogEntryBytes::from_entry(note.entry),
                    capsule: note.capsule.canonical_bytes().to_vec(),
                })
                .collect(),
            records: records
                .into_iter()
                .map(|record| Tsp2RecordRow {
                    record_index: record.record_index,
                    owner: record.owner,
                    record: record.record,
                    branches: record.branch_updates.to_vec(),
                })
                .collect(),
            registration_funding,
            enters,
            exits,
            state_nodes,
            state_values,
        }
    }

    /// The root the cut commits as its compute root.
    pub const fn compute_root(&self) -> Hash384 {
        self.compute_root
    }

    /// The value private notes hold after the cut, for the supply check.
    pub const fn confidential_atoms(&self) -> u128 {
        self.confidential_atoms
    }

    pub const fn burned_fee_atoms(&self) -> u128 {
        self.burned_fee_atoms
    }

    pub const fn distributable_fee_atoms(&self) -> u128 {
        self.distributable_fee_atoms
    }

    /// Funded registration IDs, then statement digests, in execution order.
    pub fn executed(&self) -> &[Hash384] {
        &self.executed
    }

    pub fn nullifiers(&self) -> &[Tsp2NoteNullifier] {
        &self.nullifiers
    }

    pub fn notes(&self) -> &[Tsp2NoteRow] {
        &self.notes
    }

    pub fn records(&self) -> &[Tsp2RecordRow] {
        &self.records
    }

    pub fn registration_funding(&self) -> &[Tsp2CutRegistrationFunding] {
        &self.registration_funding
    }

    /// The ENTERs the cut executed, in execution order, with the outputs each spends.
    pub fn enters(&self) -> &[Tsp2CutEnter] {
        &self.enters
    }

    /// The EXITs the cut executed, in execution order, with the output each creates.
    pub fn exits(&self) -> &[Tsp2CutExit] {
        &self.exits
    }

    pub fn state_nodes(&self) -> &[(Hash384, Vec<u8>)] {
        &self.state_nodes
    }

    pub fn state_values(&self) -> &[(Hash384, Vec<u8>)] {
        &self.state_values
    }
}

/// The execution id of a cut with a private batch: the one of its work, bound to the ordered
/// statement digests. A cut without private transfers keeps the id of its work.
pub fn private_execution_id(work_execution_id: Hash384, executed: &[Hash384]) -> Hash384 {
    if executed.is_empty() {
        return work_execution_id;
    }
    let digests: Vec<&[u8]> = std::iter::once(work_execution_id.as_bytes().as_slice())
        .chain(executed.iter().map(|digest| digest.as_bytes().as_slice()))
        .collect();
    sha384_domain_hash(PRIVATE_EXECUTION_DOMAIN, &digests)
}

/// The private statements one cut executes, each already verified by this node.
#[derive(Clone, Copy)]
pub struct Tsp2CutStatements<'a> {
    pub registrations: &'a [&'a Tsp2AdmittedRegistration],
    pub transfers: &'a [&'a Tsp2AdmittedTransfer],
    pub enters: &'a [&'a Tsp2AdmittedEnter],
    pub exits: &'a [&'a Tsp2AdmittedExit],
}

impl Tsp2CutStatements<'_> {
    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty()
            && self.transfers.is_empty()
            && self.enters.is_empty()
            && self.exits.is_empty()
    }
}

/// The private stage of one cut under `profile`. `predecessor` is the TSP-2 state of the cut before,
/// none at the cut that starts private transfers, which installs the empty state and takes nothing
/// else.
pub fn run_private_stage<R>(
    profile: Tsp2Profile,
    predecessor: Option<&Tsp2ChainState>,
    statements: Tsp2CutStatements<'_>,
    reader: &R,
) -> Result<Tsp2CutOutcome, Tsp2CutTransitionError>
where
    R: Tsp2RecipientRegistryNodeReader + Tsp2NullifierSetNodeReader,
{
    let Some(predecessor) = predecessor else {
        if !statements.is_empty() {
            return Err(Tsp2CutTransitionError::PredecessorBinding);
        }
        return Ok(Tsp2CutOutcome::from_transition(
            Tsp2CutTransition::activation()?,
        ));
    };
    let bound = statements
        .transfers
        .iter()
        .map(|transfer| transfer.bind())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| Tsp2CutTransitionError::Batch(error.to_string()))?;
    let transition = Tsp2CutTransition::apply(Tsp2CutInput {
        predecessor: &predecessor.record,
        registry: &predecessor.registry,
        lane: predecessor.lane,
        reader,
        schedule: profile.schedule(),
        registrations: statements.registrations,
        transfers: &bound,
        enters: statements.enters,
        exits: statements.exits,
    })?;
    Ok(Tsp2CutOutcome::from_transition(transition))
}
