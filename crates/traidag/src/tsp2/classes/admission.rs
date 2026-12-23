//! ENTER and EXIT admission. Bind the anchor and profile before proof checks.
//! ENTER also verifies its signed funding inputs and statement binding.

use tenrai_primitives::{Hash384, SpendLock, sha384_domain_hash};
use tenrai_tsp2_verifier::{
    Tsp2Circuit, Tsp2Verifier, VERIFIER_SCRATCH_BYTES, VERIFIER_WORK_UNITS,
};
use tenrai_wire::{
    AnchorInput, Encoder, NativeOperation, OutPoint, TransactionType, WireTransaction,
};

use super::{
    Tsp2AdmissionAnchorContext, Tsp2BoundSuiteContext, Tsp2CreationLineage, Tsp2NoteNullifier,
    capsule::Tsp2Capsule,
    chain::{Tsp2ArtifactError, Tsp2ChainState},
    class_frame::{Tsp2EnterFrame, Tsp2ExitFrame},
    class_statement::{Tsp2ClassPrefix, Tsp2EnterStatement, Tsp2ExitStatement},
    note_opening::Tsp2NoteCommitmentContext,
    profile::Tsp2Profile,
    resource::{Tsp2ResourceSchedule, Tsp2ResourceUsage},
    transition::TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE,
};
use crate::{KeyRegistry, KeyRegistryNodeReader, PaymentRules, UtxoMap, UtxoNodeReader};

/// Domain of the digest of an ENTER's transparent inputs (`protocol/tsp2-enter-exit.md`).
pub const TSP2_ENTER_INPUTS_DOMAIN: &[u8] = b"TRAI_TSP2_ENTER_INPUTS_V1";

/// The digest an ENTER statement names for its inputs: each as transaction ID and output index.
pub fn tsp2_enter_inputs_digest(inputs: &[OutPoint]) -> Hash384 {
    let mut encoder = Encoder::default();
    for input in inputs {
        input.encode(&mut encoder);
    }
    sha384_domain_hash(TSP2_ENTER_INPUTS_DOMAIN, &[&encoder.finish()])
}

pub use super::funded_registration::Tsp2AdmittedRegistration;

/// The circuit an ENTER with `outputs` notes is proven in.
pub const fn tsp2_enter_circuit(outputs: usize) -> Option<Tsp2Circuit> {
    match outputs {
        1 => Some(Tsp2Circuit::Enter1),
        2 => Some(Tsp2Circuit::Enter2),
        _ => None,
    }
}

/// The circuit an EXIT from `sources` notes is proven in.
pub const fn tsp2_exit_circuit(sources: usize) -> Option<Tsp2Circuit> {
    match sources {
        1 => Some(Tsp2Circuit::Exit1),
        2 => Some(Tsp2Circuit::Exit2),
        _ => None,
    }
}

/// The unspent outputs and key records an ENTER's inputs are checked against.
pub trait Tsp2TransparentInputs {
    /// The amount and lock of the unspent output at `outpoint`, none when it is spent or unknown.
    fn unspent(&self, outpoint: OutPoint) -> Result<Option<AnchorInput>, String>;
    /// Verifies the witnesses of `transaction` for the outputs it spends.
    fn verify_witnesses(
        &self,
        transaction: &WireTransaction,
        inputs: &[AnchorInput],
    ) -> Result<(), String>;
    fn verify_enter_witnesses(
        &self,
        transaction: &WireTransaction,
        inputs: &[AnchorInput],
    ) -> Result<(), Tsp2ArtifactError> {
        self.verify_witnesses(transaction, inputs)
            .map_err(malformed)
    }

    /// Funding also publishes keys first seen by an effective spend. Mock readers may return no
    /// new keys; a node uses Tsp2FinalizedInputs, which returns the checked registry records.
    fn verify_funding_witnesses(
        &self,
        transaction: &WireTransaction,
        inputs: &[AnchorInput],
    ) -> Result<Vec<crate::KeyRegistryRecord>, String> {
        self.verify_witnesses(transaction, inputs)?;
        Ok(Vec::new())
    }
}

/// The finalized transparent state of a node, as an ENTER's inputs are checked against it.
pub struct Tsp2FinalizedInputs<'a, U, K> {
    pub utxos: &'a UtxoMap,
    pub utxo_reader: &'a U,
    pub key_registry: &'a KeyRegistry,
    pub key_reader: &'a K,
}

impl<U: UtxoNodeReader, K: KeyRegistryNodeReader> Tsp2TransparentInputs
    for Tsp2FinalizedInputs<'_, U, K>
{
    fn unspent(&self, outpoint: OutPoint) -> Result<Option<AnchorInput>, String> {
        Ok(self
            .utxos
            .get(self.utxo_reader, outpoint)
            .map_err(|error| error.to_string())?
            .map(|record| AnchorInput {
                amount: record.amount(),
                lock: record.lock(),
            }))
    }

    fn verify_witnesses(
        &self,
        transaction: &WireTransaction,
        inputs: &[AnchorInput],
    ) -> Result<(), String> {
        self.verify_enter_witnesses(transaction, inputs)
            .map_err(|error| error.to_string())
    }

    fn verify_enter_witnesses(
        &self,
        transaction: &WireTransaction,
        inputs: &[AnchorInput],
    ) -> Result<(), Tsp2ArtifactError> {
        crate::state::verify_anchored_input_authorizations(
            transaction,
            inputs,
            self.key_registry,
            self.key_reader,
        )
        .map(|_| ())
        .map_err(|error| match error {
            crate::PaymentError::Authorization(_) => malformed(error),
            _ => anchor_error(error),
        })
    }

    fn verify_funding_witnesses(
        &self,
        transaction: &WireTransaction,
        inputs: &[AnchorInput],
    ) -> Result<Vec<crate::KeyRegistryRecord>, String> {
        crate::state::verify_anchored_input_authorizations(
            transaction,
            inputs,
            self.key_registry,
            self.key_reader,
        )
        .map_err(|error| error.to_string())
    }
}

/// Evidence that the pinned key of one circuit accepted the proof of one statement, with the
/// resources it was charged under one schedule. Only [`verify_class_proof`] makes one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct VerifiedClassProof {
    circuit: Tsp2Circuit,
    statement_digest: Hash384,
    schedule_digest: Hash384,
    usage: Tsp2ResourceUsage,
}

impl VerifiedClassProof {
    pub(crate) const fn circuit(self) -> Tsp2Circuit {
        self.circuit
    }

    pub(crate) const fn statement_digest(self) -> Hash384 {
        self.statement_digest
    }

    pub(crate) const fn schedule_digest(self) -> Hash384 {
        self.schedule_digest
    }

    pub(crate) const fn usage(self) -> Tsp2ResourceUsage {
        self.usage
    }
}

/// The resources one ENTER or EXIT takes: its own byte counts and the constants of the verifier.
fn class_usage(
    wire_bytes: u64,
    proof_bytes: u64,
    note_appends: u64,
    nullifiers: u64,
) -> Tsp2ResourceUsage {
    Tsp2ResourceUsage::new(
        wire_bytes,
        proof_bytes,
        VERIFIER_WORK_UNITS,
        VERIFIER_SCRATCH_BYTES,
        wire_bytes,
        note_appends,
        nullifiers,
        note_appends.saturating_mul(TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE),
    )
}

fn proof_error(error: impl ToString) -> Tsp2ArtifactError {
    Tsp2ArtifactError::Proof(error.to_string())
}

fn anchor_error(error: impl ToString) -> Tsp2ArtifactError {
    Tsp2ArtifactError::Anchor(error.to_string())
}

fn malformed(error: impl ToString) -> Tsp2ArtifactError {
    Tsp2ArtifactError::Malformed(error.to_string())
}

// Reject oversized or underfunded frames before checking signatures and proofs.
fn check_class_fee(
    schedule: Tsp2ResourceSchedule,
    usage: Tsp2ResourceUsage,
    fee_atoms: u128,
) -> Result<(), Tsp2ArtifactError> {
    let required = schedule
        .quote_transfer_fee(usage)
        .map_err(malformed)?
        .private_fee_atoms();
    if fee_atoms < required {
        return Err(malformed(format!(
            "the fee {fee_atoms} is below the {required} the schedule asks"
        )));
    }
    Ok(())
}

fn verify_class_proof(
    verifier: &Tsp2Verifier,
    circuit: Tsp2Circuit,
    statement_digest: Hash384,
    schedule: Tsp2ResourceSchedule,
    usage: Tsp2ResourceUsage,
    proof: &[u8],
) -> Result<VerifiedClassProof, Tsp2ArtifactError> {
    if verifier.circuit() != circuit {
        return Err(proof_error("the verifier holds the key of another circuit"));
    }
    verifier
        .verify(proof, statement_digest.as_bytes())
        .map_err(proof_error)?;
    Ok(VerifiedClassProof {
        circuit,
        statement_digest,
        schedule_digest: schedule.digest(),
        usage,
    })
}

/// The statement prefix bound to the finality of its anchor and to the suite of the profile.
fn bind_prefix(
    prefix: &Tsp2ClassPrefix,
    profile: Tsp2Profile,
    anchor: &Tsp2ChainState,
) -> Result<(Tsp2BoundSuiteContext, Tsp2AdmissionAnchorContext), Tsp2ArtifactError> {
    let context = anchor.admission_context()?;
    prefix
        .require_admission_context(context)
        .map_err(anchor_error)?;
    let suite = profile
        .suite_binding()
        .bind_descriptor(profile.suite())
        .map_err(anchor_error)?;
    if prefix.suite_binding_digest != suite.binding().digest() {
        return Err(malformed(
            "the statement names another suite than the profile",
        ));
    }
    if prefix.resource_schedule_digest != profile.schedule_digest() {
        return Err(malformed(
            "the statement names another resource schedule than the profile",
        ));
    }
    Ok((suite, context))
}

/// An ENTER this node verified: everything a cut needs to execute it.
pub struct Tsp2AdmittedEnter {
    frame: Tsp2EnterFrame,
    anchor_inputs: Vec<AnchorInput>,
    statement_digest: Hash384,
    suite: Tsp2BoundSuiteContext,
    admission_context: Tsp2AdmissionAnchorContext,
    proof: VerifiedClassProof,
}

impl Tsp2AdmittedEnter {
    /// Admits `frame` against the finalized state `anchor` its statement names and the
    /// transparent state `inputs` holds.
    pub fn admit(
        frame: Tsp2EnterFrame,
        verifier: &Tsp2Verifier,
        profile: Tsp2Profile,
        anchor: &Tsp2ChainState,
        rules: PaymentRules,
        inputs: &impl Tsp2TransparentInputs,
    ) -> Result<Self, Tsp2ArtifactError> {
        let statement = frame.statement();
        let statement_digest = statement.digest();
        let circuit = tsp2_enter_circuit(statement.outputs().len()).ok_or_else(|| {
            Tsp2ArtifactError::Malformed("an ENTER has one or two outputs".to_owned())
        })?;
        let (suite, admission_context) = bind_prefix(statement.prefix(), profile, anchor)?;
        let notes = u64::try_from(statement.outputs().len()).expect("one or two outputs");
        let usage = class_usage(
            frame.canonical_bytes().len() as u64,
            frame.proof().len() as u64,
            notes,
            0,
        );
        check_class_fee(profile.schedule(), usage, statement.prefix().fee_atoms)?;
        let spent = check_inputs_transaction(statement, statement_digest, frame.inputs(), rules)?;
        let mut anchor_inputs = Vec::with_capacity(spent.len());
        let mut total = 0_u128;
        for outpoint in spent {
            let input = inputs
                .unspent(*outpoint)
                .map_err(anchor_error)?
                .ok_or(Tsp2ArtifactError::InputSpent)?;
            total = total
                .checked_add(input.amount)
                .ok_or_else(|| malformed("the inputs of the ENTER overflow"))?;
            anchor_inputs.push(input);
        }
        if total != statement.entered_atoms() {
            return Err(malformed("the inputs do not sum to the entered amount"));
        }
        inputs.verify_enter_witnesses(frame.inputs(), &anchor_inputs)?;
        let proof = verify_class_proof(
            verifier,
            circuit,
            statement_digest,
            profile.schedule(),
            usage,
            frame.proof(),
        )?;
        Ok(Self {
            frame,
            anchor_inputs,
            statement_digest,
            suite,
            admission_context,
            proof,
        })
    }

    pub const fn statement_digest(&self) -> Hash384 {
        self.statement_digest
    }

    pub const fn statement(&self) -> &Tsp2EnterStatement {
        self.frame.statement()
    }

    /// Immutable amounts and locks against which the sponsor signatures verified.
    pub fn anchor_inputs(&self) -> &[AnchorInput] {
        &self.anchor_inputs
    }
    pub const fn funding(&self) -> &WireTransaction {
        self.frame.inputs()
    }

    /// The outputs the ENTER spends, in body order.
    pub fn inputs(&self) -> &[OutPoint] {
        self.frame.inputs().body().inputs()
    }

    pub fn entered_atoms(&self) -> u128 {
        self.frame.statement().entered_atoms()
    }

    pub fn fee_atoms(&self) -> u128 {
        self.frame.statement().prefix().fee_atoms
    }

    pub fn frame_bytes(&self) -> Vec<u8> {
        self.frame.canonical_bytes()
    }

    pub(crate) const fn proof(&self) -> VerifiedClassProof {
        self.proof
    }

    pub(crate) fn capsules(&self) -> &[Tsp2Capsule] {
        self.frame.capsules()
    }

    /// The creation namespace and lineage of the notes, from the authenticated anchor and suite.
    pub(crate) fn creation(
        &self,
    ) -> Result<(Tsp2NoteCommitmentContext, Tsp2CreationLineage), Tsp2ArtifactError> {
        let context = Tsp2NoteCommitmentContext::from_admission_context(
            self.admission_context,
            self.suite.binding(),
        )
        .map_err(anchor_error)?;
        Ok((
            context,
            Tsp2CreationLineage::from_admission_context(
                self.admission_context,
                self.suite.binding(),
            ),
        ))
    }

    pub(crate) const fn admission_context(&self) -> Tsp2AdmissionAnchorContext {
        self.admission_context
    }
}

/// The `PrivateEnter` transaction of `statement`: its own type and operation, the chain, ledger
/// rules and validity window of the statement, and the inputs the statement's digest names.
impl Tsp2EnterFrame {
    /// Checks the public transaction-to-statement binding without verifying proof or signatures.
    pub fn bound_inputs(&self, rules: PaymentRules) -> Result<&[OutPoint], Tsp2ArtifactError> {
        check_inputs_transaction(
            self.statement(),
            self.statement().digest(),
            self.inputs(),
            rules,
        )
    }
}

fn check_inputs_transaction<'a>(
    statement: &Tsp2EnterStatement,
    statement_digest: Hash384,
    transaction: &'a WireTransaction,
    rules: PaymentRules,
) -> Result<&'a [OutPoint], Tsp2ArtifactError> {
    transaction
        .validate(rules.ledger().transaction_limits())
        .map_err(|error| malformed(format!("the ENTER's transaction is invalid: {error}")))?;
    let body = transaction.body();
    if body.transaction_type() != TransactionType::PrivateEnter {
        return Err(malformed("the ENTER's transaction is not a PrivateEnter"));
    }
    match body.operation() {
        Some(NativeOperation::PrivateEnter {
            statement_digest: named,
        }) if *named == statement_digest => {}
        _ => {
            return Err(malformed("the ENTER's transaction names another statement"));
        }
    }
    let prefix = statement.prefix();
    if body.chain_id() != prefix.chain_id || body.chain_id() != rules.chain_id() {
        return Err(malformed(
            "the ENTER's transaction belongs to another chain",
        ));
    }
    if Some(body.rules_hash()) != rules.signed_ledger_hash(body.protocol_version()) {
        return Err(malformed(
            "the ENTER's transaction names other ledger rules",
        ));
    }
    if body.valid_from_height() != prefix.valid_from_height
        || body.valid_until_height() != prefix.valid_until_height
    {
        return Err(malformed(
            "the ENTER's transaction has another validity window",
        ));
    }
    if tsp2_enter_inputs_digest(body.inputs()) != statement.inputs_digest() {
        return Err(malformed("the ENTER's statement names other inputs"));
    }
    Ok(body.inputs())
}

/// An EXIT this node verified: everything a cut needs to execute it.
pub struct Tsp2AdmittedExit {
    frame: Tsp2ExitFrame,
    statement_digest: Hash384,
    admission_context: Tsp2AdmissionAnchorContext,
    proof: VerifiedClassProof,
}

impl Tsp2AdmittedExit {
    /// Admits `frame` against the finalized state `anchor` its statement names.
    pub fn admit(
        frame: Tsp2ExitFrame,
        verifier: &Tsp2Verifier,
        profile: Tsp2Profile,
        anchor: &Tsp2ChainState,
    ) -> Result<Self, Tsp2ArtifactError> {
        let statement = frame.statement();
        let statement_digest = statement.digest();
        let circuit = tsp2_exit_circuit(statement.nullifiers().len()).ok_or_else(|| {
            Tsp2ArtifactError::Malformed("an EXIT has one or two sources".to_owned())
        })?;
        let (_, admission_context) = bind_prefix(statement.prefix(), profile, anchor)?;
        let nullifiers = u64::try_from(statement.nullifiers().len()).expect("one or two sources");
        let usage = class_usage(
            frame.canonical_bytes().len() as u64,
            frame.proof().len() as u64,
            0,
            nullifiers,
        );
        check_class_fee(profile.schedule(), usage, statement.prefix().fee_atoms)?;
        let proof = verify_class_proof(
            verifier,
            circuit,
            statement_digest,
            profile.schedule(),
            usage,
            frame.proof(),
        )?;
        Ok(Self {
            frame,
            statement_digest,
            admission_context,
            proof,
        })
    }

    pub const fn statement_digest(&self) -> Hash384 {
        self.statement_digest
    }

    pub const fn statement(&self) -> &Tsp2ExitStatement {
        self.frame.statement()
    }

    pub fn nullifiers(&self) -> &[Tsp2NoteNullifier] {
        self.frame.statement().nullifiers()
    }

    pub fn amount_atoms(&self) -> u128 {
        self.frame.statement().amount_atoms()
    }

    pub fn destination(&self) -> SpendLock {
        self.frame.statement().destination()
    }

    pub fn fee_atoms(&self) -> u128 {
        self.frame.statement().prefix().fee_atoms
    }

    /// The outpoint of the output the EXIT creates.
    pub fn outpoint(&self) -> OutPoint {
        OutPoint {
            transaction_id: self.statement_digest,
            output_index: 0,
        }
    }

    pub fn frame_bytes(&self) -> Vec<u8> {
        self.frame.canonical_bytes()
    }

    pub(crate) const fn proof(&self) -> VerifiedClassProof {
        self.proof
    }

    pub(crate) const fn admission_context(&self) -> Tsp2AdmissionAnchorContext {
        self.admission_context
    }
}
