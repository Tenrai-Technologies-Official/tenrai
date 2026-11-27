//! Build an ENTER statement, its recovery capsules and the associated
//! `PrivateEnter` funding transaction. Note openings stay with the local prover.

use rand_core::{CryptoRng, RngCore};
use tenrai_primitives::Hash384;
use tenrai_wire::{
    NativeOperation, OutPoint, TransactionBody, TransactionLimits, TransactionType, WireTransaction,
};
use zeroize::Zeroizing;

use super::Tsp2WalletError;
use super::transfer::{Tsp2RecipientPath, Tsp2WalletAnchor, build_error};
use crate::tsp2::{
    Tsp2PublicTransferAnchor, Tsp2PublicTransferOutput, Tsp2SuiteBinding,
    capsule::{Tsp2Capsule, Tsp2CapsuleConstructionWitness, Tsp2CapsuleContext},
    class_admission::tsp2_enter_inputs_digest,
    class_frame::Tsp2EnterFrame,
    class_prover_input::tsp2_enter_prover_input,
    class_statement::{Tsp2ClassPrefix, Tsp2EnterStatement},
    note_opening::{
        TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES, Tsp2NoteBlinding, Tsp2NoteCommitmentContext,
        Tsp2NoteOpening,
    },
    prover_input::Tsp2ProverOutput,
    resource::Tsp2ResourceSchedule,
    suite_descriptor::Tsp2SuiteDescriptor,
};

/// ENTER inputs, notes and execution window. The input total must equal the
/// note total plus the fee.
pub struct Tsp2EnterPlan<'a> {
    pub inputs: &'a [(OutPoint, u128)],
    /// One or two notes: the recipient's record path and the value of the note.
    pub notes: &'a [(&'a Tsp2RecipientPath, u128)],
    pub valid_from_height: u64,
    pub valid_until_height: u64,
}

/// An ENTER ready for the local prover and for the signatures of its inputs.
pub struct Tsp2PreparedEnter {
    statement: Tsp2EnterStatement,
    inputs: Vec<OutPoint>,
    capsules: Vec<Tsp2Capsule>,
    schedule: Tsp2ResourceSchedule,
    prover_input: Zeroizing<String>,
}

impl Tsp2PreparedEnter {
    /// The input of `tenrai-tsp2-prove`. It holds the blindings of the notes: keep it on this machine.
    pub fn prover_input(&self) -> &str {
        &self.prover_input
    }

    pub const fn statement(&self) -> &Tsp2EnterStatement {
        &self.statement
    }

    pub fn statement_digest(&self) -> Hash384 {
        self.statement.digest()
    }

    pub const fn entered_atoms(&self) -> u128 {
        self.statement.entered_atoms()
    }

    pub const fn fee_atoms(&self) -> u128 {
        self.statement.prefix().fee_atoms
    }

    /// The `PrivateEnter` transaction the owners of the inputs sign: the inputs in plan order, no
    /// outputs, the statement's validity window, and the statement digest as its operation.
    /// `rules_hash` is the ledger hash transparent transactions of this protocol sign.
    pub fn transaction_body(
        &self,
        rules_hash: Hash384,
        limits: TransactionLimits,
    ) -> Result<TransactionBody, Tsp2WalletError> {
        let prefix = self.statement.prefix();
        TransactionBody::new(
            prefix.protocol_version,
            prefix.chain_id,
            rules_hash,
            TransactionType::PrivateEnter,
            prefix.valid_from_height,
            prefix.valid_until_height,
            self.inputs.clone(),
            Vec::new(),
            Some(NativeOperation::PrivateEnter {
                statement_digest: self.statement.digest(),
            }),
            limits,
        )
        .map_err(build_error)
    }

    /// The frame a node admits: the statement, the signed transaction, the capsules and the proof.
    pub fn frame(
        &self,
        inputs: WireTransaction,
        proof: Vec<u8>,
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        let frame = Tsp2EnterFrame::new(
            self.statement.clone(),
            inputs,
            self.capsules.clone(),
            proof,
            self.schedule.transfer_limits().proof_bytes(),
        )
        .map_err(build_error)?;
        Ok(frame.canonical_bytes())
    }
}

struct SealedNote {
    value_atoms: u128,
    note_blinding: [u8; 32],
    capsule: Tsp2Capsule,
    construction: Tsp2CapsuleConstructionWitness,
    public: Tsp2PublicTransferOutput,
}

impl Tsp2WalletAnchor {
    /// Builds the ENTER `plan` describes, anchored to this cut, under the active `suite` and
    /// resource `schedule` (its canonical bytes). The fee is the one of the schedule's limits.
    pub fn prepare_enter(
        &self,
        suite: Tsp2SuiteDescriptor,
        schedule: &[u8],
        plan: &Tsp2EnterPlan<'_>,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Tsp2PreparedEnter, Tsp2WalletError> {
        let schedule = Tsp2ResourceSchedule::from_canonical_bytes(schedule)
            .map_err(|_| Tsp2WalletError::Schedule)?;
        if plan.inputs.is_empty() {
            return Err(Tsp2WalletError::Amount(
                "an ENTER spends at least one output",
            ));
        }
        if !(1..=2).contains(&plan.notes.len()) {
            return Err(Tsp2WalletError::Amount("an ENTER creates one or two notes"));
        }
        for (recipient, _) in plan.notes {
            recipient.verify(self)?;
        }
        let mut sorted: Vec<OutPoint> = plan.inputs.iter().map(|(outpoint, _)| *outpoint).collect();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Tsp2WalletError::Amount("an output is spent twice"));
        }
        let entered = plan
            .inputs
            .iter()
            .try_fold(0_u128, |total, (_, amount)| total.checked_add(*amount))
            .ok_or(Tsp2WalletError::Amount("the inputs overflow"))?;
        let fee = schedule
            .quote_transfer_fee(schedule.transfer_limits())
            .map_err(build_error)?
            .private_fee_atoms();
        let notes = plan
            .notes
            .iter()
            .try_fold(0_u128, |total, (_, value)| total.checked_add(*value))
            .ok_or(Tsp2WalletError::Amount("the notes overflow"))?;
        if notes.checked_add(fee) != Some(entered) {
            return Err(Tsp2WalletError::Amount(
                "the inputs are not the notes plus the fee",
            ));
        }
        let minimum = schedule.minimum_note_value_atoms();
        if plan.notes.iter().any(|(_, value)| *value < minimum) {
            return Err(Tsp2WalletError::Amount(
                "a note is below the minimum note value",
            ));
        }

        let binding = Tsp2SuiteBinding::new(suite).map_err(build_error)?;
        binding.bind_descriptor(suite).map_err(build_error)?;
        let admission = self.admission;
        let mut intent_nonce = [0; 32];
        while intent_nonce == [0; 32] {
            rng.fill_bytes(&mut intent_nonce);
        }
        let prefix = Tsp2ClassPrefix {
            protocol_version: admission.protocol_version(),
            chain_id: admission.chain_id(),
            rules_hash: admission.rules_hash(),
            suite_binding_digest: binding.digest(),
            resource_schedule_digest: schedule.digest(),
            valid_from_height: plan.valid_from_height,
            valid_until_height: plan.valid_until_height,
            fee_atoms: fee,
            intent_nonce,
            anchor: Tsp2PublicTransferAnchor::from_admission_context(admission),
        };
        let plan_order: Vec<OutPoint> = plan.inputs.iter().map(|(outpoint, _)| *outpoint).collect();
        let inputs_digest = tsp2_enter_inputs_digest(&plan_order);
        let statement_with = |outputs| {
            Tsp2EnterStatement::new(prefix, entered, inputs_digest, outputs).map_err(build_error)
        };
        // Note IDs exclude outputs, so placeholders suffice to derive them.
        let placeholders = (0..plan.notes.len())
            .map(|index| {
                let marker = 1 + 2 * index as u8;
                Tsp2PublicTransferOutput::new(Hash384([marker; 48]), Hash384([marker + 1; 48]))
                    .map_err(build_error)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let note_ids = statement_with(placeholders)?
            .note_ids()
            .map_err(build_error)?;
        let creation = Tsp2NoteCommitmentContext::from_admission_context(admission, binding)
            .map_err(build_error)?;

        let mut sealed = Vec::with_capacity(plan.notes.len());
        for ((recipient, value), note_id) in plan.notes.iter().zip(&note_ids) {
            let record_digest = recipient
                .record()
                .digest_for_owner(recipient.owner())
                .map_err(build_error)?;
            let opening = Tsp2NoteOpening::new(
                creation,
                note_id.as_hash384(),
                *value,
                record_digest,
                recipient.record().owner_auth_commitment(),
                Tsp2NoteBlinding::from_rng(rng),
            )
            .map_err(build_error)?;
            let commitment = opening.commitment().map_err(build_error)?.as_hash384();
            let context = Tsp2CapsuleContext::new(creation, commitment).map_err(build_error)?;
            let (capsule, construction) = Tsp2Capsule::seal_for_proving(
                context,
                &opening,
                recipient.owner(),
                recipient.record(),
                rng,
            )
            .map_err(build_error)?;
            construction
                .require_capsule(context, &capsule, record_digest)
                .map_err(build_error)?;
            let public = Tsp2PublicTransferOutput::new(
                commitment,
                capsule.digest(context).map_err(build_error)?,
            )
            .map_err(build_error)?;
            let mut plaintext = Zeroizing::new([0; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES]);
            opening.write_capsule_plaintext(&mut plaintext);
            let mut note_blinding = [0; 32];
            note_blinding.copy_from_slice(&plaintext[208..]);
            sealed.push(SealedNote {
                value_atoms: *value,
                note_blinding,
                capsule,
                construction,
                public,
            });
        }
        let statement = statement_with(sealed.iter().map(|note| note.public).collect())?;
        if statement.note_ids().map_err(build_error)? != note_ids {
            return Err(build_error("the outputs changed their note ids"));
        }

        let prover_outputs: Vec<Tsp2ProverOutput<'_>> = sealed
            .iter()
            .zip(plan.notes)
            .map(|(note, (recipient, _))| Tsp2ProverOutput {
                value_atoms: note.value_atoms,
                note_blinding: note.note_blinding,
                recipient: recipient.prover_recipient(),
                capsule: &note.capsule,
                construction: &note.construction,
            })
            .collect();
        let note_ids: Vec<Hash384> = note_ids.iter().map(|id| id.as_hash384()).collect();
        let prover_input = tsp2_enter_prover_input(
            &self.record,
            &self.registry,
            &statement,
            &note_ids,
            schedule,
            &prover_outputs,
        );
        Ok(Tsp2PreparedEnter {
            statement,
            inputs: plan_order,
            capsules: sealed.into_iter().map(|note| note.capsule).collect(),
            schedule,
            prover_input,
        })
    }
}
