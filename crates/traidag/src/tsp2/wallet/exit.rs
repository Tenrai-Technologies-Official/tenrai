//! Build an EXIT from one or two notes. The statement exposes their nullifiers,
//! amount after fees and destination lock. Note openings stay in the prover input.

use rand_core::{CryptoRng, RngCore};
use tenrai_primitives::{Hash384, SpendLock};
use zeroize::Zeroizing;

use super::transfer::{Tsp2RecipientPath, Tsp2WalletAnchor, build_error};
use super::{Tsp2WalletAccount, Tsp2WalletError, Tsp2WalletNotes};
use crate::tsp2::{
    Tsp2NoteNullifier, Tsp2PublicTransferAnchor, Tsp2SuiteBinding,
    class_frame::Tsp2ExitFrame,
    class_prover_input::tsp2_exit_prover_input,
    class_statement::{Tsp2ClassPrefix, Tsp2ExitStatement},
    prover_input::Tsp2ProverSource,
    resource::Tsp2ResourceSchedule,
    suite_descriptor::Tsp2SuiteDescriptor,
};

/// What to take out: one or two notes of one account, its own record path, the destination and
/// the heights the EXIT may execute at.
pub struct Tsp2ExitPlan<'a> {
    pub sources: &'a [u64],
    pub sender: &'a Tsp2RecipientPath,
    pub destination: SpendLock,
    pub valid_from_height: u64,
    pub valid_until_height: u64,
}

/// An EXIT ready for the local prover.
pub struct Tsp2PreparedExit {
    statement: Tsp2ExitStatement,
    schedule: Tsp2ResourceSchedule,
    prover_input: Zeroizing<String>,
}

impl Tsp2PreparedExit {
    /// The input of `tenrai-tsp2-prove`. It holds the owner secret: keep it on this machine.
    pub fn prover_input(&self) -> &str {
        &self.prover_input
    }

    pub const fn statement(&self) -> &Tsp2ExitStatement {
        &self.statement
    }

    pub fn statement_digest(&self) -> Hash384 {
        self.statement.digest()
    }

    pub const fn amount_atoms(&self) -> u128 {
        self.statement.amount_atoms()
    }

    pub const fn fee_atoms(&self) -> u128 {
        self.statement.prefix().fee_atoms
    }

    /// The nullifiers the chain publishes when the EXIT executes.
    pub fn nullifiers(&self) -> &[Tsp2NoteNullifier] {
        self.statement.nullifiers()
    }

    /// The frame a node admits: the statement and the proof.
    pub fn frame(&self, proof: Vec<u8>) -> Result<Vec<u8>, Tsp2WalletError> {
        let frame = Tsp2ExitFrame::new(
            self.statement.clone(),
            proof,
            self.schedule.transfer_limits().proof_bytes(),
        )
        .map_err(build_error)?;
        Ok(frame.canonical_bytes())
    }
}

impl Tsp2WalletNotes {
    /// Builds the EXIT `plan` describes from notes of `account`, anchored to `anchor`, under the
    /// active `suite` and resource `schedule` (its canonical bytes). The wallet must have scanned
    /// the note log exactly up to the anchor. The fee is the one of the schedule's limits.
    pub fn prepare_exit(
        &self,
        account: &Tsp2WalletAccount,
        anchor: &Tsp2WalletAnchor,
        suite: Tsp2SuiteDescriptor,
        schedule: &[u8],
        plan: &Tsp2ExitPlan<'_>,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Tsp2PreparedExit, Tsp2WalletError> {
        let schedule = Tsp2ResourceSchedule::from_canonical_bytes(schedule)
            .map_err(|_| Tsp2WalletError::Schedule)?;
        if self.tracker().state() != anchor.note_tree_state() {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        plan.sender.verify(anchor)?;
        if plan.sender.owner() != account.owner()
            || plan.sender.record() != account.recipient_record()
        {
            return Err(Tsp2WalletError::RecipientPath);
        }
        if !(1..=2).contains(&plan.sources.len()) {
            return Err(Tsp2WalletError::Amount("an EXIT spends one or two notes"));
        }
        let mut sources = Vec::with_capacity(plan.sources.len());
        for leaf_index in plan.sources {
            let note = self
                .note(*leaf_index)
                .filter(|note| note.account() == account.account())
                .ok_or(Tsp2WalletError::UnknownNote(*leaf_index))?;
            if sources
                .iter()
                .any(|known: &&super::Tsp2OwnedNote| known.leaf_index() == note.leaf_index())
            {
                return Err(Tsp2WalletError::UnknownNote(*leaf_index));
            }
            sources.push(note);
        }
        sources.sort_unstable_by_key(|note| note.nullifier());

        let fee = schedule
            .quote_transfer_fee(schedule.transfer_limits())
            .map_err(build_error)?
            .private_fee_atoms();
        let total = sources
            .iter()
            .try_fold(0_u128, |total, note| total.checked_add(note.value_atoms()))
            .ok_or(Tsp2WalletError::Amount("the notes overflow"))?;
        let amount = total
            .checked_sub(fee)
            .filter(|amount| *amount > 0)
            .ok_or(Tsp2WalletError::Amount("the notes do not cover the fee"))?;

        let binding = Tsp2SuiteBinding::new(suite).map_err(build_error)?;
        binding.bind_descriptor(suite).map_err(build_error)?;
        let admission = anchor.admission;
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
        let statement = Tsp2ExitStatement::new(
            prefix,
            amount,
            plan.destination,
            sources.iter().map(|note| note.nullifier()).collect(),
        )
        .map_err(build_error)?;

        let paths = sources
            .iter()
            .map(|note| {
                self.tracker()
                    .membership_witness(note.leaf_index())
                    .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Check that the tracker path reaches the anchor's note root before proving.
        let note_tree = anchor.record.private_note_log_state().note_tree();
        for path in &paths {
            path.verify_against_state(note_tree)
                .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
        }
        let entries: Vec<_> = sources.iter().map(|note| note.entry().entry()).collect();
        let prover_sources: Vec<Tsp2ProverSource<'_>> = sources
            .iter()
            .zip(&paths)
            .zip(&entries)
            .map(|((note, path), entry)| Tsp2ProverSource {
                leaf_index: note.leaf_index(),
                entry,
                siblings: path.siblings(),
                capsule: &note.capsule,
                opening: &note.plaintext,
                nullifier: note.nullifier(),
            })
            .collect();
        let prover_input = tsp2_exit_prover_input(
            &anchor.record,
            &anchor.registry,
            account.owner_secret.as_bytes(),
            &plan.sender.prover_recipient(),
            &prover_sources,
            &statement,
        );
        Ok(Tsp2PreparedExit {
            statement,
            schedule,
            prover_input,
        })
    }
}
