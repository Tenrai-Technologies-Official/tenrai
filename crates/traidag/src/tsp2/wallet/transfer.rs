//! Build a TRANSFER at a scanned finalized anchor. Randomize the recipient
//! and change positions. Keep note openings in the local prover input.

use rand_core::{CryptoRng, RngCore};
use tenrai_primitives::{Hash384, SpendLock};
use zeroize::Zeroizing;

use super::{Tsp2WalletAccount, Tsp2WalletError, Tsp2WalletNotes};
use crate::tsp2::{
    Tsp2AdmissionAnchorContext, Tsp2NoteNullifier, Tsp2PublicTransferAnchor,
    Tsp2PublicTransferOutput, Tsp2PublicTransferStatement, Tsp2RecipientRecord,
    Tsp2RecipientRegistryBundleState, Tsp2StateRecord, Tsp2SuiteBinding,
    capsule::{Tsp2Capsule, Tsp2CapsuleConstructionWitness, Tsp2CapsuleContext},
    envelope::Tsp2ArtifactFrame,
    note_opening::{TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES, Tsp2NoteBlinding, Tsp2NoteOpening},
    note_tree::Tsp2NoteTreeState,
    prover_input::{Tsp2ProverOutput, Tsp2ProverRecipient, Tsp2ProverSource, tsp2_prover_input},
    recipient_record_log::Tsp2RecipientRecordLogState,
    recipient_record_log::{Tsp2RecipientRecordLog, Tsp2RecipientRecordLogMembershipWitness},
    relation::Tsp2TransferRelationContext,
    resource::Tsp2ResourceSchedule,
    suite_descriptor::Tsp2SuiteDescriptor,
    transfer_identity::Tsp2TransferIntentNonce,
};
use crate::{FinalizedHead, StateCommitment};

/// Levels of the recipient record log.
const RECORD_LOG_LEVELS: usize = 64;

/// The public chain data of one finalized cut, checked against each other: its TSP-2 state record and
/// its recipient registry.
#[derive(Clone)]
pub struct Tsp2WalletAnchor {
    pub(super) record: Tsp2StateRecord,
    pub(super) registry: Tsp2RecipientRegistryBundleState,
    pub(super) admission: Tsp2AdmissionAnchorContext,
    pub(super) finalized_state: StateCommitment,
}

impl Tsp2WalletAnchor {
    /// Takes the head and state commitment of a cut the wallet trusts as finalized, and the TSP-2 state
    /// record and registry state a node serves for it.
    pub fn new(
        head: FinalizedHead,
        state: StateCommitment,
        record: &[u8],
        registry: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        let record = Tsp2StateRecord::decode_for_finalized_state(record, head, &state)
            .map_err(|error| Tsp2WalletError::Anchor(error.to_string()))?;
        let registry = Tsp2RecipientRegistryBundleState::from_canonical_bytes(registry)
            .map_err(|error| Tsp2WalletError::Anchor(error.to_string()))?;
        if registry.root() != record.extension().recipient_registry_bundle_root() {
            return Err(Tsp2WalletError::Anchor(
                "the registry is not the cut's".to_owned(),
            ));
        }
        let admission =
            Tsp2AdmissionAnchorContext::from_finalized_state(head, state, record.extension())
                .map_err(|error| Tsp2WalletError::Anchor(error.to_string()))?;
        Ok(Self {
            record,
            registry,
            admission,
            finalized_state: state,
        })
    }

    /// The exact head already authenticated by the caller's finality proof.
    pub const fn finalized_head(&self) -> FinalizedHead {
        self.admission.anchor().head()
    }

    pub fn height(&self) -> u64 {
        self.record.height()
    }

    /// The rule set of this cut, which a registration signs.
    pub fn rules_hash(&self) -> Hash384 {
        self.record.rules_hash()
    }

    /// How many records the record log held at this cut.
    pub fn record_count(&self) -> u128 {
        self.registry.record_log_state().next_record_index()
    }

    /// How many notes the note log held at this cut.
    pub fn note_count(&self) -> u128 {
        self.note_tree_state().next_leaf_index()
    }

    /// The root of the set of every nullifier the chain has published up to this cut.
    pub fn permanent_nullifier_root(&self) -> Hash384 {
        self.record.extension().permanent_nullifier_root()
    }

    /// The root of the note tree at this cut.
    pub fn note_tree_root(&self) -> Hash384 {
        self.note_tree_state().tree_root()
    }

    /// The root of the recipient registry bundle at this cut.
    pub fn recipient_registry_root(&self) -> Hash384 {
        self.record.extension().recipient_registry_bundle_root()
    }

    /// The root of the whole private state extension at this cut.
    pub fn private_extension_root(&self) -> Hash384 {
        self.record.extension().root()
    }

    pub(super) fn note_tree_state(&self) -> &Tsp2NoteTreeState {
        self.record.private_note_log_state().note_tree()
    }

    /// Whether `owner` has a record in the log of this anchor, read from the log as a node serves
    /// it. It must rebuild the log the anchor commits, so a node can hide no record.
    pub fn holds_record(
        &self,
        records: &[(SpendLock, Tsp2RecipientRecord)],
        owner: SpendLock,
    ) -> Result<bool, Tsp2WalletError> {
        let state = self.registry.record_log_state();
        let count = usize::try_from(state.next_record_index())
            .map_err(|_| Tsp2WalletError::RecipientPath)?;
        let records = records.get(..count).ok_or(Tsp2WalletError::RecipientPath)?;
        let mut log = Tsp2RecipientRecordLogState::empty();
        for (lock, record) in records {
            log.append_with_rows(*lock, record.clone())
                .map_err(|_| Tsp2WalletError::RecipientPath)?;
        }
        if &log != state {
            return Err(Tsp2WalletError::RecipientPath);
        }
        Ok(records.iter().any(|(lock, _)| *lock == owner))
    }

    /// The paths of the records at `indices`, rebuilt from the record log this anchor commits:
    /// `records` are its records in index order, as a node serves them. The rebuilt log must be
    /// the anchor's, so a node can serve neither another record nor another path.
    pub fn record_paths(
        &self,
        records: &[(SpendLock, Tsp2RecipientRecord)],
        indices: &[u64],
    ) -> Result<Vec<Tsp2RecipientPath>, Tsp2WalletError> {
        let state = self.registry.record_log_state();
        let count = usize::try_from(state.next_record_index())
            .map_err(|_| Tsp2WalletError::RecipientPath)?;
        let records = records.get(..count).ok_or(Tsp2WalletError::RecipientPath)?;
        let mut log = Tsp2RecipientRecordLog::empty();
        for (owner, record) in records {
            log.append(*owner, record.clone())
                .map_err(|_| Tsp2WalletError::RecipientPath)?;
        }
        if log.state() != state {
            return Err(Tsp2WalletError::RecipientPath);
        }
        indices
            .iter()
            .map(|index| {
                let path = Tsp2RecipientPath {
                    witness: log
                        .membership_witness(*index)
                        .map_err(|_| Tsp2WalletError::RecipientPath)?,
                };
                path.verify(self)?;
                Ok(path)
            })
            .collect()
    }
}

/// A recipient record and its path in the record log at the anchor, as a node serves it.
#[derive(Clone)]
pub struct Tsp2RecipientPath {
    witness: Tsp2RecipientRecordLogMembershipWitness,
}

impl Tsp2RecipientPath {
    pub fn new(
        record_index: u64,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
        siblings: [Hash384; RECORD_LOG_LEVELS],
    ) -> Self {
        Self {
            witness: Tsp2RecipientRecordLogMembershipWitness::from_parts(
                record_index,
                owner,
                record,
                siblings,
            ),
        }
    }

    pub const fn owner(&self) -> SpendLock {
        self.witness.owner()
    }

    pub const fn record(&self) -> &Tsp2RecipientRecord {
        self.witness.record()
    }

    pub(super) fn verify(&self, anchor: &Tsp2WalletAnchor) -> Result<(), Tsp2WalletError> {
        self.witness
            .verify_against_state(anchor.registry.record_log_state())
            .map_err(|_| Tsp2WalletError::RecipientPath)
    }

    pub(super) fn prover_recipient(&self) -> Tsp2ProverRecipient<'_> {
        Tsp2ProverRecipient {
            record_index: self.witness.record_index(),
            owner: self.witness.owner(),
            record: self.witness.record(),
            siblings: self.witness.siblings(),
        }
    }
}

/// What to send: two notes of one account, its own record path for the change, the receiver, the
/// amount and the heights the transfer may execute at.
pub struct Tsp2TransferPlan<'a> {
    pub sources: [u64; 2],
    pub sender: &'a Tsp2RecipientPath,
    pub receiver: &'a Tsp2RecipientPath,
    pub amount_atoms: u128,
    pub valid_from_height: u64,
    pub valid_until_height: u64,
}

/// A transfer ready for the local prover: its statement, both capsules and the prover input.
pub struct Tsp2PreparedTransfer {
    relation: Tsp2TransferRelationContext,
    schedule: Tsp2ResourceSchedule,
    capsules: [Tsp2Capsule; 2],
    prover_input: Zeroizing<String>,
    change_atoms: u128,
    own_note_commitments: Vec<Hash384>,
}

impl Tsp2PreparedTransfer {
    /// The input of `tenrai-tsp2-prove`. It holds the owner secret: keep it on this machine.
    pub fn prover_input(&self) -> &str {
        &self.prover_input
    }

    pub fn statement_digest(&self) -> Hash384 {
        self.relation.statement_digest()
    }

    /// The nullifiers the chain publishes when the transfer executes.
    pub fn nullifiers(&self) -> [Tsp2NoteNullifier; 2] {
        self.relation.statement().nullifiers()
    }

    pub fn fee_atoms(&self) -> u128 {
        self.relation.statement().public_fee_atoms()
    }

    pub const fn change_atoms(&self) -> u128 {
        self.change_atoms
    }

    /// Exact output commitments sealed to this account, in statement order.
    pub fn own_note_commitments(&self) -> &[Hash384] {
        &self.own_note_commitments
    }

    pub fn valid_until_height(&self) -> u64 {
        self.relation.statement().valid_until_height()
    }

    /// The artifact a node admits: the statement, both capsules and the proof of the prover.
    pub fn artifact(&self, proof: Vec<u8>) -> Result<Vec<u8>, Tsp2WalletError> {
        let frame = Tsp2ArtifactFrame::new(
            self.relation.statement(),
            self.capsules.clone(),
            proof,
            self.schedule.transfer_limits().proof_bytes(),
        )
        .map_err(|error| Tsp2WalletError::Build(error.to_string()))?;
        Ok(frame.canonical_bytes())
    }
}

struct SealedOutput {
    value_atoms: u128,
    note_blinding: [u8; 32],
    capsule: Tsp2Capsule,
    construction: Tsp2CapsuleConstructionWitness,
    public: Tsp2PublicTransferOutput,
}

pub(super) fn build_error(error: impl ToString) -> Tsp2WalletError {
    Tsp2WalletError::Build(error.to_string())
}

impl Tsp2WalletNotes {
    /// Builds the transfer `plan` describes from notes of `account`, anchored to `anchor`, under the
    /// active `suite` and resource `schedule` (its canonical bytes). The wallet must have scanned
    /// the note log exactly up to the anchor.
    pub fn prepare_transfer(
        &self,
        account: &Tsp2WalletAccount,
        anchor: &Tsp2WalletAnchor,
        suite: Tsp2SuiteDescriptor,
        schedule: &[u8],
        plan: &Tsp2TransferPlan<'_>,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Tsp2PreparedTransfer, Tsp2WalletError> {
        let mut order = [0];
        rng.fill_bytes(&mut order);
        self.prepare_transfer_in_order(
            account,
            anchor,
            suite,
            schedule,
            plan,
            order[0] & 1 == 0,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_transfer_in_order(
        &self,
        account: &Tsp2WalletAccount,
        anchor: &Tsp2WalletAnchor,
        suite: Tsp2SuiteDescriptor,
        schedule: &[u8],
        plan: &Tsp2TransferPlan<'_>,
        receiver_first: bool,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Tsp2PreparedTransfer, Tsp2WalletError> {
        let schedule = Tsp2ResourceSchedule::from_canonical_bytes(schedule)
            .map_err(|_| Tsp2WalletError::Schedule)?;
        if self.tracker().state() != anchor.note_tree_state() {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        plan.sender.verify(anchor)?;
        plan.receiver.verify(anchor)?;
        if plan.sender.owner() != account.owner()
            || plan.sender.record() != account.recipient_record()
        {
            return Err(Tsp2WalletError::RecipientPath);
        }
        if plan.sources[0] == plan.sources[1] {
            return Err(Tsp2WalletError::UnknownNote(plan.sources[1]));
        }
        let mut sources = [plan.sources[0], plan.sources[1]].map(|leaf_index| {
            self.note(leaf_index)
                .filter(|note| note.account() == account.account())
                .ok_or(Tsp2WalletError::UnknownNote(leaf_index))
        });
        if let Some(Err(error)) = sources.iter().find(|source| source.is_err()) {
            return Err(error.clone());
        }
        let mut sources = sources.each_mut().map(|source| {
            std::mem::replace(source, Err(Tsp2WalletError::MalformedState)).expect("checked")
        });
        sources.sort_unstable_by_key(|note| note.nullifier());

        let binding = Tsp2SuiteBinding::new(suite).map_err(build_error)?;
        let bound_suite = binding.bind_descriptor(suite).map_err(build_error)?;
        let fee = schedule
            .quote_transfer_fee(schedule.transfer_limits())
            .map_err(build_error)?
            .private_fee_atoms();
        let total = sources[0]
            .value_atoms()
            .checked_add(sources[1].value_atoms())
            .ok_or(Tsp2WalletError::Amount("the notes overflow"))?;
        let change = total
            .checked_sub(fee)
            .and_then(|rest| rest.checked_sub(plan.amount_atoms))
            .ok_or(Tsp2WalletError::Amount(
                "the notes do not cover amount and fee",
            ))?;
        let minimum = schedule.minimum_note_value_atoms();
        if plan.amount_atoms < minimum || change < minimum {
            return Err(Tsp2WalletError::Amount(
                "an output is below the minimum note value",
            ));
        }

        let admission = anchor.admission;
        let nonce = Tsp2TransferIntentNonce::from_rng(rng);
        let nullifiers = [sources[0].nullifier(), sources[1].nullifier()];
        let statement_with = |outputs| {
            Tsp2PublicTransferStatement::new(
                admission.chain_id(),
                admission.rules_hash(),
                binding,
                schedule.digest(),
                admission.protocol_version(),
                plan.valid_from_height,
                plan.valid_until_height,
                fee,
                nonce,
                Tsp2PublicTransferAnchor::from_admission_context(admission),
                nullifiers,
                outputs,
            )
            .map_err(build_error)
        };
        let relation_with = |statement| {
            Tsp2TransferRelationContext::new(statement, bound_suite, admission).map_err(build_error)
        };
        // Note IDs exclude outputs, so placeholders suffice to derive them.
        let placeholder_output = |marker: u8| {
            Tsp2PublicTransferOutput::new(Hash384([marker; 48]), Hash384([marker + 1; 48]))
                .map_err(build_error)
        };
        let placeholder = relation_with(statement_with([
            placeholder_output(1)?,
            placeholder_output(3)?,
        ])?)?;
        let creation = placeholder.note_commitment_context().map_err(build_error)?;
        let (recipients, values) = if receiver_first {
            ([plan.receiver, plan.sender], [plan.amount_atoms, change])
        } else {
            ([plan.sender, plan.receiver], [change, plan.amount_atoms])
        };
        let mut outputs = Vec::with_capacity(2);
        for index in 0..2 {
            let recipient = recipients[index];
            let opening = Tsp2NoteOpening::new(
                creation,
                placeholder.outputs()[index].note_id(),
                values[index],
                recipient
                    .record()
                    .digest_for_owner(recipient.owner())
                    .map_err(build_error)?,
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
            let public = Tsp2PublicTransferOutput::new(
                commitment,
                capsule.digest(context).map_err(build_error)?,
            )
            .map_err(build_error)?;
            let mut plaintext = Zeroizing::new([0; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES]);
            opening.write_capsule_plaintext(&mut plaintext);
            let mut note_blinding = [0; 32];
            note_blinding.copy_from_slice(&plaintext[208..]);
            outputs.push(SealedOutput {
                value_atoms: values[index],
                note_blinding,
                capsule,
                construction,
                public,
            });
        }
        let relation = relation_with(statement_with([outputs[0].public, outputs[1].public])?)?;
        if relation.outputs().map(|output| output.note_id())
            != placeholder.outputs().map(|output| output.note_id())
        {
            return Err(build_error("the outputs changed their note ids"));
        }

        let paths = sources
            .map(|note| self.tracker().membership_witness(note.leaf_index()))
            .map(|witness| witness.map_err(|error| Tsp2WalletError::NoteTree(error.to_string())));
        let [first_path, second_path] = paths;
        let paths = [first_path?, second_path?];
        // Check that the tracker path reaches the anchor's note root before proving.
        let note_tree = anchor.record.private_note_log_state().note_tree();
        for path in &paths {
            path.verify_against_state(note_tree)
                .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
        }
        let entries = sources.map(|note| note.entry().entry());
        let prover_sources = std::array::from_fn(|index| Tsp2ProverSource {
            leaf_index: sources[index].leaf_index(),
            entry: &entries[index],
            siblings: paths[index].siblings(),
            capsule: &sources[index].capsule,
            opening: &sources[index].plaintext,
            nullifier: sources[index].nullifier(),
        });
        // Match each witness to its capsule's statement position
        // and the recipient record used to seal that capsule.
        for (index, output) in outputs.iter().enumerate() {
            let public = relation.outputs()[index];
            let context =
                Tsp2CapsuleContext::new(creation, public.note_commitment()).map_err(build_error)?;
            let record_digest = recipients[index]
                .record()
                .digest_for_owner(recipients[index].owner())
                .map_err(build_error)?;
            output
                .construction
                .require_capsule(context, &output.capsule, record_digest)
                .map_err(build_error)?;
            if output.capsule.digest(context).map_err(build_error)? != public.capsule_digest() {
                return Err(build_error(
                    "a capsule is not the one of its statement position",
                ));
            }
        }
        let prover_outputs = std::array::from_fn(|index| Tsp2ProverOutput {
            value_atoms: outputs[index].value_atoms,
            note_blinding: outputs[index].note_blinding,
            recipient: recipients[index].prover_recipient(),
            capsule: &outputs[index].capsule,
            construction: &outputs[index].construction,
        });
        let prover_input = tsp2_prover_input(
            &anchor.record,
            &anchor.registry,
            account.owner_secret.as_bytes(),
            &plan.sender.prover_recipient(),
            prover_sources,
            &relation,
            schedule,
            prover_outputs,
        );
        let own_note_commitments = recipients
            .iter()
            .enumerate()
            .filter(|(_, recipient)| recipient.owner() == account.owner())
            .map(|(index, _)| relation.outputs()[index].note_commitment())
            .collect();
        let mut outputs = outputs.into_iter();
        let capsules = [
            outputs.next().expect("two outputs").capsule,
            outputs.next().expect("two outputs").capsule,
        ];
        Ok(Tsp2PreparedTransfer {
            relation,
            schedule,
            capsules,
            prover_input,
            change_atoms: change,
            own_note_commitments,
        })
    }
}
