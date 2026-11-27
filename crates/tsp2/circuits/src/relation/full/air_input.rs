use super::*;

/// Fixed-width private columns for the non-hash portion of one full-relation AIR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FullRelationNonHashWitness {
    pub(super) note_tree_cursor: u128,
    pub(super) source_leaf_indices: [u64; 2],
    pub(super) recipient_record_log_cursor: u128,
    pub(super) recipient_record_indices: [u64; 4],
    pub(super) source_values: [[u16; LIMBS]; 2],
    pub(super) output_values: [[u16; LIMBS]; 2],
    pub(super) minimum_note_value_atoms: [u16; LIMBS],
    pub(super) output_floor_remainders: [[u16; LIMBS]; 2],
    pub(super) output_floor_borrow_bits: [[u16; LIMBS]; 2],
    pub(super) fee: [u16; LIMBS],
    pub(super) carry_codes: [u16; LIMBS],
}

impl FullRelationNonHashWitness {
    pub(super) fn from_relation(witness: FullRelationWitness) -> Self {
        Self {
            note_tree_cursor: witness.anchor.note_tree_cursor,
            source_leaf_indices: witness
                .sources
                .map(|source| source.membership.leaf.leaf_index),
            recipient_record_log_cursor: witness.anchor.recipient_record_log_cursor,
            recipient_record_indices: [
                witness.anchor.source_recipients[0].record_index,
                witness.anchor.source_recipients[1].record_index,
                witness.anchor.output_recipients[0].record_index,
                witness.anchor.output_recipients[1].record_index,
            ],
            source_values: witness.sources.map(|source| source.value_atoms),
            output_values: witness.outputs.map(|output| output.value_atoms),
            minimum_note_value_atoms: witness.resource_schedule.minimum_note_value_atoms(),
            output_floor_remainders: witness.outputs.map(|output| output.floor_remainder),
            output_floor_borrow_bits: witness.outputs.map(|output| output.floor_borrow_bits),
            fee: witness.fee,
            carry_codes: witness.carry_codes,
        }
    }

    pub(super) fn validate(self) -> Result<(), FullRelationHashBatchError> {
        for (source_index, leaf_index) in self.source_leaf_indices.into_iter().enumerate() {
            if u128::from(leaf_index) >= self.note_tree_cursor {
                return Err(
                    FullRelationHashBatchError::SourceLeafOutsideHistoricAnchor {
                        source: u8::try_from(source_index).expect("TSP-2 has two source slots"),
                    },
                );
            }
        }
        if self.source_leaf_indices[0] == self.source_leaf_indices[1] {
            return Err(FullRelationHashBatchError::DuplicateSourceLeaf);
        }
        for (recipient_index, record_index) in self.recipient_record_indices.into_iter().enumerate()
        {
            if u128::from(record_index) >= self.recipient_record_log_cursor {
                return Err(
                    FullRelationHashBatchError::RecipientRecordOutsideHistoricAnchor {
                        recipient: u8::try_from(recipient_index)
                            .expect("TSP-2 has four recipient slots"),
                    },
                );
            }
        }

        if self.fee == [0; LIMBS] {
            return Err(FullRelationHashBatchError::ZeroPublicFee);
        }
        if self.minimum_note_value_atoms == [0; LIMBS] {
            return Err(FullRelationHashBatchError::ZeroScheduleMinimumNoteValue);
        }
        for (source, value) in self.source_values.iter().enumerate() {
            if *value == [0; LIMBS] {
                return Err(FullRelationHashBatchError::ZeroSourceNoteValue {
                    source: u8::try_from(source).expect("TSP-2 has two source slots"),
                });
            }
        }

        for output_index in 0..self.output_values.len() {
            let output_index = u8::try_from(output_index).expect("TSP-2 has two output slots");
            let value_atoms = self.output_values[usize::from(output_index)];
            if !value_at_least_floor_reference(value_atoms, self.minimum_note_value_atoms) {
                return Err(FullRelationHashBatchError::OutputBelowMinimum {
                    output: output_index,
                });
            }
            if !floor_witness_is_valid(
                value_atoms,
                self.minimum_note_value_atoms,
                self.output_floor_remainders[usize::from(output_index)],
                self.output_floor_borrow_bits[usize::from(output_index)],
            ) {
                return Err(FullRelationHashBatchError::OutputFloorWitnessMismatch {
                    output: output_index,
                });
            }
        }

        let mut carry_in = 0_i64;
        for limb in 0..LIMBS {
            let carry_code = self.carry_codes[limb];
            if carry_code > 3 {
                return Err(FullRelationHashBatchError::InvalidBalanceCarryCode {
                    limb: u8::try_from(limb).expect("fixed TSP-2 limb index fits u8"),
                });
            }
            let carry_out = i64::from(carry_code) - i64::from(crate::balance::BALANCE_CARRY_ZERO);
            let left = i64::from(self.source_values[0][limb])
                + i64::from(self.source_values[1][limb])
                + carry_in;
            let right = i64::from(self.output_values[0][limb])
                + i64::from(self.output_values[1][limb])
                + i64::from(self.fee[limb])
                + carry_out * (1_i64 << 16);
            if left != right {
                return Err(FullRelationHashBatchError::ValueConservationMismatch {
                    limb: u8::try_from(limb).expect("fixed TSP-2 limb index fits u8"),
                });
            }
            carry_in = carry_out;
        }
        if carry_in != 0 {
            return Err(FullRelationHashBatchError::ValueConservationFinalCarry);
        }
        Ok(())
    }
}

/// Failure while reconstructing the current fixed SHA-384 core batch for a TSP-2
/// two-input/two-output transfer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FullRelationHashBatchError {
    Batch(Sha384BatchError),
    SourceOpeningMismatch { source: u8 },
    SourceCreationChainMismatch { source: u8 },
    SourceLineageMismatch { source: u8 },
    SourceRootMismatch,
    SourceLeafOutsideHistoricAnchor { source: u8 },
    DuplicateSourceLeaf,
    ZeroSourceOwnerSecret { source: u8 },
    ZeroSourceNoteBlinding { source: u8 },
    ZeroSourceNoteValue { source: u8 },
    SourceOwnerAuthorizationMismatch { source: u8 },
    PublicNullifierMismatch { source: u8 },
    ZeroPublicNullifier,
    PublicNullifiersNotStrictlyAscending,
    SourceRecipientWitnessMismatch { source: u8 },
    SourceRecipientRecordDigestMismatch { source: u8 },
    OutputNoteIdMismatch { output: u8 },
    ZeroOutputNoteBlinding { output: u8 },
    OutputRecipientWitnessMismatch { output: u8 },
    OutputRecipientRecordDigestMismatch { output: u8 },
    RecipientRecordOutsideHistoricAnchor { recipient: u8 },
    RecipientRecordRootMismatch,
    ZeroIntentNonce,
    DuplicateOutputNoteCommitment,
    DuplicateOutputCapsuleDigest,
    ZeroPublicFee,
    ResourceScheduleDigestMismatch,
    ResourceScheduleVersionMismatch,
    ZeroScheduleMinimumNoteValue,
    ResourceScheduleInvariantViolation(ResourceScheduleInvariantViolation),
    HistoricRootMismatch,
    OutputBelowMinimum { output: u8 },
    OutputFloorWitnessMismatch { output: u8 },
    InvalidBalanceCarryCode { limb: u8 },
    ValueConservationMismatch { limb: u8 },
    ValueConservationFinalCarry,
    PublicStatementMismatch,
}

impl std::fmt::Display for FullRelationHashBatchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Batch(error) => write!(formatter, "fixed SHA-384 batch is invalid: {error}"),
            Self::SourceOpeningMismatch { source } => {
                write!(formatter, "source {source} opening does not match its leaf")
            }
            Self::SourceCreationChainMismatch { source } => write!(
                formatter,
                "source {source} was created for a different chain than the transfer statement"
            ),
            Self::SourceLineageMismatch { source } => {
                write!(formatter, "source {source} lineage does not match its leaf")
            }
            Self::SourceRootMismatch => {
                formatter.write_str("the two source membership paths have different roots")
            }
            Self::SourceLeafOutsideHistoricAnchor { source } => write!(
                formatter,
                "source {source} is not below the historic note-tree cursor"
            ),
            Self::DuplicateSourceLeaf => {
                formatter.write_str("both source slots reference the same private note-tree leaf")
            }
            Self::ZeroSourceOwnerSecret { source } => {
                write!(formatter, "source {source} has a zero owner-authorization secret")
            }
            Self::ZeroSourceNoteBlinding { source } => {
                write!(formatter, "source {source} has a zero note blinding")
            }
            Self::ZeroSourceNoteValue { source } => {
                write!(formatter, "source {source} has a zero note value")
            }
            Self::SourceOwnerAuthorizationMismatch { source } => write!(
                formatter,
                "source {source} owner authorization does not match its note opening"
            ),
            Self::PublicNullifierMismatch { source } => write!(
                formatter,
                "source {source} nullifier does not match its fixed public slot"
            ),
            Self::ZeroPublicNullifier => {
                formatter.write_str("the all-zero public nullifier is reserved")
            }
            Self::PublicNullifiersNotStrictlyAscending => formatter.write_str(
                "public nullifier slots are not strictly ascending and therefore may repeat",
            ),
            Self::SourceRecipientWitnessMismatch { source } => write!(
                formatter,
                "source {source} recipient witness is not the exact note-owner record"
            ),
            Self::SourceRecipientRecordDigestMismatch { source } => write!(
                formatter,
                "source {source} recipient record digest is not derived from its registry witness"
            ),
            Self::OutputNoteIdMismatch { output } => {
                write!(
                    formatter,
                    "output {output} note id is not bound to the transfer intent"
                )
            }
            Self::ZeroOutputNoteBlinding { output } => {
                write!(formatter, "output {output} has a zero note blinding")
            }
            Self::OutputRecipientWitnessMismatch { output } => write!(
                formatter,
                "output {output} recipient witness is not the exact output record"
            ),
            Self::OutputRecipientRecordDigestMismatch { output } => write!(
                formatter,
                "output {output} recipient record digest is not derived from its registry witness"
            ),
            Self::RecipientRecordOutsideHistoricAnchor { recipient } => write!(
                formatter,
                "recipient witness {recipient} is not below the historic registry cursor"
            ),
            Self::RecipientRecordRootMismatch => formatter.write_str(
                "recipient record memberships do not share the historic record-log root",
            ),
            Self::ZeroIntentNonce => {
                formatter.write_str("the private transfer has a zero intent nonce")
            }
            Self::DuplicateOutputNoteCommitment => {
                formatter.write_str("the two output slots resolve to the same note commitment")
            }
            Self::DuplicateOutputCapsuleDigest => {
                formatter.write_str("the two output slots resolve to the same capsule digest")
            }
            Self::ZeroPublicFee => {
                formatter.write_str("the private transfer has a zero public fee")
            }
            Self::ResourceScheduleDigestMismatch => formatter.write_str(
                "the full resource-schedule preimage does not hash to the statement schedule digest",
            ),
            Self::ResourceScheduleVersionMismatch => formatter.write_str(
                "the committed resource schedule has an unsupported fixed format version",
            ),
            Self::ZeroScheduleMinimumNoteValue => {
                formatter.write_str("the committed resource schedule has a zero minimum note value")
            }
            Self::ResourceScheduleInvariantViolation(violation) => write!(
                formatter,
                "the committed resource schedule violates a fixed TSP-2 invariant: {violation}"
            ),
            Self::HistoricRootMismatch => formatter.write_str(
                "the reconstructed TSP-2 extension root does not match the historic statement anchor",
            ),
            Self::OutputBelowMinimum { output } => {
                write!(
                    formatter,
                    "output {output} is below the committed schedule minimum note value"
                )
            }
            Self::OutputFloorWitnessMismatch { output } => write!(
                formatter,
                "output {output} has an invalid schedule-minimum witness"
            ),
            Self::InvalidBalanceCarryCode { limb } => write!(
                formatter,
                "value-conservation limb {limb} has an invalid carry code"
            ),
            Self::ValueConservationMismatch { limb } => {
                write!(formatter, "value conservation does not hold at limb {limb}")
            }
            Self::ValueConservationFinalCarry => {
                formatter.write_str("value conservation leaves a nonzero final carry")
            }
            Self::PublicStatementMismatch => {
                formatter.write_str("the final statement digest does not match the public claim")
            }
        }
    }
}

impl std::error::Error for FullRelationHashBatchError {}

impl From<Sha384BatchError> for FullRelationHashBatchError {
    fn from(error: Sha384BatchError) -> Self {
        Self::Batch(error)
    }
}

/// An implementation cannot accidentally pair a correct hash trace with detached
/// value, carry, floor, or historic-cursor cells.
///
/// This is still only a checked host-side AIR input.
#[derive(Clone)]
pub(crate) struct FullRelationDirectAirInput {
    pub(super) relation: FullRelationWitness,
    pub(super) public_inputs: FullRelationPublicInputs,
    pub(super) non_hash: FullRelationNonHashWitness,
    pub(super) sha384_batch: Sha384BatchWitness,
    pub(super) sha512_trace: Sha512AirWitness,
}

/// Failure while building or rechecking the one canonical direct-AIR input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FullRelationDirectAirInputError {
    Relation(FullRelationHashBatchError),
    Sha512(Sha512AirWitnessError),
    MissingFixedHashCall {
        selector: u16,
    },
    FixedHashConstantMismatch {
        selector: u16,
    },
    NonHashCopyConstraintMismatch {
        consumer_selector: u16,
    },
    BatchCopyConstraintMismatch {
        producer_selector: u16,
        consumer_selector: u16,
    },
    UnexpectedHashBatchPlan,
    PublicStatementDigestMismatch,
    ZeroIntentNonce,
    DuplicateOutputNoteCommitment,
    DuplicateOutputCapsuleDigest,
    ZeroPublicFee,
    ZeroScheduleMinimumNoteValue,
    ResourceScheduleInvariantViolation(ResourceScheduleInvariantViolation),
    DetachedNonHashWitness,
    DetachedSha384Batch,
    DetachedSha512Trace,
}

impl std::fmt::Display for FullRelationDirectAirInputError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Relation(error) => write!(formatter, "invalid full relation: {error}"),
            Self::Sha512(error) => write!(formatter, "invalid direct SHA-512 trace: {error:?}"),
            Self::MissingFixedHashCall { selector } => write!(
                formatter,
                "the fixed SHA-384 relation plan is missing call selector {selector:#06x}"
            ),
            Self::FixedHashConstantMismatch { selector } => write!(
                formatter,
                "SHA-384 call selector {selector:#06x} violates a fixed relation constant"
            ),
            Self::NonHashCopyConstraintMismatch { consumer_selector } => write!(
                formatter,
                "non-hash cells do not match SHA-384 call selector {consumer_selector:#06x}"
            ),
            Self::BatchCopyConstraintMismatch {
                producer_selector,
                consumer_selector,
            } => write!(
                formatter,
                "SHA-384 call selector {producer_selector:#06x} is not copied into {consumer_selector:#06x}"
            ),
            Self::UnexpectedHashBatchPlan => formatter
                .write_str("the SHA-384 batch plan differs from the fixed full-relation schedule"),
            Self::PublicStatementDigestMismatch => formatter.write_str(
                "the fixed public-statement SHA-384 call does not match the verifier public digest",
            ),
            Self::ZeroIntentNonce => {
                formatter.write_str("the fixed public statement carries a zero intent nonce")
            }
            Self::DuplicateOutputNoteCommitment => formatter
                .write_str("the fixed output-opening calls resolve to the same note commitment"),
            Self::DuplicateOutputCapsuleDigest => formatter
                .write_str("the fixed output-capsule calls resolve to the same capsule digest"),
            Self::ZeroPublicFee => {
                formatter.write_str("the fixed public statement carries a zero fee")
            }
            Self::ZeroScheduleMinimumNoteValue => {
                formatter.write_str("the fixed resource schedule carries a zero minimum note value")
            }
            Self::ResourceScheduleInvariantViolation(violation) => write!(
                formatter,
                "the fixed resource schedule violates a TSP-2 invariant: {violation}"
            ),
            Self::DetachedNonHashWitness => formatter
                .write_str("the non-hash columns are not derived from the relation witness"),
            Self::DetachedSha384Batch => {
                formatter.write_str("the SHA-384 batch is not derived from the relation witness")
            }
            Self::DetachedSha512Trace => {
                formatter.write_str("the SHA-512 trace is not derived from the fixed SHA-384 batch")
            }
        }
    }
}

impl std::error::Error for FullRelationDirectAirInputError {}

impl From<FullRelationHashBatchError> for FullRelationDirectAirInputError {
    fn from(error: FullRelationHashBatchError) -> Self {
        Self::Relation(error)
    }
}

impl From<Sha512AirWitnessError> for FullRelationDirectAirInputError {
    fn from(error: Sha512AirWitnessError) -> Self {
        Self::Sha512(error)
    }
}

impl FullRelationDirectAirInput {
    pub(crate) fn from_relation(
        relation: FullRelationWitness,
        public_inputs: FullRelationPublicInputs,
    ) -> Result<Self, FullRelationDirectAirInputError> {
        let non_hash = FullRelationNonHashWitness::from_relation(relation);
        non_hash.validate()?;
        let sha384_batch = full_relation_sha384_batch_witness(relation, public_inputs)?;
        let sha512_trace = Sha512AirWitness::from_batch(&sha384_batch)?;
        let input = Self {
            relation,
            public_inputs,
            non_hash,
            sha384_batch,
            sha512_trace,
        };
        input.validate()?;
        Ok(input)
    }

    /// Rebuilds every component from the retained relation witness. This is more strict than
    /// validating each component in isolation: it catches a copied trace, a re-ordered call batch,
    /// or non-hash cells borrowed from another transfer before an eventual prover sees them.
    pub(crate) fn validate(&self) -> Result<(), FullRelationDirectAirInputError> {
        self.public_inputs.validate()?;
        let expected_non_hash = FullRelationNonHashWitness::from_relation(self.relation);
        expected_non_hash.validate()?;
        if self.non_hash != expected_non_hash {
            return Err(FullRelationDirectAirInputError::DetachedNonHashWitness);
        }

        self.sha384_batch
            .validate()
            .map_err(FullRelationHashBatchError::Batch)?;
        validate_direct_air_copy_constraints(
            &self.non_hash,
            self.public_inputs,
            &self.sha384_batch,
        )?;
        self.sha512_trace.validate()?;

        // The SHA-512 block columns must encode the padded SHA-384 calls.
        // This also checks the byte-to-word boundary
        // for any valid trace with the same dimensions.
        let batch_trace = Sha512AirWitness::from_batch(&self.sha384_batch)?;
        if self.sha512_trace != batch_trace {
            return Err(FullRelationDirectAirInputError::DetachedSha512Trace);
        }

        let expected_batch = full_relation_sha384_batch_witness(self.relation, self.public_inputs)?;
        if self.sha384_batch != expected_batch {
            return Err(FullRelationDirectAirInputError::DetachedSha384Batch);
        }
        Ok(())
    }

    /// The shape originates in the canonical full-relation call plan, not in untrusted prover
    /// input.
    pub(crate) fn sha512_layout(&self) -> crate::hash::sha512_air::Sha512AirLayout {
        self.sha512_trace.layout()
    }

    /// Revalidates the complete fixed relation and then lends its two checked
    /// hash witnesses to the direct full-relation layout builder.  The builder
    /// receives no constructor for detached traces or caller-selected plans.
    pub(crate) fn checked_hash_witnesses(
        &self,
    ) -> Result<(&Sha384BatchWitness, &Sha512AirWitness), FullRelationDirectAirInputError> {
        self.validate()?;
        Ok((&self.sha384_batch, &self.sha512_trace))
    }
}
