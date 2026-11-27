//! Public inputs of a transfer proof. Its canonical digest is the transaction identity; no caller
//! supplies an identifier.

use super::{
    Tsp2AdmissionAnchorContext, Tsp2TransferIdentityError, Tsp2TransferIntent,
    Tsp2TransferIntentId, Tsp2TransferIntentNonce, nullifier::Tsp2NoteNullifier,
    suite_binding::Tsp2SuiteBinding,
};
use tenrai_primitives::{
    Hash384, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS, sha384_domain_hash,
};
use tenrai_wire::{CanonicalDecodeError, Decoder, Encoder};
use thiserror::Error;

/// Fixed format version for one TSP-2 two-input/two-output transfer statement.
pub const TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION: u16 = 3;
/// Domain for the complete TSP-2 public-transfer statement digest.
pub const TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_PUBLIC_TRANSFER_STATEMENT_V3";
/// Width of one TSP-2 finalized-state anchor in this statement.
pub const TSP2_PUBLIC_TRANSFER_ANCHOR_BYTES: usize = 8 + (3 * 48);
/// Width of one ordered TSP-2 confidential-output public pair.
pub const TSP2_PUBLIC_TRANSFER_OUTPUT_BYTES: usize = 2 * 48;
/// Width of one fixed-shape TSP-2 public-transfer statement.
pub const TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES: usize = 2
    + 2
    + (4 * 48)
    + (2 * 8)
    + 16
    + 32
    + TSP2_PUBLIC_TRANSFER_ANCHOR_BYTES
    + (2 * 48)
    + (2 * TSP2_PUBLIC_TRANSFER_OUTPUT_BYTES);

/// Immutable grammar for the TSP-2 fixed-shape public statement.
pub const TSP2_PUBLIC_TRANSFER_STATEMENT_DESCRIPTOR: &[u8] = b"TSP2-V4-PUBLIC-TRANSFER-STATEMENT-DESCRIPTOR\x00\
descriptor_version:u16be=6\x00\
statement_version:u16be=3\x00\
statement_domain:TRAI_TSP2_V4_PUBLIC_TRANSFER_STATEMENT_V3\x00\
fields:statement_version:u16be,protocol_version:u16be,chain_id:hash384,rules_hash:hash384,suite_binding_digest:hash384,resource_schedule_digest:hash384,valid_from_height:u64be,valid_until_height:u64be,public_fee_atoms:u128be,intent_nonce:bytes32,anchor:height:u64be+cut_id:hash384+state_root:hash384+v4_root:hash384,nullifiers:[2]hash384,outputs:[2](note_commitment:hash384+capsule_digest:hash384)\x00\
identity:transaction_id=sha384(statement_domain,canonical_statement_bytes);intent_id_is_derived_by_exact_v4_local_transfer_identity_grammar\x00\
validity:inclusive_u64be+width<=MAX_TRANSACTION_VALIDITY_CUTS+execution_height=current_finalized_predecessor_height+1+first_execution_height=anchor_height+1+last_execution_height-anchor_height<=MAX_TRANSACTION_VALIDITY_CUTS\x00\
anchor_execution_split:historic_anchor_for_membership_and_recipient_registry+current_finalized_descendant_predecessor_for_execution\x00\
nullifiers:exactly_2+nonzero+strictly_ascending+secret_derived_relation_output\x00\
outputs:exactly_2+ordered+nonzero_note_commitment+nonzero_capsule_digest\x00\
fee:public_fee_atoms_only\x00\
private_witness_only:source_note_leaf_index+note_tree_membership_path+source_note_opening+recipient_record+recipient_key+owner_secret+exact_capsule_bytes\x00\
resource_schedule:nonzero+equal_to_the_exact_consensus_schedule_digest\x00\
canonical_bytes:u16be+u16be+4*hash384+2*u64be+u128be+bytes32+anchor152+2*hash384+2*(2*hash384)=700\x00\
activation:rules_with_private_transfers\x00";
/// Domain for the immutable TSP-2 public-statement grammar descriptor.
pub const TSP2_PUBLIC_TRANSFER_STATEMENT_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_V4_PUBLIC_TRANSFER_STATEMENT_DESCRIPTOR_V6";

/// Returns the stable fingerprint of the TSP-2 public-statement grammar.
pub fn tsp2_public_transfer_statement_descriptor_digest() -> Hash384 {
    sha384_domain_hash(
        TSP2_PUBLIC_TRANSFER_STATEMENT_DESCRIPTOR_DOMAIN,
        &[TSP2_PUBLIC_TRANSFER_STATEMENT_DESCRIPTOR],
    )
}

/// The finalized-state anchor used by a TSP-2 public-transfer statement.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Tsp2PublicTransferAnchor {
    height: u64,
    cut_id: Hash384,
    state_root: Hash384,
    private_state_root: Hash384,
}

impl Tsp2PublicTransferAnchor {
    /// Reconstructs the only TSP-2 statement anchor accepted for finalized state.
    pub const fn from_admission_context(context: Tsp2AdmissionAnchorContext) -> Self {
        let anchor = context.anchor();
        Self {
            height: anchor.height(),
            cut_id: anchor.cut_id(),
            state_root: anchor.state_root(),
            private_state_root: anchor.private_state_root(),
        }
    }

    /// Builds a non-ambiguous TSP-2 anchor representation.
    pub fn new(
        height: u64,
        cut_id: Hash384,
        state_root: Hash384,
        private_state_root: Hash384,
    ) -> Result<Self, Tsp2PublicTransferStatementError> {
        let anchor = Self {
            height,
            cut_id,
            state_root,
            private_state_root,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    pub const fn state_root(self) -> Hash384 {
        self.state_root
    }

    pub const fn private_state_root(self) -> Hash384 {
        self.private_state_root
    }

    pub(crate) fn encode(self, encoder: &mut Encoder) {
        encoder.u64(self.height);
        encoder.hash384(self.cut_id);
        encoder.hash384(self.state_root);
        encoder.hash384(self.private_state_root);
    }

    pub(crate) fn decode(
        decoder: &mut Decoder<'_>,
    ) -> Result<Self, Tsp2PublicTransferStatementError> {
        Self::new(
            decoder.u64()?,
            decoder.hash384()?,
            decoder.hash384()?,
            decoder.hash384()?,
        )
    }

    pub(crate) fn validate(self) -> Result<(), Tsp2PublicTransferStatementError> {
        if self.cut_id == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroAnchorCutId);
        }
        if self.state_root == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroAnchorStateRoot);
        }
        if self.private_state_root == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroAnchorPrivateStateRoot);
        }
        Ok(())
    }

    pub(crate) fn require_admission_context(
        self,
        context: Tsp2AdmissionAnchorContext,
    ) -> Result<(), Tsp2PublicTransferStatementError> {
        if self != Self::from_admission_context(context) {
            return Err(Tsp2PublicTransferStatementError::AdmissionAnchorMismatch);
        }
        Ok(())
    }
}

/// One ordered public pair for a confidential TSP-2 output.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Tsp2PublicTransferOutput {
    note_commitment: Hash384,
    capsule_digest: Hash384,
}

impl Tsp2PublicTransferOutput {
    /// Builds one nonzero output commitment and exact-capsule digest pair.
    pub fn new(
        note_commitment: Hash384,
        capsule_digest: Hash384,
    ) -> Result<Self, Tsp2PublicTransferStatementError> {
        let output = Self {
            note_commitment,
            capsule_digest,
        };
        output.validate()?;
        Ok(output)
    }

    pub const fn note_commitment(self) -> Hash384 {
        self.note_commitment
    }

    pub const fn capsule_digest(self) -> Hash384 {
        self.capsule_digest
    }

    pub(crate) fn encode(self, encoder: &mut Encoder) {
        encoder.hash384(self.note_commitment);
        encoder.hash384(self.capsule_digest);
    }

    pub(crate) fn decode(
        decoder: &mut Decoder<'_>,
    ) -> Result<Self, Tsp2PublicTransferStatementError> {
        Self::new(decoder.hash384()?, decoder.hash384()?)
    }

    pub(crate) fn validate(self) -> Result<(), Tsp2PublicTransferStatementError> {
        if self.note_commitment == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroOutputNoteCommitment);
        }
        if self.capsule_digest == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroOutputCapsuleDigest);
        }
        Ok(())
    }
}

/// Fixed public instance for a TSP-2 two-input/two-output transfer proof.
///
/// The canonical statement digest is the transaction identifier. The TSP-2 intent and its output
/// note identifiers are derived locally from the public fields; neither may be supplied by the
/// sender as an independent field.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Tsp2PublicTransferStatement {
    chain_id: Hash384,
    rules_hash: Hash384,
    suite_binding_digest: Hash384,
    resource_schedule_digest: Hash384,
    protocol_version: u16,
    valid_from_height: u64,
    valid_until_height: u64,
    public_fee_atoms: u128,
    intent_nonce: Tsp2TransferIntentNonce,
    anchor: Tsp2PublicTransferAnchor,
    nullifiers: [Tsp2NoteNullifier; 2],
    outputs: [Tsp2PublicTransferOutput; 2],
}

impl Tsp2PublicTransferStatement {
    /// Builds one canonical TSP-2 transfer statement.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: Hash384,
        rules_hash: Hash384,
        suite_binding: Tsp2SuiteBinding,
        resource_schedule_digest: Hash384,
        protocol_version: u16,
        valid_from_height: u64,
        valid_until_height: u64,
        public_fee_atoms: u128,
        intent_nonce: Tsp2TransferIntentNonce,
        anchor: Tsp2PublicTransferAnchor,
        nullifiers: [Tsp2NoteNullifier; 2],
        outputs: [Tsp2PublicTransferOutput; 2],
    ) -> Result<Self, Tsp2PublicTransferStatementError> {
        Self::from_parts(
            chain_id,
            rules_hash,
            suite_binding.digest(),
            resource_schedule_digest,
            protocol_version,
            valid_from_height,
            valid_until_height,
            public_fee_atoms,
            intent_nonce,
            anchor,
            nullifiers,
            outputs,
        )
    }

    /// Decodes and validates exactly one fixed-width TSP-2 public statement.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2PublicTransferStatementError> {
        if bytes.len() != TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES {
            return Err(Tsp2PublicTransferStatementError::WrongLength);
        }

        let mut decoder = Decoder::new(bytes);
        let version = decoder.u16()?;
        if version != TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION {
            return Err(Tsp2PublicTransferStatementError::UnsupportedVersion(
                version,
            ));
        }
        let protocol_version = decoder.u16()?;
        let chain_id = decoder.hash384()?;
        let rules_hash = decoder.hash384()?;
        let suite_binding_digest = decoder.hash384()?;
        let resource_schedule_digest = decoder.hash384()?;
        let valid_from_height = decoder.u64()?;
        let valid_until_height = decoder.u64()?;
        let public_fee_atoms = decoder.u128()?;
        let intent_nonce = Tsp2TransferIntentNonce::from_bytes(decoder.fixed()?)?;
        let anchor = Tsp2PublicTransferAnchor::decode(&mut decoder)?;
        let nullifiers = [
            decode_nullifier(&mut decoder)?,
            decode_nullifier(&mut decoder)?,
        ];
        let outputs = [
            Tsp2PublicTransferOutput::decode(&mut decoder)?,
            Tsp2PublicTransferOutput::decode(&mut decoder)?,
        ];
        decoder.ensure_finished()?;

        Self::from_parts(
            chain_id,
            rules_hash,
            suite_binding_digest,
            resource_schedule_digest,
            protocol_version,
            valid_from_height,
            valid_until_height,
            public_fee_atoms,
            intent_nonce,
            anchor,
            nullifiers,
            outputs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        chain_id: Hash384,
        rules_hash: Hash384,
        suite_binding_digest: Hash384,
        resource_schedule_digest: Hash384,
        protocol_version: u16,
        valid_from_height: u64,
        valid_until_height: u64,
        public_fee_atoms: u128,
        intent_nonce: Tsp2TransferIntentNonce,
        anchor: Tsp2PublicTransferAnchor,
        nullifiers: [Tsp2NoteNullifier; 2],
        outputs: [Tsp2PublicTransferOutput; 2],
    ) -> Result<Self, Tsp2PublicTransferStatementError> {
        let statement = Self {
            chain_id,
            rules_hash,
            suite_binding_digest,
            resource_schedule_digest,
            protocol_version,
            valid_from_height,
            valid_until_height,
            public_fee_atoms,
            intent_nonce,
            anchor,
            nullifiers,
            outputs,
        };
        statement.validate()?;
        Ok(statement)
    }

    /// Rechecks a decoded statement against the TSP-2 suite binding.
    pub fn require_suite_binding(
        self,
        suite_binding: Tsp2SuiteBinding,
    ) -> Result<(), Tsp2PublicTransferStatementError> {
        if self.suite_binding_digest != suite_binding.digest() {
            return Err(Tsp2PublicTransferStatementError::SuiteBindingMismatch);
        }
        Ok(())
    }

    /// Requires every finalized-state field to be reconstructed locally.
    pub fn require_admission_context(
        self,
        context: Tsp2AdmissionAnchorContext,
    ) -> Result<(), Tsp2PublicTransferStatementError> {
        if self.chain_id != context.chain_id() {
            return Err(Tsp2PublicTransferStatementError::AdmissionChainIdMismatch);
        }
        if self.rules_hash != context.rules_hash() {
            return Err(Tsp2PublicTransferStatementError::AdmissionRulesHashMismatch);
        }
        if self.protocol_version != context.protocol_version() {
            return Err(Tsp2PublicTransferStatementError::AdmissionProtocolVersionMismatch);
        }
        self.anchor.require_admission_context(context)
    }

    /// Requires the candidate cut height to remain inside this statement's declared execution
    /// interval.
    ///
    /// The admitted anchor authenticates the historical membership and recipient state used by the
    /// proof. Execution is checked separately against the next cut built from the current local
    /// predecessor, so a valid proof is not restricted to its anchor cut.
    pub fn require_execution_height(
        self,
        execution_height: u64,
    ) -> Result<(), Tsp2PublicTransferStatementError> {
        let first_execution_height = self.first_execution_height()?;
        if execution_height < first_execution_height {
            return Err(
                Tsp2PublicTransferStatementError::ExecutionBeforeAdmissionAnchor {
                    execution_height,
                    first_execution_height,
                },
            );
        }
        if execution_height < self.valid_from_height || execution_height > self.valid_until_height {
            return Err(
                Tsp2PublicTransferStatementError::ExecutionHeightOutsideValidityInterval {
                    execution_height,
                    valid_from_height: self.valid_from_height,
                    valid_until_height: self.valid_until_height,
                },
            );
        }
        Ok(())
    }

    fn first_execution_height(self) -> Result<u64, Tsp2PublicTransferStatementError> {
        self.anchor
            .height()
            .checked_add(1)
            .ok_or(Tsp2PublicTransferStatementError::AnchorHeightCannotAdvance)
    }

    /// Rechecks every structural invariant without authenticating the anchor.
    pub fn validate(self) -> Result<(), Tsp2PublicTransferStatementError> {
        if self.chain_id == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroChainId);
        }
        if self.rules_hash == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroRulesHash);
        }
        if self.suite_binding_digest == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroSuiteBindingDigest);
        }
        if self.resource_schedule_digest == Hash384::ZERO {
            return Err(Tsp2PublicTransferStatementError::ZeroResourceScheduleDigest);
        }
        if self.protocol_version == 0 {
            return Err(Tsp2PublicTransferStatementError::ZeroProtocolVersion);
        }
        if self.valid_until_height < self.valid_from_height {
            return Err(Tsp2PublicTransferStatementError::EmptyValidityInterval);
        }
        if self.valid_until_height - self.valid_from_height > MAX_TRANSACTION_VALIDITY_CUTS {
            return Err(Tsp2PublicTransferStatementError::ValidityWindowTooLong);
        }
        self.anchor.validate()?;
        let first_execution_height = self.first_execution_height()?;
        if self.valid_until_height < first_execution_height {
            return Err(
                Tsp2PublicTransferStatementError::NoExecutableCandidateHeight {
                    valid_until_height: self.valid_until_height,
                    first_execution_height,
                },
            );
        }
        if self.valid_until_height - self.anchor.height() > MAX_TRANSACTION_VALIDITY_CUTS {
            return Err(
                Tsp2PublicTransferStatementError::ExecutionHorizonExceedsRetention {
                    anchor_height: self.anchor.height(),
                    valid_until_height: self.valid_until_height,
                },
            );
        }
        if self.nullifiers[0] >= self.nullifiers[1] {
            return Err(Tsp2PublicTransferStatementError::NullifiersNotStrictlyAscending);
        }
        self.outputs[0].validate()?;
        self.outputs[1].validate()?;
        if self.outputs[0].note_commitment() == self.outputs[1].note_commitment() {
            return Err(Tsp2PublicTransferStatementError::DuplicateOutputNoteCommitment);
        }
        if self.outputs[0].capsule_digest() == self.outputs[1].capsule_digest() {
            return Err(Tsp2PublicTransferStatementError::DuplicateOutputCapsuleDigest);
        }
        if self.public_fee_atoms == 0 {
            return Err(Tsp2PublicTransferStatementError::ZeroPublicFee);
        }
        self.intent()?;
        Ok(())
    }

    /// Serializes the fixed TSP-2 public input in consensus-order layout.
    pub fn canonical_bytes(self) -> [u8; TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION);
        encoder.u16(self.protocol_version);
        encoder.hash384(self.chain_id);
        encoder.hash384(self.rules_hash);
        encoder.hash384(self.suite_binding_digest);
        encoder.hash384(self.resource_schedule_digest);
        encoder.u64(self.valid_from_height);
        encoder.u64(self.valid_until_height);
        encoder.u128(self.public_fee_atoms);
        encoder.bytes(&self.intent_nonce.as_bytes());
        self.anchor.encode(&mut encoder);
        for nullifier in self.nullifiers {
            encoder.hash384(nullifier.as_hash384());
        }
        for output in self.outputs {
            output.encode(&mut encoder);
        }
        encoder
            .finish()
            .try_into()
            .expect("fixed TSP-2 public-transfer statement length")
    }

    /// Commits every canonical public field under the fixed TSP-2 statement domain.
    pub fn digest(self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&bytes])
    }

    /// Builds the local TSP-2 transfer intent bound by this statement.
    pub(crate) fn intent(self) -> Result<Tsp2TransferIntent, Tsp2TransferIdentityError> {
        Tsp2TransferIntent::new(
            TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION,
            self.protocol_version,
            self.chain_id,
            self.rules_hash,
            self.suite_binding_digest,
            self.valid_from_height,
            self.valid_until_height,
            self.public_fee_atoms,
            self.intent_nonce,
            [
                self.nullifiers[0].as_hash384(),
                self.nullifiers[1].as_hash384(),
            ],
        )
    }

    /// Derives the non-caller-supplied TSP-2 intent identity for its outputs.
    pub(crate) fn intent_id(self) -> Result<Tsp2TransferIntentId, Tsp2TransferIdentityError> {
        self.intent()?.id()
    }

    #[cfg(test)]
    pub const fn version(self) -> u16 {
        TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn rules_hash(self) -> Hash384 {
        self.rules_hash
    }

    pub const fn suite_binding_digest(self) -> Hash384 {
        self.suite_binding_digest
    }

    /// Returns the resource schedule the proof must bind.
    pub const fn resource_schedule_digest(self) -> Hash384 {
        self.resource_schedule_digest
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn valid_from_height(self) -> u64 {
        self.valid_from_height
    }

    pub const fn valid_until_height(self) -> u64 {
        self.valid_until_height
    }

    pub(crate) const fn intent_nonce(self) -> Tsp2TransferIntentNonce {
        self.intent_nonce
    }

    pub const fn anchor(self) -> Tsp2PublicTransferAnchor {
        self.anchor
    }

    pub const fn nullifiers(self) -> [Tsp2NoteNullifier; 2] {
        self.nullifiers
    }

    pub const fn outputs(self) -> [Tsp2PublicTransferOutput; 2] {
        self.outputs
    }

    #[cfg(test)]
    pub fn output_at(&self, index: usize) -> Option<Tsp2PublicTransferOutput> {
        self.outputs.get(index).copied()
    }

    pub const fn public_fee_atoms(self) -> u128 {
        self.public_fee_atoms
    }
}

fn decode_nullifier(
    decoder: &mut Decoder<'_>,
) -> Result<Tsp2NoteNullifier, Tsp2PublicTransferStatementError> {
    Tsp2NoteNullifier::from_hash384(decoder.hash384()?)
        .map_err(|_| Tsp2PublicTransferStatementError::ZeroNullifier)
}

/// Failure while constructing or decoding one TSP-2 public-transfer statement.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2PublicTransferStatementError {
    #[error("TSP-2 public transfer statement has the wrong length")]
    WrongLength,
    #[error("unsupported TSP-2 public transfer statement version {0}")]
    UnsupportedVersion(u16),
    #[error("TSP-2 public transfer statement has a zero chain ID")]
    ZeroChainId,
    #[error("TSP-2 public transfer statement has a zero rules hash")]
    ZeroRulesHash,
    #[error("TSP-2 public transfer statement has a zero suite-binding digest")]
    ZeroSuiteBindingDigest,
    #[error("TSP-2 public transfer statement has a zero resource-schedule digest")]
    ZeroResourceScheduleDigest,
    #[error("TSP-2 public transfer statement has a zero protocol version")]
    ZeroProtocolVersion,
    #[error("TSP-2 public transfer statement has an empty validity interval")]
    EmptyValidityInterval,
    #[error("TSP-2 public transfer statement validity interval exceeds the protocol limit")]
    ValidityWindowTooLong,
    #[error(
        "TSP-2 public transfer statement expires at height {valid_until_height}, beyond the bounded historical retention horizon from anchor {anchor_height}"
    )]
    ExecutionHorizonExceedsRetention {
        anchor_height: u64,
        valid_until_height: u64,
    },
    #[error("TSP-2 public transfer statement anchor cannot advance to a candidate cut height")]
    AnchorHeightCannotAdvance,
    #[error(
        "TSP-2 public transfer statement expires at height {valid_until_height} before its first candidate height {first_execution_height}"
    )]
    NoExecutableCandidateHeight {
        valid_until_height: u64,
        first_execution_height: u64,
    },
    #[error(
        "TSP-2 public transfer statement cannot execute at height {execution_height} before its first candidate height {first_execution_height}"
    )]
    ExecutionBeforeAdmissionAnchor {
        execution_height: u64,
        first_execution_height: u64,
    },
    #[error(
        "TSP-2 public transfer statement cannot execute at height {execution_height}; its valid interval is {valid_from_height} through {valid_until_height}"
    )]
    ExecutionHeightOutsideValidityInterval {
        execution_height: u64,
        valid_from_height: u64,
        valid_until_height: u64,
    },
    #[error("TSP-2 public transfer statement anchor has a zero cut ID")]
    ZeroAnchorCutId,
    #[error("TSP-2 public transfer statement anchor has a zero state root")]
    ZeroAnchorStateRoot,
    #[error("TSP-2 public transfer statement anchor has a zero TSP-2 root")]
    ZeroAnchorPrivateStateRoot,
    #[error("TSP-2 public transfer statement anchor does not match finalized state")]
    AdmissionAnchorMismatch,
    #[error("TSP-2 public transfer statement chain ID does not match finalized state")]
    AdmissionChainIdMismatch,
    #[error("TSP-2 public transfer statement rules hash does not match finalized state")]
    AdmissionRulesHashMismatch,
    #[error("TSP-2 public transfer statement protocol version does not match finalized state")]
    AdmissionProtocolVersionMismatch,
    #[error("TSP-2 public transfer statement has a zero public nullifier")]
    ZeroNullifier,
    #[error("TSP-2 public transfer statement nullifiers are not strictly ascending")]
    NullifiersNotStrictlyAscending,
    #[error("TSP-2 public transfer statement output has a zero note commitment")]
    ZeroOutputNoteCommitment,
    #[error("TSP-2 public transfer statement output has a zero capsule digest")]
    ZeroOutputCapsuleDigest,
    #[error("TSP-2 public transfer statement outputs reuse one note commitment")]
    DuplicateOutputNoteCommitment,
    #[error("TSP-2 public transfer statement outputs reuse one capsule digest")]
    DuplicateOutputCapsuleDigest,
    #[error("TSP-2 public transfer statement has a zero public fee")]
    ZeroPublicFee,
    #[error("TSP-2 public transfer statement does not match the supplied suite binding")]
    SuiteBindingMismatch,
    #[error(transparent)]
    Identity(#[from] Tsp2TransferIdentityError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

#[cfg(test)]
mod tests;
