//! ENTER and EXIT share a 412-byte prefix with TRANSFER. The digest domain
//! selects the class and the count byte selects the shape.

use super::{
    Tsp2AdmissionAnchorContext, Tsp2PublicTransferAnchor, Tsp2PublicTransferOutput,
    Tsp2PublicTransferStatementError, Tsp2TransferIdentityError,
    nullifier::Tsp2NoteNullifier,
    transfer_identity::{Tsp2NoteId, Tsp2TransferIntentId, tsp2_note_id},
};
use tenrai_primitives::{
    Hash384, SPEND_LOCK_BYTES, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS,
    sha384_domain_hash,
};
use tenrai_wire::{CanonicalDecodeError, Decoder, Encoder};
use thiserror::Error;

pub const TSP2_CLASS_STATEMENT_VERSION: u16 = 1;
pub const TSP2_ENTER_STATEMENT_DOMAIN: &[u8] = b"TRAI_TSP2_ENTER_STATEMENT_V1";
pub const TSP2_EXIT_STATEMENT_DOMAIN: &[u8] = b"TRAI_TSP2_EXIT_STATEMENT_V1";
const ENTER_INTENT_DOMAIN: &[u8] = b"TRAI_TSP2_ENTER_INTENT_V1";
const ENTER_INTENT_VERSION: u16 = 1;
/// The bytes every ENTER and EXIT statement starts with.
pub const TSP2_CLASS_PREFIX_BYTES: usize = 2 + 2 + 4 * 48 + 2 * 8 + 16 + 32 + 8 + 3 * 48;
const ENTER_OUTPUTS_OFFSET: usize = TSP2_CLASS_PREFIX_BYTES + 16 + 48 + 1;
const EXIT_NULLIFIERS_OFFSET: usize = TSP2_CLASS_PREFIX_BYTES + 16 + SPEND_LOCK_BYTES + 1;

/// The length of an ENTER statement with `outputs` notes.
pub const fn tsp2_enter_statement_bytes(outputs: usize) -> usize {
    ENTER_OUTPUTS_OFFSET + outputs * 2 * 48
}

/// The length of an EXIT statement from `sources` notes.
pub const fn tsp2_exit_statement_bytes(sources: usize) -> usize {
    EXIT_NULLIFIERS_OFFSET + sources * 48
}

/// The fields every ENTER and EXIT statement begins with, the same as a transfer's.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Tsp2ClassPrefix {
    pub protocol_version: u16,
    pub chain_id: Hash384,
    pub rules_hash: Hash384,
    pub suite_binding_digest: Hash384,
    pub resource_schedule_digest: Hash384,
    pub valid_from_height: u64,
    pub valid_until_height: u64,
    pub fee_atoms: u128,
    pub intent_nonce: [u8; 32],
    pub anchor: Tsp2PublicTransferAnchor,
}

impl Tsp2ClassPrefix {
    /// The rules the statement was made under.
    pub fn rules(&self) -> crate::RuleSetId {
        crate::RuleSetId {
            protocol_version: self.protocol_version,
            params_hash: self.rules_hash,
        }
    }

    /// The structural rules of the transfer statement: no zero field, a validity window within the
    /// protocol limit that starts after the anchor, a fee.
    pub fn validate(&self) -> Result<(), Tsp2ClassStatementError> {
        use Tsp2PublicTransferStatementError as Prefix;
        let zero = [
            (self.chain_id, Prefix::ZeroChainId),
            (self.rules_hash, Prefix::ZeroRulesHash),
            (self.suite_binding_digest, Prefix::ZeroSuiteBindingDigest),
            (
                self.resource_schedule_digest,
                Prefix::ZeroResourceScheduleDigest,
            ),
        ];
        for (value, error) in zero {
            if value == Hash384::ZERO {
                return Err(error.into());
            }
        }
        if self.protocol_version == 0 {
            return Err(Prefix::ZeroProtocolVersion.into());
        }
        if self.valid_until_height < self.valid_from_height {
            return Err(Prefix::EmptyValidityInterval.into());
        }
        if self.valid_until_height - self.valid_from_height > MAX_TRANSACTION_VALIDITY_CUTS {
            return Err(Prefix::ValidityWindowTooLong.into());
        }
        self.anchor.validate()?;
        let first_execution_height = self.first_execution_height()?;
        if self.valid_until_height < first_execution_height {
            return Err(Prefix::NoExecutableCandidateHeight {
                valid_until_height: self.valid_until_height,
                first_execution_height,
            }
            .into());
        }
        if self.valid_until_height - self.anchor.height() > MAX_TRANSACTION_VALIDITY_CUTS {
            return Err(Prefix::ExecutionHorizonExceedsRetention {
                anchor_height: self.anchor.height(),
                valid_until_height: self.valid_until_height,
            }
            .into());
        }
        if self.fee_atoms == 0 {
            return Err(Prefix::ZeroPublicFee.into());
        }
        if self.intent_nonce == [0; 32] {
            return Err(Tsp2TransferIdentityError::ZeroIntentNonce.into());
        }
        Ok(())
    }

    fn first_execution_height(&self) -> Result<u64, Tsp2ClassStatementError> {
        self.anchor
            .height()
            .checked_add(1)
            .ok_or(Tsp2PublicTransferStatementError::AnchorHeightCannotAdvance.into())
    }

    /// Requires the chain, rules and anchor to be those of a finalized cut of this node.
    pub fn require_admission_context(
        &self,
        context: Tsp2AdmissionAnchorContext,
    ) -> Result<(), Tsp2ClassStatementError> {
        use Tsp2PublicTransferStatementError as Prefix;
        if self.chain_id != context.chain_id() {
            return Err(Prefix::AdmissionChainIdMismatch.into());
        }
        if self.rules_hash != context.rules_hash() {
            return Err(Prefix::AdmissionRulesHashMismatch.into());
        }
        if self.protocol_version != context.protocol_version() {
            return Err(Prefix::AdmissionProtocolVersionMismatch.into());
        }
        Ok(self.anchor.require_admission_context(context)?)
    }

    /// Requires `execution_height` to lie after the anchor and inside the validity window.
    pub fn require_execution_height(
        &self,
        execution_height: u64,
    ) -> Result<(), Tsp2ClassStatementError> {
        let first_execution_height = self.first_execution_height()?;
        if execution_height < first_execution_height {
            return Err(
                Tsp2PublicTransferStatementError::ExecutionBeforeAdmissionAnchor {
                    execution_height,
                    first_execution_height,
                }
                .into(),
            );
        }
        if execution_height < self.valid_from_height || execution_height > self.valid_until_height {
            return Err(
                Tsp2PublicTransferStatementError::ExecutionHeightOutsideValidityInterval {
                    execution_height,
                    valid_from_height: self.valid_from_height,
                    valid_until_height: self.valid_until_height,
                }
                .into(),
            );
        }
        Ok(())
    }

    fn encode(&self, encoder: &mut Encoder) {
        encoder.u16(TSP2_CLASS_STATEMENT_VERSION);
        encoder.u16(self.protocol_version);
        encoder.hash384(self.chain_id);
        encoder.hash384(self.rules_hash);
        encoder.hash384(self.suite_binding_digest);
        encoder.hash384(self.resource_schedule_digest);
        encoder.u64(self.valid_from_height);
        encoder.u64(self.valid_until_height);
        encoder.u128(self.fee_atoms);
        encoder.bytes(&self.intent_nonce);
        self.anchor.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Tsp2ClassStatementError> {
        let version = decoder.u16()?;
        if version != TSP2_CLASS_STATEMENT_VERSION {
            return Err(Tsp2ClassStatementError::UnsupportedVersion(version));
        }
        Ok(Self {
            protocol_version: decoder.u16()?,
            chain_id: decoder.hash384()?,
            rules_hash: decoder.hash384()?,
            suite_binding_digest: decoder.hash384()?,
            resource_schedule_digest: decoder.hash384()?,
            valid_from_height: decoder.u64()?,
            valid_until_height: decoder.u64()?,
            fee_atoms: decoder.u128()?,
            intent_nonce: decoder.fixed()?,
            anchor: Tsp2PublicTransferAnchor::decode(decoder)?,
        })
    }
}

fn count(items: usize) -> Result<u8, Tsp2ClassStatementError> {
    match items {
        1 | 2 => Ok(items as u8),
        _ => Err(Tsp2ClassStatementError::UnsupportedCount(items)),
    }
}

/// The public statement of an ENTER: transparent inputs worth `entered_atoms` become one or two
/// notes and the fee.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Tsp2EnterStatement {
    prefix: Tsp2ClassPrefix,
    entered_atoms: u128,
    inputs_digest: Hash384,
    outputs: Vec<Tsp2PublicTransferOutput>,
}

impl Tsp2EnterStatement {
    pub fn new(
        prefix: Tsp2ClassPrefix,
        entered_atoms: u128,
        inputs_digest: Hash384,
        outputs: Vec<Tsp2PublicTransferOutput>,
    ) -> Result<Self, Tsp2ClassStatementError> {
        let statement = Self {
            prefix,
            entered_atoms,
            inputs_digest,
            outputs,
        };
        statement.validate()?;
        Ok(statement)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2ClassStatementError> {
        let mut decoder = Decoder::new(bytes);
        let prefix = Tsp2ClassPrefix::decode(&mut decoder)?;
        let entered_atoms = decoder.u128()?;
        let inputs_digest = decoder.hash384()?;
        let outputs = usize::from(decoder.u8()?);
        count(outputs)?;
        let outputs = (0..outputs)
            .map(|_| Tsp2PublicTransferOutput::decode(&mut decoder))
            .collect::<Result<_, _>>()?;
        decoder.ensure_finished()?;
        Self::new(prefix, entered_atoms, inputs_digest, outputs)
    }

    fn validate(&self) -> Result<(), Tsp2ClassStatementError> {
        self.prefix.validate()?;
        count(self.outputs.len())?;
        for output in &self.outputs {
            output.validate()?;
        }
        if let [first, second] = self.outputs[..] {
            if first.note_commitment() == second.note_commitment() {
                return Err(Tsp2PublicTransferStatementError::DuplicateOutputNoteCommitment.into());
            }
            if first.capsule_digest() == second.capsule_digest() {
                return Err(Tsp2PublicTransferStatementError::DuplicateOutputCapsuleDigest.into());
            }
        }
        if self.inputs_digest == Hash384::ZERO {
            return Err(Tsp2ClassStatementError::ZeroInputsDigest);
        }
        if self.entered_atoms <= self.prefix.fee_atoms {
            return Err(Tsp2ClassStatementError::NothingEntered);
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        self.prefix.encode(&mut encoder);
        encoder.u128(self.entered_atoms);
        encoder.hash384(self.inputs_digest);
        encoder.u8(self.outputs.len() as u8);
        for output in &self.outputs {
            output.encode(&mut encoder);
        }
        encoder.finish()
    }

    pub fn digest(&self) -> Hash384 {
        sha384_domain_hash(TSP2_ENTER_STATEMENT_DOMAIN, &[&self.canonical_bytes()])
    }

    /// The intent the note IDs derive from: every field before the outputs.
    pub(crate) fn intent_id(&self) -> Result<Tsp2TransferIntentId, Tsp2ClassStatementError> {
        let bytes = self.canonical_bytes();
        Ok(Tsp2TransferIntentId::from_hash384(sha384_domain_hash(
            ENTER_INTENT_DOMAIN,
            &[
                &ENTER_INTENT_VERSION.to_be_bytes(),
                &bytes[..ENTER_OUTPUTS_OFFSET],
            ],
        ))?)
    }

    /// The note ID of every output, in order.
    pub(crate) fn note_ids(&self) -> Result<Vec<Tsp2NoteId>, Tsp2ClassStatementError> {
        let intent = self.intent_id()?;
        (0..self.outputs.len())
            .map(|index| Ok(tsp2_note_id(intent, index as u8)?))
            .collect()
    }

    pub const fn prefix(&self) -> &Tsp2ClassPrefix {
        &self.prefix
    }

    pub const fn entered_atoms(&self) -> u128 {
        self.entered_atoms
    }

    pub const fn inputs_digest(&self) -> Hash384 {
        self.inputs_digest
    }

    pub fn outputs(&self) -> &[Tsp2PublicTransferOutput] {
        &self.outputs
    }
}

/// The public statement of an EXIT: one or two notes become `amount_atoms` paid to `destination`
/// and the fee.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Tsp2ExitStatement {
    prefix: Tsp2ClassPrefix,
    amount_atoms: u128,
    destination: SpendLock,
    nullifiers: Vec<Tsp2NoteNullifier>,
}

impl Tsp2ExitStatement {
    pub fn new(
        prefix: Tsp2ClassPrefix,
        amount_atoms: u128,
        destination: SpendLock,
        nullifiers: Vec<Tsp2NoteNullifier>,
    ) -> Result<Self, Tsp2ClassStatementError> {
        let statement = Self {
            prefix,
            amount_atoms,
            destination,
            nullifiers,
        };
        statement.validate()?;
        Ok(statement)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2ClassStatementError> {
        let mut decoder = Decoder::new(bytes);
        let prefix = Tsp2ClassPrefix::decode(&mut decoder)?;
        let amount_atoms = decoder.u128()?;
        let destination = SpendLock::from_bytes(decoder.fixed()?)
            .map_err(|_| Tsp2ClassStatementError::UnsupportedDestination)?;
        let sources = usize::from(decoder.u8()?);
        count(sources)?;
        let nullifiers = (0..sources)
            .map(|_| {
                Tsp2NoteNullifier::from_hash384(decoder.hash384()?)
                    .map_err(|_| Tsp2PublicTransferStatementError::ZeroNullifier.into())
            })
            .collect::<Result<_, Tsp2ClassStatementError>>()?;
        decoder.ensure_finished()?;
        Self::new(prefix, amount_atoms, destination, nullifiers)
    }

    fn validate(&self) -> Result<(), Tsp2ClassStatementError> {
        self.prefix.validate()?;
        count(self.nullifiers.len())?;
        if self.nullifiers.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Tsp2PublicTransferStatementError::NullifiersNotStrictlyAscending.into());
        }
        if self.amount_atoms == 0 {
            return Err(Tsp2ClassStatementError::ZeroAmount);
        }
        self.destination
            .validate()
            .map_err(|_| Tsp2ClassStatementError::UnsupportedDestination)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        self.prefix.encode(&mut encoder);
        encoder.u128(self.amount_atoms);
        encoder.bytes(self.destination.as_bytes());
        encoder.u8(self.nullifiers.len() as u8);
        for nullifier in &self.nullifiers {
            encoder.hash384(nullifier.as_hash384());
        }
        encoder.finish()
    }

    pub fn digest(&self) -> Hash384 {
        sha384_domain_hash(TSP2_EXIT_STATEMENT_DOMAIN, &[&self.canonical_bytes()])
    }

    pub const fn prefix(&self) -> &Tsp2ClassPrefix {
        &self.prefix
    }

    pub const fn amount_atoms(&self) -> u128 {
        self.amount_atoms
    }

    pub const fn destination(&self) -> SpendLock {
        self.destination
    }

    pub fn nullifiers(&self) -> &[Tsp2NoteNullifier] {
        &self.nullifiers
    }
}

/// Failure while building or decoding an ENTER or EXIT statement.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2ClassStatementError {
    #[error("unsupported TSP-2 ENTER or EXIT statement version {0}")]
    UnsupportedVersion(u16),
    #[error("an ENTER or EXIT has one or two notes, not {0}")]
    UnsupportedCount(usize),
    #[error("the ENTER statement has a zero inputs digest")]
    ZeroInputsDigest,
    #[error("the ENTER statement enters no more than its fee")]
    NothingEntered,
    #[error("the EXIT statement pays a zero amount")]
    ZeroAmount,
    #[error("the EXIT statement's destination is not a supported spend lock")]
    UnsupportedDestination,
    #[error(transparent)]
    Statement(#[from] Tsp2PublicTransferStatementError),
    #[error(transparent)]
    Identity(#[from] Tsp2TransferIdentityError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

#[cfg(test)]
#[path = "statement_tests.rs"]
mod tests;
