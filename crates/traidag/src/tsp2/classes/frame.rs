//! Wire format for ENTER and EXIT. ENTER includes signed funding and output capsules.
//! Parsing binds each capsule to its output. Admission checks proofs and funding.

use core::fmt;

use super::{
    capsule::{TSP2_CAPSULE_BYTES, Tsp2Capsule, Tsp2CapsuleContext},
    class_statement::{Tsp2ClassStatementError, Tsp2EnterStatement, Tsp2ExitStatement},
    note_opening::Tsp2NoteCommitmentContext,
};
use tenrai_wire::{CanonicalDecodeError, Decoder, Encoder, TransactionLimits, WireTransaction};
use thiserror::Error;

/// The framing version of an ENTER or EXIT.
const CLASS_FRAME_VERSION: u16 = 1;

/// ENTER and EXIT frame errors. Proof verification runs separately.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2ClassFrameError {
    #[error("unsupported TSP-2 frame version {0}")]
    UnsupportedVersion(u16),
    #[error("the frame has {declared} bytes, more than the {maximum} the schedule allows")]
    FrameTooLong { declared: u64, maximum: u64 },
    #[error("the proof is empty")]
    EmptyProof,
    #[error("the proof has {declared} bytes, more than the {maximum} the profile allows")]
    ProofTooLong { declared: u64, maximum: u64 },
    #[error(transparent)]
    Statement(#[from] Tsp2ClassStatementError),
    #[error("the transparent inputs do not decode: {0}")]
    Inputs(String),
    #[error("the ENTER has {received} capsules for {expected} outputs")]
    CapsuleCount { expected: usize, received: usize },
    #[error("capsule {0} does not decode")]
    InvalidCapsule(u8),
    #[error("capsule {0} is not the one its output commits to")]
    CapsuleDigestMismatch(u8),
    #[error("the frame is not canonical")]
    NonCanonical,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

/// One ENTER: transparent inputs worth the entered amount become the notes of its statement.
#[derive(Clone, Eq, PartialEq)]
pub struct Tsp2EnterFrame {
    statement: Tsp2EnterStatement,
    inputs: WireTransaction,
    capsules: Vec<Tsp2Capsule>,
    proof: Vec<u8>,
}

impl fmt::Debug for Tsp2EnterFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tsp2EnterFrame")
            .field("statement_digest", &self.statement.digest())
            .field("inputs", &self.inputs.body().inputs().len())
            .field("proof_bytes", &self.proof.len())
            .finish_non_exhaustive()
    }
}

impl Tsp2EnterFrame {
    pub(crate) fn new(
        statement: Tsp2EnterStatement,
        inputs: WireTransaction,
        capsules: Vec<Tsp2Capsule>,
        proof: Vec<u8>,
        maximum_proof_bytes: u64,
    ) -> Result<Self, Tsp2ClassFrameError> {
        validate_proof(&proof, maximum_proof_bytes)?;
        bind_capsules(&statement, &capsules)?;
        Ok(Self {
            statement,
            inputs,
            capsules,
            proof,
        })
    }

    pub fn from_profile_bytes(
        bytes: &[u8],
        profile: super::profile::Tsp2Profile,
        limits: TransactionLimits,
    ) -> Result<Self, Tsp2ClassFrameError> {
        let declared = bytes.len() as u64;
        let maximum = profile.max_wire_bytes();
        if declared > maximum {
            return Err(Tsp2ClassFrameError::FrameTooLong { declared, maximum });
        }
        Self::from_canonical_bytes(bytes, profile.max_proof_bytes(), limits)
    }

    /// Parses exactly one ENTER under the proof limit of the profile and the transaction limits
    /// of the ledger.
    pub fn from_canonical_bytes(
        bytes: &[u8],
        maximum_proof_bytes: u64,
        limits: TransactionLimits,
    ) -> Result<Self, Tsp2ClassFrameError> {
        let mut decoder = Decoder::new(bytes);
        read_version(&mut decoder)?;
        let statement_bytes = usize::from(decoder.u16()?);
        let statement = Tsp2EnterStatement::from_canonical_bytes(decoder.bytes(statement_bytes)?)?;
        let inputs_bytes =
            usize::try_from(decoder.u32()?).map_err(|_| Tsp2ClassFrameError::NonCanonical)?;
        let inputs = WireTransaction::from_bytes(decoder.bytes(inputs_bytes)?, limits)
            .map_err(|error| Tsp2ClassFrameError::Inputs(error.to_string()))?;
        let mut capsules = Vec::with_capacity(statement.outputs().len());
        for index in 0..statement.outputs().len() {
            let capsule: [u8; TSP2_CAPSULE_BYTES] = decoder.fixed()?;
            capsules.push(
                Tsp2Capsule::from_canonical_bytes(&capsule)
                    .map_err(|_| Tsp2ClassFrameError::InvalidCapsule(index as u8))?,
            );
        }
        let proof = read_proof(&mut decoder, maximum_proof_bytes)?;
        decoder.ensure_finished()?;
        let frame = Self::new(statement, inputs, capsules, proof, maximum_proof_bytes)?;
        if frame.canonical_bytes() != bytes {
            return Err(Tsp2ClassFrameError::NonCanonical);
        }
        Ok(frame)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u16(CLASS_FRAME_VERSION);
        let statement = self.statement.canonical_bytes();
        encoder.u16(u16::try_from(statement.len()).expect("an ENTER statement fits a u16 length"));
        encoder.bytes(&statement);
        encoder.length_prefixed(&self.inputs.canonical_bytes());
        for capsule in &self.capsules {
            encoder.bytes(capsule.canonical_bytes());
        }
        encoder.length_prefixed(&self.proof);
        encoder.finish()
    }

    pub const fn statement(&self) -> &Tsp2EnterStatement {
        &self.statement
    }

    pub const fn inputs(&self) -> &WireTransaction {
        &self.inputs
    }

    pub(crate) fn capsules(&self) -> &[Tsp2Capsule] {
        &self.capsules
    }

    pub fn proof(&self) -> &[u8] {
        &self.proof
    }
}

/// One EXIT: the notes its nullifiers spend become the amount at its destination.
#[derive(Clone, Eq, PartialEq)]
pub struct Tsp2ExitFrame {
    statement: Tsp2ExitStatement,
    proof: Vec<u8>,
}

impl fmt::Debug for Tsp2ExitFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tsp2ExitFrame")
            .field("statement_digest", &self.statement.digest())
            .field("proof_bytes", &self.proof.len())
            .finish_non_exhaustive()
    }
}

impl Tsp2ExitFrame {
    pub fn new(
        statement: Tsp2ExitStatement,
        proof: Vec<u8>,
        maximum_proof_bytes: u64,
    ) -> Result<Self, Tsp2ClassFrameError> {
        validate_proof(&proof, maximum_proof_bytes)?;
        Ok(Self { statement, proof })
    }

    pub fn from_canonical_bytes(
        bytes: &[u8],
        maximum_proof_bytes: u64,
    ) -> Result<Self, Tsp2ClassFrameError> {
        let mut decoder = Decoder::new(bytes);
        read_version(&mut decoder)?;
        let statement_bytes = usize::from(decoder.u16()?);
        let statement = Tsp2ExitStatement::from_canonical_bytes(decoder.bytes(statement_bytes)?)?;
        let proof = read_proof(&mut decoder, maximum_proof_bytes)?;
        decoder.ensure_finished()?;
        let frame = Self::new(statement, proof, maximum_proof_bytes)?;
        if frame.canonical_bytes() != bytes {
            return Err(Tsp2ClassFrameError::NonCanonical);
        }
        Ok(frame)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u16(CLASS_FRAME_VERSION);
        let statement = self.statement.canonical_bytes();
        encoder.u16(u16::try_from(statement.len()).expect("an EXIT statement fits a u16 length"));
        encoder.bytes(&statement);
        encoder.length_prefixed(&self.proof);
        encoder.finish()
    }

    pub const fn statement(&self) -> &Tsp2ExitStatement {
        &self.statement
    }

    pub fn proof(&self) -> &[u8] {
        &self.proof
    }
}

fn read_version(decoder: &mut Decoder<'_>) -> Result<(), Tsp2ClassFrameError> {
    let version = decoder.u16()?;
    if version != CLASS_FRAME_VERSION {
        return Err(Tsp2ClassFrameError::UnsupportedVersion(version));
    }
    Ok(())
}

/// Reads the length first and refuses an oversized proof before taking its bytes.
fn read_proof(
    decoder: &mut Decoder<'_>,
    maximum_proof_bytes: u64,
) -> Result<Vec<u8>, Tsp2ClassFrameError> {
    let declared = u64::from(decoder.u32()?);
    if declared > maximum_proof_bytes {
        return Err(Tsp2ClassFrameError::ProofTooLong {
            declared,
            maximum: maximum_proof_bytes,
        });
    }
    let length = usize::try_from(declared).map_err(|_| Tsp2ClassFrameError::NonCanonical)?;
    Ok(decoder.bytes(length)?.to_vec())
}

fn validate_proof(proof: &[u8], maximum_proof_bytes: u64) -> Result<(), Tsp2ClassFrameError> {
    if proof.is_empty() {
        return Err(Tsp2ClassFrameError::EmptyProof);
    }
    let declared = u64::try_from(proof.len()).unwrap_or(u64::MAX);
    if declared > maximum_proof_bytes || declared > u64::from(u32::MAX) {
        return Err(Tsp2ClassFrameError::ProofTooLong {
            declared,
            maximum: maximum_proof_bytes,
        });
    }
    Ok(())
}

/// Every capsule must be the one whose digest its output states, under the creation namespace of
/// the statement.
fn bind_capsules(
    statement: &Tsp2EnterStatement,
    capsules: &[Tsp2Capsule],
) -> Result<(), Tsp2ClassFrameError> {
    if capsules.len() != statement.outputs().len() {
        return Err(Tsp2ClassFrameError::CapsuleCount {
            expected: statement.outputs().len(),
            received: capsules.len(),
        });
    }
    let prefix = statement.prefix();
    let creation = Tsp2NoteCommitmentContext::from_captured_namespace(
        prefix.chain_id,
        prefix.suite_binding_digest,
    )
    .map_err(|_| Tsp2ClassFrameError::InvalidCapsule(0))?;
    for (index, (output, capsule)) in statement.outputs().iter().zip(capsules).enumerate() {
        let index = index as u8;
        let context = Tsp2CapsuleContext::new(creation, output.note_commitment())
            .map_err(|_| Tsp2ClassFrameError::InvalidCapsule(index))?;
        let digest = capsule
            .digest(context)
            .map_err(|_| Tsp2ClassFrameError::InvalidCapsule(index))?;
        if digest != output.capsule_digest() {
            return Err(Tsp2ClassFrameError::CapsuleDigestMismatch(index));
        }
    }
    Ok(())
}
