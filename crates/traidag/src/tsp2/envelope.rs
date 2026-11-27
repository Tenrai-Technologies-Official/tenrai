//! TRANSFER frame encoding. Parsing binds output capsules to the public
//! statement. The pinned verifier checks the proof and capsule construction.

use core::fmt;

use super::{
    capsule::{TSP2_CAPSULE_BYTES, Tsp2Capsule, Tsp2CapsuleContext, Tsp2CapsuleError},
    note_opening::Tsp2NoteCommitmentContext,
    statement::{
        TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES, Tsp2PublicTransferStatement,
        Tsp2PublicTransferStatementError,
    },
};
use tenrai_wire::{CanonicalDecodeError, Decoder, Encoder};
use thiserror::Error;

/// The framing version of an artifact.
pub(crate) const TSP2_ARTIFACT_FRAME_VERSION: u16 = 1;
/// Bytes preceding the variable-length opaque proof body.
pub(crate) const TSP2_ARTIFACT_FRAME_FIXED_BYTES: usize =
    2 + TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES + (2 * TSP2_CAPSULE_BYTES) + 4;

/// Canonical transfer frame. Obtain the proof-size limit from the active schedule.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Tsp2ArtifactFrame {
    statement: Tsp2PublicTransferStatement,
    capsules: [Tsp2Capsule; 2],
    proof: Vec<u8>,
}

impl fmt::Debug for Tsp2ArtifactFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tsp2ArtifactFrame")
            .field("statement_digest", &self.statement.digest())
            .field("proof_bytes", &self.proof.len())
            .finish_non_exhaustive()
    }
}

/// Artifact frame errors. Proof verification runs separately.
#[derive(Debug, Error)]
pub(crate) enum Tsp2ArtifactFrameError {
    #[error("unsupported TSP-2 artifact frame version {received}")]
    UnsupportedVersion { received: u16 },
    #[error("TSP-2 artifact proof must not be empty")]
    EmptyProof,
    #[error(
        "TSP-2 artifact proof has {declared} bytes, exceeding the locally resolved {maximum}-byte cap"
    )]
    ProofLengthExceedsLimit { declared: u64, maximum: u64 },
    #[error("TSP-2 artifact proof length cannot be represented by its u32 framing")]
    ProofLengthOutOfRange,
    #[error("TSP-2 artifact frame length cannot be represented on this platform")]
    FrameLengthOutOfRange,
    #[error(transparent)]
    Statement(#[from] Tsp2PublicTransferStatementError),
    #[error("TSP-2 artifact output {output_index} contains an invalid capsule encoding")]
    InvalidCapsule { output_index: u8 },
    #[error("TSP-2 artifact cannot establish a capsule context for output {output_index}")]
    InvalidCapsuleContext { output_index: u8 },
    #[error("TSP-2 artifact capsule at output {output_index} does not match its statement digest")]
    CapsuleDigestMismatch { output_index: u8 },
    #[error("TSP-2 artifact framing is not canonical")]
    NonCanonicalEncoding,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl Tsp2ArtifactFrame {
    /// Builds one structurally canonical TSP-2 artifact under a locally resolved
    /// proof-size cap.  This does not verify `proof`.
    pub(crate) fn new(
        statement: Tsp2PublicTransferStatement,
        capsules: [Tsp2Capsule; 2],
        proof: Vec<u8>,
        maximum_proof_bytes: u64,
    ) -> Result<Self, Tsp2ArtifactFrameError> {
        validate_proof_length(&proof, maximum_proof_bytes)?;
        validate_output_capsules(statement, &capsules)?;
        Ok(Self {
            statement,
            capsules,
            proof,
        })
    }

    /// Parses exactly one artifact under a locally resolved proof-size cap.
    ///
    /// The caller must authenticate the statement's chain/rules/anchor and
    /// resolve its schedule before treating this parsed object as admissible.
    pub(crate) fn from_canonical_bytes(
        bytes: &[u8],
        maximum_proof_bytes: u64,
    ) -> Result<Self, Tsp2ArtifactFrameError> {
        let mut decoder = Decoder::new(bytes);
        let version = decoder.u16()?;
        if version != TSP2_ARTIFACT_FRAME_VERSION {
            return Err(Tsp2ArtifactFrameError::UnsupportedVersion { received: version });
        }

        let statement = Tsp2PublicTransferStatement::from_canonical_bytes(
            &decoder.fixed::<TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES>()?,
        )?;
        let capsules = [
            parse_capsule(&decoder.fixed::<TSP2_CAPSULE_BYTES>()?, 0)?,
            parse_capsule(&decoder.fixed::<TSP2_CAPSULE_BYTES>()?, 1)?,
        ];
        let declared_proof_bytes = u64::from(decoder.u32()?);
        if declared_proof_bytes > maximum_proof_bytes {
            return Err(Tsp2ArtifactFrameError::ProofLengthExceedsLimit {
                declared: declared_proof_bytes,
                maximum: maximum_proof_bytes,
            });
        }
        let proof_bytes = usize::try_from(declared_proof_bytes)
            .map_err(|_| Tsp2ArtifactFrameError::ProofLengthOutOfRange)?;
        canonical_frame_len(proof_bytes)?;
        let proof = decoder.bytes(proof_bytes)?.to_vec();
        decoder.ensure_finished()?;

        let frame = Self::new(statement, capsules, proof, maximum_proof_bytes)?;
        if frame.canonical_bytes() != bytes {
            return Err(Tsp2ArtifactFrameError::NonCanonicalEncoding);
        }
        Ok(frame)
    }

    /// Returns the canonical TSP-2 public statement.
    pub(crate) const fn statement(&self) -> Tsp2PublicTransferStatement {
        self.statement
    }

    /// Returns the two output capsules in statement order.
    pub(crate) const fn capsules(&self) -> &[Tsp2Capsule; 2] {
        &self.capsules
    }

    /// Returns the opaque proof payload.  A profile-specific
    /// verifier must canonical-decode these bytes before accepting them.
    pub(crate) fn proof_bytes(&self) -> &[u8] {
        &self.proof
    }

    /// Returns the byte count of the opaque proof payload.
    pub(crate) fn proof_len(&self) -> u64 {
        u64::try_from(self.proof.len()).expect("platform usize fits into u64")
    }

    /// Returns the canonical artifact size.
    pub(crate) fn canonical_len(&self) -> u64 {
        canonical_frame_len(self.proof.len())
            .expect("TSP-2 artifact construction validates its canonical length")
    }

    /// Serializes the sole accepted artifact framing.
    pub(crate) fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u16(TSP2_ARTIFACT_FRAME_VERSION);
        encoder.bytes(&self.statement.canonical_bytes());
        for capsule in &self.capsules {
            encoder.bytes(capsule.canonical_bytes());
        }
        encoder.length_prefixed(&self.proof);
        let bytes = encoder.finish();
        debug_assert_eq!(
            u64::try_from(bytes.len()).expect("platform usize fits into u64"),
            self.canonical_len()
        );
        bytes
    }
}

fn validate_proof_length(
    proof: &[u8],
    maximum_proof_bytes: u64,
) -> Result<(), Tsp2ArtifactFrameError> {
    let declared = u64::try_from(proof.len()).expect("platform usize fits into u64");
    if proof.is_empty() {
        return Err(Tsp2ArtifactFrameError::EmptyProof);
    }
    if declared > u64::from(u32::MAX) {
        return Err(Tsp2ArtifactFrameError::ProofLengthOutOfRange);
    }
    if declared > maximum_proof_bytes {
        return Err(Tsp2ArtifactFrameError::ProofLengthExceedsLimit {
            declared,
            maximum: maximum_proof_bytes,
        });
    }
    canonical_frame_len(proof.len())?;
    Ok(())
}

fn canonical_frame_len(proof_bytes: usize) -> Result<u64, Tsp2ArtifactFrameError> {
    let total = TSP2_ARTIFACT_FRAME_FIXED_BYTES
        .checked_add(proof_bytes)
        .ok_or(Tsp2ArtifactFrameError::FrameLengthOutOfRange)?;
    u64::try_from(total).map_err(|_| Tsp2ArtifactFrameError::FrameLengthOutOfRange)
}

fn parse_capsule(
    bytes: &[u8; TSP2_CAPSULE_BYTES],
    output_index: u8,
) -> Result<Tsp2Capsule, Tsp2ArtifactFrameError> {
    Tsp2Capsule::from_canonical_bytes(bytes)
        .map_err(|_| Tsp2ArtifactFrameError::InvalidCapsule { output_index })
}

fn validate_output_capsules(
    statement: Tsp2PublicTransferStatement,
    capsules: &[Tsp2Capsule; 2],
) -> Result<(), Tsp2ArtifactFrameError> {
    let creation_context = Tsp2NoteCommitmentContext::from_captured_namespace(
        statement.chain_id(),
        statement.suite_binding_digest(),
    )
    .map_err(|_| Tsp2ArtifactFrameError::InvalidCapsuleContext { output_index: 0 })?;

    for (index, (output, capsule)) in statement.outputs().into_iter().zip(capsules).enumerate() {
        let output_index = u8::try_from(index).expect("fixed TSP-2 output index fits u8");
        let capsule_context =
            Tsp2CapsuleContext::new(creation_context, output.note_commitment())
                .map_err(|_| Tsp2ArtifactFrameError::InvalidCapsuleContext { output_index })?;
        let digest = capsule
            .digest(capsule_context)
            .map_err(|error| match error {
                Tsp2CapsuleError::CreationSuiteBindingMismatch => {
                    Tsp2ArtifactFrameError::InvalidCapsuleContext { output_index }
                }
                _ => Tsp2ArtifactFrameError::InvalidCapsule { output_index },
            })?;
        if digest != output.capsule_digest() {
            return Err(Tsp2ArtifactFrameError::CapsuleDigestMismatch { output_index });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
