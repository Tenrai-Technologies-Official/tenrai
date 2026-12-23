//! Verify the artifact against the locally authenticated statement digest.
//! Check the pinned schedule before spending resources on proof verification.

use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard};

use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_tsp2_verifier::{
    Tsp2Circuit, Tsp2Verifier, Tsp2VerifyError, VERIFIER_SCRATCH_BYTES, VERIFIER_WORK_UNITS,
};
use thiserror::Error;

use super::{
    TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE, TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT,
    TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT, VerifiedTsp2Proof, VerifiedTsp2ResourceUsage,
};
use crate::tsp2::{
    envelope::Tsp2ArtifactFrame,
    resource::{Tsp2ResourceScheduleError, Tsp2ResourceUsage},
    verifier_input::Tsp2VerifierInstance,
};

/// Domain of the key under which a node remembers one verified proof.
const TSP2_VERIFIED_PROOF_KEY_DOMAIN: &[u8] = b"TRAI_TSP2_V4_VERIFIED_PROOF_KEY";

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2ProofVerificationError {
    #[error("the TSP-2 artifact carries another statement than its verifier instance")]
    StatementMismatch,
    #[error(transparent)]
    Resources(#[from] Tsp2ResourceScheduleError),
    #[error(transparent)]
    Proof(#[from] Tsp2VerifyError),
}

fn require_transfer_verifier(verifier: &Tsp2Verifier) -> Result<(), Tsp2VerifyError> {
    if verifier.circuit() != Tsp2Circuit::Transfer {
        return Err(Tsp2VerifyError::Rejected(
            "the verifier holds the key of another circuit".to_owned(),
        ));
    }
    Ok(())
}

/// The resource vector of one artifact: its own byte counts and the constants
/// of the pinned profile, nothing a sender declares.
pub(crate) fn artifact_resource_usage(frame: &Tsp2ArtifactFrame) -> Tsp2ResourceUsage {
    let wire_bytes = frame.canonical_len();
    let note_appends = u64::try_from(TSP2_PRIVATE_TRANSFER_OUTPUT_COUNT)
        .expect("fixed TSP-2 output count fits a u64");
    Tsp2ResourceUsage::new(
        wire_bytes,
        frame.proof_len(),
        VERIFIER_WORK_UNITS,
        VERIFIER_SCRATCH_BYTES,
        wire_bytes,
        note_appends,
        u64::try_from(TSP2_PRIVATE_TRANSFER_NULLIFIER_COUNT)
            .expect("fixed TSP-2 nullifier count fits a u64"),
        note_appends
            .checked_mul(TSP2_DURABLE_RECOVERY_BYTES_PER_NOTE)
            .expect("fixed TSP-2 recovery bytes fit a u64"),
    )
}

/// An artifact whose statement and resources passed, before its proof work.
struct Admissible {
    statement_digest: Hash384,
    schedule_digest: Hash384,
    usage: Tsp2ResourceUsage,
}

impl Admissible {
    fn check(
        instance: &Tsp2VerifierInstance,
        frame: &Tsp2ArtifactFrame,
    ) -> Result<Self, Tsp2ProofVerificationError> {
        let statement_digest = instance.statement_digest();
        if frame.statement().digest() != statement_digest {
            return Err(Tsp2ProofVerificationError::StatementMismatch);
        }
        let schedule = instance.schedule();
        let usage = artifact_resource_usage(frame);
        schedule.validate_transfer_usage(usage)?;
        Ok(Self {
            statement_digest,
            schedule_digest: schedule.digest(),
            usage,
        })
    }

    fn mint(self) -> VerifiedTsp2Proof {
        VerifiedTsp2Proof {
            statement_digest: self.statement_digest,
            resource_usage: Some(VerifiedTsp2ResourceUsage {
                statement_digest: self.statement_digest,
                schedule_digest: self.schedule_digest,
                usage: self.usage,
            }),
        }
    }
}

impl VerifiedTsp2Proof {
    /// Verifies the proof of `frame` for the statement of `instance`: the
    /// capability's production constructor.
    ///
    /// The frame must carry the instance's statement, and its resource vector
    /// must fit the instance's schedule before the proof is read.
    pub(crate) fn verify(
        verifier: &Tsp2Verifier,
        instance: &Tsp2VerifierInstance,
        frame: &Tsp2ArtifactFrame,
    ) -> Result<Self, Tsp2ProofVerificationError> {
        require_transfer_verifier(verifier)?;
        let admissible = Admissible::check(instance, frame)?;
        verifier.verify(frame.proof_bytes(), admissible.statement_digest.as_bytes())?;
        Ok(admissible.mint())
    }

    /// [`Self::verify`] without the proof work for an artifact whose proof this node verified
    /// before for the same statement.
    pub(crate) fn verify_cached(
        verifier: &Tsp2Verifier,
        instance: &Tsp2VerifierInstance,
        frame: &Tsp2ArtifactFrame,
        cache: &Tsp2VerifiedProofCache,
    ) -> Result<Self, Tsp2ProofVerificationError> {
        let admissible = Admissible::check(instance, frame)?;
        cache.verify(verifier, admissible.statement_digest, frame.proof_bytes())?;
        Ok(admissible.mint())
    }
}

/// The proofs a node has verified, so that a relayed transfer is verified once.
///
/// A key names the statement digest and the proof bytes, so another proof of the same statement is
/// verified anew. The transfer-circuit check fixes the pinned key and Q1 profile before any lookup,
/// so a cached answer is the answer every node computes; the oldest key leaves first at capacity.
pub(crate) struct Tsp2VerifiedProofCache {
    capacity: usize,
    entries: Mutex<ProofEntries>,
}

struct ProofEntries {
    order: VecDeque<Hash384>,
    keys: HashSet<Hash384>,
}

impl Tsp2VerifiedProofCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(ProofEntries {
                order: VecDeque::with_capacity(capacity),
                keys: HashSet::with_capacity(capacity),
            }),
        }
    }

    /// Verifies `proof` for `statement_digest` unless this pair verified before; only a verified
    /// pair is remembered.
    pub(crate) fn verify(
        &self,
        verifier: &Tsp2Verifier,
        statement_digest: Hash384,
        proof: &[u8],
    ) -> Result<(), Tsp2VerifyError> {
        require_transfer_verifier(verifier)?;
        let key = sha384_domain_hash(
            TSP2_VERIFIED_PROOF_KEY_DOMAIN,
            &[statement_digest.as_bytes(), proof],
        );
        if self.entries().keys.contains(&key) {
            return Ok(());
        }
        verifier.verify(proof, statement_digest.as_bytes())?;
        if self.capacity == 0 {
            return Ok(());
        }
        let mut entries = self.entries();
        if entries.keys.contains(&key) {
            return Ok(());
        }
        if entries.order.len() == self.capacity
            && let Some(oldest) = entries.order.pop_front()
        {
            entries.keys.remove(&oldest);
        }
        entries.order.push_back(key);
        entries.keys.insert(key);
        Ok(())
    }

    fn entries(&self) -> MutexGuard<'_, ProofEntries> {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries().order.len()
    }
}
