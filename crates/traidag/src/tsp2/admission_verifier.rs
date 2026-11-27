//! Bounded positive transfer-proof cache, physically separated from pool reservation locks.
use super::{
    chain::{Tsp2AdmittedTransfer, Tsp2ArtifactError, Tsp2ChainState, Tsp2ParsedArtifact},
    profile::Tsp2Profile,
    transition::{VerifiedTsp2Proof, verification::Tsp2VerifiedProofCache},
};
use tenrai_tsp2_verifier::Tsp2Verifier;

pub struct Tsp2AdmissionVerifier {
    cache: Tsp2VerifiedProofCache,
}
impl Tsp2AdmissionVerifier {
    pub fn new(cache_entries: usize) -> Self {
        Self {
            cache: Tsp2VerifiedProofCache::new(cache_entries),
        }
    }
    pub fn transfer(
        &mut self,
        verifier: &Tsp2Verifier,
        profile: Tsp2Profile,
        artifact: Tsp2ParsedArtifact,
        anchor: &Tsp2ChainState,
    ) -> Result<Tsp2AdmittedTransfer, Tsp2ArtifactError> {
        let instance = artifact.instance(profile, anchor)?;
        let frame = artifact.into_frame();
        let proof = VerifiedTsp2Proof::verify_cached(verifier, &instance, &frame, &mut self.cache)
            .map_err(|error| Tsp2ArtifactError::Proof(error.to_string()))?;
        Tsp2AdmittedTransfer::new(instance, frame, proof)
    }
}
