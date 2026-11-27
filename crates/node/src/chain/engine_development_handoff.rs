use super::{CutEngine, CutEngineError, signing_randomness};
use tenrai_primitives::sha384_domain_hash;
use tenrai_traidag::{
    Certificate, CutTransitionProof, IncomingHandoffProof, Vote, VoteBody, VotePhase,
};

/// The finality service names a handoff signer by its key the same way.
const HANDOFF_SIGNER_ID_DOMAIN: &[u8] = b"TRAI_HANDOFF_SIGNER_ID_V1";

impl CutEngine {
    /// The transition of the next cut this engine produces alone. At an epoch boundary its seats
    /// sign the handoff to the incoming committee themselves, as the finality service gathers it
    /// on a network; a chain whose incoming committee they do not carry stops there.
    pub(crate) fn development_transition_proof(
        &self,
    ) -> Result<CutTransitionProof, CutEngineError> {
        let Some(descriptor) = self.handoff_descriptor()? else {
            return Ok(CutTransitionProof::ordinary());
        };
        let incoming = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), self.chain.rules())?
            .successor_committee()?;
        let body = VoteBody::new(
            descriptor.chain_id(),
            descriptor.protocol_version(),
            descriptor.incoming_validator_set_id(),
            descriptor.first_incoming_height()?,
            0,
            VotePhase::Handoff,
            descriptor.digest(),
        );
        let mut votes = Vec::new();
        for seat in &self.seats {
            let public_key = seat.seed.public_key();
            let Some(index) = incoming
                .active()
                .iter()
                .position(|validator| validator.consensus_public_key == *public_key.as_bytes())
            else {
                continue;
            };
            let signer_index = u32::try_from(index).map_err(|_| CutEngineError::InactiveSeat)?;
            let signer = sha384_domain_hash(HANDOFF_SIGNER_ID_DOMAIN, &[public_key.as_bytes()]);
            self.chain.store().reserve_handoff_vote(signer, body)?;
            votes.push(Vote::sign(
                body,
                signer_index,
                &seat.seed,
                signing_randomness()?,
            )?);
        }
        if votes.is_empty() {
            return Err(CutEngineError::HandoffRequired);
        }
        let proof = IncomingHandoffProof::new(descriptor, Certificate::from_votes(votes)?);
        proof.verify(&incoming)?;
        Ok(CutTransitionProof::epoch_handoff(proof))
    }
}
