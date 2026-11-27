use super::{ActiveCommittee, Certificate, CertificateError, VoteBody, VotePhase, nil_value};
use crate::{Decoder, Encoder};
use tenrai_auth::{
    ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
    MlDsa65PublicKey, MlDsa65Signature, SigningError,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const PROPOSAL_DOMAIN: &[u8] = b"TRAI_PROPOSAL_V1";
pub const PROPOSAL_CONTEXT: &[u8] = b"TRAI/CUT/PROPOSAL/1";
pub const PROPOSAL_POLC_DOMAIN: &[u8] = b"TRAI_PROPOSAL_POLC_V1";
pub const PROPOSAL_BODY_BYTES: usize = 219;
pub const PROPOSAL_BYTES: usize = PROPOSAL_BODY_BYTES + 4 + ML_DSA65_SIGNATURE_BYTES;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProposalBody {
    chain_id: Hash384,
    protocol_version: u16,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
    candidate_id: Hash384,
    valid_round: Option<u64>,
    polc_digest: Hash384,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    body: ProposalBody,
    proposer_index: u32,
    signature: [u8; ML_DSA65_SIGNATURE_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProposalError {
    #[error("proposal input is not canonical")]
    NonCanonicalEncoding,
    #[error("proposal cannot name the nil value")]
    NilCandidate,
    #[error("proposal proof round must precede the proposal view")]
    InvalidValidRound,
    #[error("proposal proof digest is missing")]
    MissingPolcDigest,
    #[error("proposal carries a proof digest without a proof round")]
    UnexpectedPolcDigest,
    #[error("proposal validator set does not match the committee")]
    ValidatorSetMismatch,
    #[error("proposal signer is outside the active committee")]
    UnknownProposer,
    #[error("proposal signer is not the elected proposer")]
    WrongProposer,
    #[error("proposal signature verification failed")]
    Signature,
    #[error("proposal proof is missing")]
    MissingPolc,
    #[error("proposal carries an unexpected proof")]
    UnexpectedPolc,
    #[error("proposal proof digest does not match")]
    PolcDigestMismatch,
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    #[error("proposal signing failed: {0}")]
    Signing(#[from] SigningError),
}

impl ProposalBody {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: Hash384,
        protocol_version: u16,
        validator_set_id: Hash384,
        height: u64,
        view: u64,
        candidate_id: Hash384,
        valid_round: Option<u64>,
        polc_digest: Hash384,
    ) -> Result<Self, ProposalError> {
        if candidate_id == nil_value() {
            return Err(ProposalError::NilCandidate);
        }
        match valid_round {
            Some(round) if round >= view => return Err(ProposalError::InvalidValidRound),
            Some(_) if polc_digest == Hash384::ZERO => {
                return Err(ProposalError::MissingPolcDigest);
            }
            None if polc_digest != Hash384::ZERO => {
                return Err(ProposalError::UnexpectedPolcDigest);
            }
            Some(_) | None => {}
        }
        Ok(Self {
            chain_id,
            protocol_version,
            validator_set_id,
            height,
            view,
            candidate_id,
            valid_round,
            polc_digest,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProposalError> {
        let bytes: &[u8; PROPOSAL_BODY_BYTES] = bytes
            .try_into()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let mut decoder = Decoder::new(bytes);
        let chain_id = decoder
            .hash384()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let protocol_version = decoder
            .u16()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let validator_set_id = decoder
            .hash384()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let height = decoder
            .u64()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let view = decoder
            .u64()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let candidate_id = decoder
            .hash384()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let valid_round = match decoder
            .u8()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?
        {
            0 => {
                if decoder
                    .u64()
                    .map_err(|_| ProposalError::NonCanonicalEncoding)?
                    != 0
                {
                    return Err(ProposalError::NonCanonicalEncoding);
                }
                None
            }
            1 => Some(
                decoder
                    .u64()
                    .map_err(|_| ProposalError::NonCanonicalEncoding)?,
            ),
            _ => return Err(ProposalError::NonCanonicalEncoding),
        };
        let polc_digest = decoder
            .hash384()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        decoder
            .ensure_finished()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        Self::new(
            chain_id,
            protocol_version,
            validator_set_id,
            height,
            view,
            candidate_id,
            valid_round,
            polc_digest,
        )
    }

    pub fn encode(&self) -> [u8; PROPOSAL_BODY_BYTES] {
        let mut encoder = Encoder::default();
        encoder.hash384(self.chain_id);
        encoder.u16(self.protocol_version);
        encoder.hash384(self.validator_set_id);
        encoder.u64(self.height);
        encoder.u64(self.view);
        encoder.hash384(self.candidate_id);
        match self.valid_round {
            Some(round) => {
                encoder.u8(1);
                encoder.u64(round);
            }
            None => {
                encoder.u8(0);
                encoder.u64(0);
            }
        }
        encoder.hash384(self.polc_digest);
        encoder
            .finish()
            .try_into()
            .expect("proposal body has a fixed canonical length")
    }

    pub fn signable(&self) -> Hash384 {
        let bytes = self.encode();
        sha384_domain_hash(PROPOSAL_DOMAIN, &[&bytes])
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn view(&self) -> u64 {
        self.view
    }

    pub const fn candidate_id(&self) -> Hash384 {
        self.candidate_id
    }

    pub const fn valid_round(&self) -> Option<u64> {
        self.valid_round
    }

    pub const fn polc_digest(&self) -> Hash384 {
        self.polc_digest
    }
}

impl Proposal {
    pub fn sign(
        body: ProposalBody,
        proposer_index: u32,
        key: &MlDsa65KeygenSeed,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, ProposalError> {
        let signature = key.sign(
            body.signable().as_bytes(),
            PROPOSAL_CONTEXT,
            signing_randomness,
        )?;
        Ok(Self {
            body,
            proposer_index,
            signature: signature.to_bytes(),
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProposalError> {
        let bytes: &[u8; PROPOSAL_BYTES] = bytes
            .try_into()
            .map_err(|_| ProposalError::NonCanonicalEncoding)?;
        let body = ProposalBody::from_bytes(&bytes[..PROPOSAL_BODY_BYTES])?;
        let proposer_index = u32::from_be_bytes(
            bytes[PROPOSAL_BODY_BYTES..PROPOSAL_BODY_BYTES + 4]
                .try_into()
                .expect("fixed proposer index length"),
        );
        let signature = bytes[PROPOSAL_BODY_BYTES + 4..]
            .try_into()
            .expect("fixed proposal signature length");
        Ok(Self {
            body,
            proposer_index,
            signature,
        })
    }

    pub fn encode(&self) -> [u8; PROPOSAL_BYTES] {
        let mut bytes = [0; PROPOSAL_BYTES];
        bytes[..PROPOSAL_BODY_BYTES].copy_from_slice(&self.body.encode());
        bytes[PROPOSAL_BODY_BYTES..PROPOSAL_BODY_BYTES + 4]
            .copy_from_slice(&self.proposer_index.to_be_bytes());
        bytes[PROPOSAL_BODY_BYTES + 4..].copy_from_slice(&self.signature);
        bytes
    }

    pub fn verify(
        &self,
        committee: &ActiveCommittee,
        expected_proposer: Hash384,
    ) -> Result<(), ProposalError> {
        if self.body.validator_set_id() != committee.validator_set_id() {
            return Err(ProposalError::ValidatorSetMismatch);
        }
        let validator = committee
            .validator(self.proposer_index)
            .ok_or(ProposalError::UnknownProposer)?;
        if validator.validator_id != expected_proposer {
            return Err(ProposalError::WrongProposer);
        }
        let key = MlDsa65PublicKey::from_bytes(validator.consensus_public_key);
        let signature = MlDsa65Signature::from_bytes(self.signature);
        key.verify(
            self.body.signable().as_bytes(),
            PROPOSAL_CONTEXT,
            &signature,
        )
        .map_err(|_| ProposalError::Signature)
    }

    /// Verifies the signature without resolving a historical leader slot.
    pub fn verify_member_signature(
        &self,
        committee: &ActiveCommittee,
    ) -> Result<(), ProposalError> {
        if self.body.validator_set_id() != committee.validator_set_id() {
            return Err(ProposalError::ValidatorSetMismatch);
        }
        let validator = committee
            .validator(self.proposer_index)
            .ok_or(ProposalError::UnknownProposer)?;
        let key = MlDsa65PublicKey::from_bytes(validator.consensus_public_key);
        let signature = MlDsa65Signature::from_bytes(self.signature);
        key.verify(
            self.body.signable().as_bytes(),
            PROPOSAL_CONTEXT,
            &signature,
        )
        .map_err(|_| ProposalError::Signature)
    }

    pub fn verify_polc(
        &self,
        committee: &ActiveCommittee,
        polc: Option<&Certificate>,
    ) -> Result<(), ProposalError> {
        match (self.body.valid_round(), polc) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err(ProposalError::UnexpectedPolc),
            (Some(_), None) => Err(ProposalError::MissingPolc),
            (Some(round), Some(certificate)) => {
                if polc_digest(certificate) != self.body.polc_digest() {
                    return Err(ProposalError::PolcDigestMismatch);
                }
                let expected = VoteBody::new(
                    self.body.chain_id(),
                    self.body.protocol_version(),
                    self.body.validator_set_id(),
                    self.body.height(),
                    round,
                    VotePhase::Prevote,
                    self.body.candidate_id(),
                );
                certificate.verify_expected(committee, expected)?;
                Ok(())
            }
        }
    }

    pub const fn body(&self) -> ProposalBody {
        self.body
    }

    pub const fn proposer_index(&self) -> u32 {
        self.proposer_index
    }

    pub const fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }
}

pub fn polc_digest(certificate: &Certificate) -> Hash384 {
    let bytes = certificate.encode();
    sha384_domain_hash(PROPOSAL_POLC_DOMAIN, &[&bytes])
}
