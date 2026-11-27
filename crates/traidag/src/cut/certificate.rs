use super::{
    ActiveCommittee, Vote, VoteBody,
    quorum_signature::{
        WeightedSignature, WeightedSignatureError, validate_weighted_signature_order,
        verify_member_mldsa_signatures, verify_weighted_mldsa_signatures,
    },
};
use crate::Decoder;
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateSignature {
    pub signer_index: u32,
    pub signature: [u8; 3_309],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Certificate {
    body: VoteBody,
    signatures: Vec<CertificateSignature>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CertificateError {
    #[error("certificate has no signatures")]
    Empty,
    #[error("certificate is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("certificate signer indices are not strictly increasing")]
    SignerOrder,
    #[error("certificate has too many signers")]
    TooManySigners,
    #[error("certificate vote body does not match a supplied vote")]
    VoteBodyMismatch,
    #[error("certificate vote body does not match the expected consensus value")]
    UnexpectedVoteBody,
    #[error("certificate validator set does not match the committee")]
    ValidatorSetMismatch,
    #[error("certificate references an unknown active signer")]
    UnknownSigner,
    #[error("certificate contains an invalid ML-DSA signature")]
    Signature,
    #[error("certificate signer weight arithmetic overflowed")]
    Arithmetic,
    #[error("certificate does not reach the eligible-weight quorum")]
    InsufficientWeight,
}

impl Certificate {
    pub fn new(
        body: VoteBody,
        signatures: Vec<CertificateSignature>,
    ) -> Result<Self, CertificateError> {
        if signatures.is_empty() {
            return Err(CertificateError::Empty);
        }
        if u32::try_from(signatures.len()).is_err() {
            return Err(CertificateError::TooManySigners);
        }
        validate_weighted_signature_order(&signatures).map_err(map_weighted_error)?;
        Ok(Self { body, signatures })
    }

    pub fn from_votes(votes: Vec<Vote>) -> Result<Self, CertificateError> {
        let Some(first) = votes.first() else {
            return Err(CertificateError::Empty);
        };
        let body = first.body();
        let signatures = votes
            .into_iter()
            .map(|vote| {
                if vote.body() != body {
                    return Err(CertificateError::VoteBodyMismatch);
                }
                Ok(CertificateSignature {
                    signer_index: vote.signer_index(),
                    signature: *vote.signature(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(body, signatures)
    }

    pub fn from_bytes(bytes: &[u8], max_signers: u32) -> Result<Self, CertificateError> {
        if bytes.len() < super::VOTE_BODY_BYTES + 4 {
            return Err(CertificateError::NonCanonicalEncoding);
        }
        let body = VoteBody::from_bytes(&bytes[..super::VOTE_BODY_BYTES])
            .map_err(|_| CertificateError::NonCanonicalEncoding)?;
        let mut decoder = Decoder::new(&bytes[super::VOTE_BODY_BYTES..]);
        let signer_count = decoder
            .u32()
            .map_err(|_| CertificateError::NonCanonicalEncoding)?;
        if signer_count > max_signers {
            return Err(CertificateError::TooManySigners);
        }
        let expected = usize::try_from(signer_count)
            .ok()
            .and_then(|count| count.checked_mul(4 + 3_309))
            .and_then(|size| size.checked_add(4))
            .ok_or(CertificateError::NonCanonicalEncoding)?;
        if expected != bytes.len() - super::VOTE_BODY_BYTES {
            return Err(CertificateError::NonCanonicalEncoding);
        }
        let mut signatures = Vec::with_capacity(
            usize::try_from(signer_count).map_err(|_| CertificateError::TooManySigners)?,
        );
        for _ in 0..signer_count {
            signatures.push(CertificateSignature {
                signer_index: decoder
                    .u32()
                    .map_err(|_| CertificateError::NonCanonicalEncoding)?,
                signature: decoder
                    .fixed()
                    .map_err(|_| CertificateError::NonCanonicalEncoding)?,
            });
        }
        decoder
            .ensure_finished()
            .map_err(|_| CertificateError::NonCanonicalEncoding)?;
        Self::new(body, signatures)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(super::VOTE_BODY_BYTES + 4 + self.signatures.len() * 3_313);
        bytes.extend_from_slice(&self.body.encode());
        bytes.extend_from_slice(
            &u32::try_from(self.signatures.len())
                .expect("validated certificate signer count")
                .to_be_bytes(),
        );
        for signature in &self.signatures {
            bytes.extend_from_slice(&signature.signer_index.to_be_bytes());
            bytes.extend_from_slice(&signature.signature);
        }
        bytes
    }

    pub fn verify(&self, committee: &ActiveCommittee) -> Result<(), CertificateError> {
        verify_weighted_mldsa_signatures(
            committee,
            self.body.validator_set_id(),
            self.body.signable(),
            super::VOTE_CONTEXT,
            &self.signatures,
        )
        .map_err(map_weighted_error)
    }

    pub fn verify_expected(
        &self,
        committee: &ActiveCommittee,
        expected: VoteBody,
    ) -> Result<(), CertificateError> {
        if self.body != expected {
            return Err(CertificateError::UnexpectedVoteBody);
        }
        self.verify(committee)
    }

    /// Checks every signature for `expected` without asking for a quorum: the votes only show
    /// who signed.
    pub fn verify_signers(
        &self,
        committee: &ActiveCommittee,
        expected: VoteBody,
    ) -> Result<(), CertificateError> {
        if self.body != expected {
            return Err(CertificateError::UnexpectedVoteBody);
        }
        verify_member_mldsa_signatures(
            committee,
            self.body.validator_set_id(),
            self.body.signable(),
            super::VOTE_CONTEXT,
            &self.signatures,
        )
        .map(|_| ())
        .map_err(map_weighted_error)
    }

    pub const fn body(&self) -> VoteBody {
        self.body
    }

    pub fn signatures(&self) -> &[CertificateSignature] {
        &self.signatures
    }

    /// The single vote of one signer inside this certificate.
    pub fn vote_of(&self, signer_index: u32) -> Option<Vote> {
        self.signatures
            .iter()
            .find(|signed| signed.signer_index == signer_index)
            .map(|signed| Vote::from_certified_parts(self.body, signer_index, signed.signature))
    }
}

impl WeightedSignature for CertificateSignature {
    fn signer_index(&self) -> u32 {
        self.signer_index
    }

    fn signature(&self) -> &[u8; tenrai_auth::ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }
}

fn map_weighted_error(error: WeightedSignatureError) -> CertificateError {
    match error {
        WeightedSignatureError::ValidatorSetMismatch => CertificateError::ValidatorSetMismatch,
        WeightedSignatureError::SignerOrder => CertificateError::SignerOrder,
        WeightedSignatureError::TooManySigners => CertificateError::TooManySigners,
        WeightedSignatureError::UnknownSigner => CertificateError::UnknownSigner,
        WeightedSignatureError::Signature => CertificateError::Signature,
        WeightedSignatureError::Arithmetic => CertificateError::Arithmetic,
        WeightedSignatureError::InsufficientWeight => CertificateError::InsufficientWeight,
    }
}

#[cfg(test)]
#[path = "tests/certificate.rs"]
mod tests;
