use super::{
    AVAILABILITY_VOTE_BODY_BYTES, ActiveCommittee, AvailabilityBatchLimits,
    AvailabilityCertificate, AvailabilityCertificateError, AvailabilityOutcome,
    AvailabilityProposal, AvailabilityProposalError, AvailabilityVotePhase,
};
use tenrai_auth::ML_DSA65_SIGNATURE_BYTES;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const AVAILABILITY_RECEIPT_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_RECEIPT_V1";
pub const AVAILABILITY_RECEIPT_FRAME_BYTES: usize = 8;

/// A certified availability proposal used as one cut's admission input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityReceipt {
    proposal: AvailabilityProposal,
    certificate: AvailabilityCertificate,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AvailabilityReceiptError {
    #[error("availability receipt is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("availability receipt exceeds its configured wire limit")]
    EncodingLimit,
    #[error("availability receipt certificate is not a precommit")]
    WrongPhase,
    #[error("availability receipt certificate context does not match its outcome")]
    ContextMismatch,
    #[error("availability receipt certificate references a different outcome")]
    OutcomeMismatch,
    #[error("availability receipt certificate view does not match its proposal")]
    ViewMismatch,
    #[error(transparent)]
    Proposal(#[from] AvailabilityProposalError),
    #[error(transparent)]
    Certificate(#[from] AvailabilityCertificateError),
}

impl AvailabilityReceipt {
    pub fn new(
        proposal: AvailabilityProposal,
        certificate: AvailabilityCertificate,
        limits: AvailabilityBatchLimits,
        max_signers: u32,
    ) -> Result<Self, AvailabilityReceiptError> {
        let proposal = AvailabilityProposal::from_bytes(&proposal.encode(), limits)?;
        let certificate = AvailabilityCertificate::from_bytes(&certificate.encode(), max_signers)?;
        Self::from_parts(proposal, certificate)
    }

    pub fn from_bytes(
        bytes: &[u8],
        limits: AvailabilityBatchLimits,
        max_signers: u32,
    ) -> Result<Self, AvailabilityReceiptError> {
        if bytes.len() < AVAILABILITY_RECEIPT_FRAME_BYTES {
            return Err(AvailabilityReceiptError::NonCanonicalEncoding);
        }
        if u64::try_from(bytes.len()).map_err(|_| AvailabilityReceiptError::EncodingLimit)?
            > Self::max_encoded_bytes(limits, max_signers)?
        {
            return Err(AvailabilityReceiptError::EncodingLimit);
        }

        let proposal_len = u32::from_be_bytes(
            bytes[..4]
                .try_into()
                .expect("availability receipt proposal length is fixed"),
        );
        let certificate_len = u32::from_be_bytes(
            bytes[4..AVAILABILITY_RECEIPT_FRAME_BYTES]
                .try_into()
                .expect("availability receipt certificate length is fixed"),
        );
        let proposal_len =
            usize::try_from(proposal_len).map_err(|_| AvailabilityReceiptError::EncodingLimit)?;
        let certificate_len = usize::try_from(certificate_len)
            .map_err(|_| AvailabilityReceiptError::EncodingLimit)?;
        let proposal_end = AVAILABILITY_RECEIPT_FRAME_BYTES
            .checked_add(proposal_len)
            .ok_or(AvailabilityReceiptError::NonCanonicalEncoding)?;
        let certificate_end = proposal_end
            .checked_add(certificate_len)
            .ok_or(AvailabilityReceiptError::NonCanonicalEncoding)?;
        if certificate_end != bytes.len() {
            return Err(AvailabilityReceiptError::NonCanonicalEncoding);
        }
        if u64::try_from(proposal_len).map_err(|_| AvailabilityReceiptError::EncodingLimit)?
            > AvailabilityProposal::max_encoded_bytes(limits)?
            || u64::try_from(certificate_len)
                .map_err(|_| AvailabilityReceiptError::EncodingLimit)?
                > max_certificate_encoded_bytes(max_signers)?
        {
            return Err(AvailabilityReceiptError::EncodingLimit);
        }

        let proposal = AvailabilityProposal::from_bytes(
            &bytes[AVAILABILITY_RECEIPT_FRAME_BYTES..proposal_end],
            limits,
        )?;
        let certificate = AvailabilityCertificate::from_bytes(&bytes[proposal_end..], max_signers)?;
        Self::from_parts(proposal, certificate)
    }

    pub fn encode(&self) -> Vec<u8> {
        let proposal = self.proposal.encode();
        let certificate = self.certificate.encode();
        let proposal_len = u32::try_from(proposal.len())
            .expect("availability receipt proposal length was checked at construction");
        let certificate_len = u32::try_from(certificate.len())
            .expect("availability receipt certificate length was checked at construction");
        let mut bytes = Vec::with_capacity(
            AVAILABILITY_RECEIPT_FRAME_BYTES
                .checked_add(proposal.len())
                .and_then(|size| size.checked_add(certificate.len()))
                .expect("availability receipt encoded length was checked at construction"),
        );
        bytes.extend_from_slice(&proposal_len.to_be_bytes());
        bytes.extend_from_slice(&certificate_len.to_be_bytes());
        bytes.extend_from_slice(&proposal);
        bytes.extend_from_slice(&certificate);
        bytes
    }

    pub fn id(&self) -> Hash384 {
        sha384_domain_hash(AVAILABILITY_RECEIPT_DOMAIN, &[&self.encode()])
    }

    pub fn verify(&self, committee: &ActiveCommittee) -> Result<(), AvailabilityReceiptError> {
        self.validate_correspondence()?;
        self.proposal.verify_member_signature(committee)?;
        self.certificate.verify(committee)?;
        Ok(())
    }

    pub fn outcome(&self) -> &AvailabilityOutcome {
        self.proposal.outcome()
    }

    pub fn proposal(&self) -> &AvailabilityProposal {
        &self.proposal
    }

    pub fn certificate(&self) -> &AvailabilityCertificate {
        &self.certificate
    }

    pub fn certificate_id(&self) -> Hash384 {
        self.certificate.id()
    }

    pub fn max_encoded_bytes(
        limits: AvailabilityBatchLimits,
        max_signers: u32,
    ) -> Result<u64, AvailabilityReceiptError> {
        let proposal = AvailabilityProposal::max_encoded_bytes(limits)?;
        let certificate = max_certificate_encoded_bytes(max_signers)?;
        u64::try_from(AVAILABILITY_RECEIPT_FRAME_BYTES)
            .map_err(|_| AvailabilityReceiptError::EncodingLimit)?
            .checked_add(proposal)
            .and_then(|size| size.checked_add(certificate))
            .ok_or(AvailabilityReceiptError::EncodingLimit)
    }

    fn from_parts(
        proposal: AvailabilityProposal,
        certificate: AvailabilityCertificate,
    ) -> Result<Self, AvailabilityReceiptError> {
        let receipt = Self {
            proposal,
            certificate,
        };
        receipt.validate_correspondence()?;
        ensure_component_lengths(&receipt)?;
        Ok(receipt)
    }

    fn validate_correspondence(&self) -> Result<(), AvailabilityReceiptError> {
        let context = self.proposal.outcome().context();
        let body = self.certificate.body();
        if body.phase() != AvailabilityVotePhase::Precommit {
            return Err(AvailabilityReceiptError::WrongPhase);
        }
        if body.chain_id() != context.chain_id()
            || body.protocol_version() != context.protocol_version()
            || body.params_hash() != context.params_hash()
            || body.validator_set_id() != context.validator_set_id()
            || body.predecessor_height() != context.predecessor_height()
            || body.predecessor_cut_id() != context.predecessor_cut_id()
            || body.predecessor_state_root() != context.predecessor_state_root()
            || body.target_height() != context.target_height()
        {
            return Err(AvailabilityReceiptError::ContextMismatch);
        }
        if body.outcome_id() != self.outcome().id() {
            return Err(AvailabilityReceiptError::OutcomeMismatch);
        }
        if body.view() != self.proposal.view() {
            return Err(AvailabilityReceiptError::ViewMismatch);
        }
        Ok(())
    }
}

fn max_certificate_encoded_bytes(max_signers: u32) -> Result<u64, AvailabilityReceiptError> {
    let signature_bytes = u64::try_from(4 + ML_DSA65_SIGNATURE_BYTES)
        .map_err(|_| AvailabilityReceiptError::EncodingLimit)?;
    u64::try_from(AVAILABILITY_VOTE_BODY_BYTES + 4)
        .map_err(|_| AvailabilityReceiptError::EncodingLimit)?
        .checked_add(
            u64::from(max_signers)
                .checked_mul(signature_bytes)
                .ok_or(AvailabilityReceiptError::EncodingLimit)?,
        )
        .ok_or(AvailabilityReceiptError::EncodingLimit)
}

fn ensure_component_lengths(receipt: &AvailabilityReceipt) -> Result<(), AvailabilityReceiptError> {
    if u32::try_from(receipt.proposal.encode().len()).is_err()
        || u32::try_from(receipt.certificate.encode().len()).is_err()
    {
        return Err(AvailabilityReceiptError::EncodingLimit);
    }
    Ok(())
}
