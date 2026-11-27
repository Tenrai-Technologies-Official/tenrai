use super::{Certificate, CertificateError, VOTE_BODY_BYTES, VotePhase};
use tenrai_auth::ML_DSA65_SIGNATURE_BYTES;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const PARENT_PRECOMMIT_RECEIPT_DOMAIN: &[u8] = b"TRAI_PARENT_PRECOMMIT_RECEIPT_V1";
pub const PARENT_PRECOMMIT_RECEIPT_VERSION: u16 = 1;
pub const PARENT_PRECOMMIT_RECEIPT_MIN_BYTES: usize = 3;
pub const PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES: usize =
    PARENT_PRECOMMIT_RECEIPT_MIN_BYTES + 4;

const NOT_SAMPLED: u8 = 0;
const SAMPLED: u8 = 1;
const CERTIFICATE_SIGNATURE_BYTES: usize = 4 + ML_DSA65_SIGNATURE_BYTES;

/// The predecessor precommit evidence bound into a cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParentPrecommitReceipt {
    certificate: Option<Certificate>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ParentPrecommitReceiptError {
    #[error("parent precommit receipt uses an unsupported version")]
    UnsupportedVersion,
    #[error("parent precommit receipt uses an unsupported kind")]
    UnsupportedKind,
    #[error("parent precommit receipt is not canonically encoded")]
    NonCanonicalEncoding,
    #[error("parent precommit receipt exceeds its configured wire limit")]
    EncodingLimit,
    #[error("parent precommit receipt certificate does not contain precommits")]
    WrongPhase,
    #[error(transparent)]
    Certificate(#[from] CertificateError),
}

impl ParentPrecommitReceipt {
    pub const fn not_sampled() -> Self {
        Self { certificate: None }
    }

    pub fn sampled(
        certificate: Certificate,
        max_signers: u32,
    ) -> Result<Self, ParentPrecommitReceiptError> {
        let certificate = certificate.encode();
        let certificate_len = u32::try_from(certificate.len())
            .map_err(|_| ParentPrecommitReceiptError::EncodingLimit)?;
        let mut bytes = Vec::with_capacity(
            PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES
                .checked_add(certificate.len())
                .ok_or(ParentPrecommitReceiptError::EncodingLimit)?,
        );
        bytes.extend_from_slice(&PARENT_PRECOMMIT_RECEIPT_VERSION.to_be_bytes());
        bytes.push(SAMPLED);
        bytes.extend_from_slice(&certificate_len.to_be_bytes());
        bytes.extend_from_slice(&certificate);
        Self::from_bytes(&bytes, max_signers)
    }

    pub fn from_bytes(bytes: &[u8], max_signers: u32) -> Result<Self, ParentPrecommitReceiptError> {
        let maximum = Self::maximum_encoded_bytes(max_signers)?;
        if bytes.len() > maximum {
            return Err(ParentPrecommitReceiptError::EncodingLimit);
        }
        if bytes.len() < PARENT_PRECOMMIT_RECEIPT_MIN_BYTES {
            return Err(ParentPrecommitReceiptError::NonCanonicalEncoding);
        }

        let version = u16::from_be_bytes(
            bytes[..2]
                .try_into()
                .expect("parent precommit receipt version is fixed"),
        );
        if version != PARENT_PRECOMMIT_RECEIPT_VERSION {
            return Err(ParentPrecommitReceiptError::UnsupportedVersion);
        }

        match bytes[2] {
            NOT_SAMPLED => {
                if bytes.len() != PARENT_PRECOMMIT_RECEIPT_MIN_BYTES {
                    return Err(ParentPrecommitReceiptError::NonCanonicalEncoding);
                }
                Ok(Self::not_sampled())
            }
            SAMPLED => {
                if bytes.len() < PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES {
                    return Err(ParentPrecommitReceiptError::NonCanonicalEncoding);
                }
                let certificate_len = u32::from_be_bytes(
                    bytes[PARENT_PRECOMMIT_RECEIPT_MIN_BYTES
                        ..PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES]
                        .try_into()
                        .expect("parent precommit receipt certificate length is fixed"),
                );
                if certificate_len == 0 {
                    return Err(ParentPrecommitReceiptError::NonCanonicalEncoding);
                }
                let certificate_len = usize::try_from(certificate_len)
                    .map_err(|_| ParentPrecommitReceiptError::EncodingLimit)?;
                if certificate_len > maximum_certificate_encoded_bytes(max_signers)? {
                    return Err(ParentPrecommitReceiptError::EncodingLimit);
                }
                let certificate_end = PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES
                    .checked_add(certificate_len)
                    .ok_or(ParentPrecommitReceiptError::NonCanonicalEncoding)?;
                if certificate_end != bytes.len() {
                    return Err(ParentPrecommitReceiptError::NonCanonicalEncoding);
                }
                let certificate = Certificate::from_bytes(
                    &bytes[PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES..certificate_end],
                    max_signers,
                )?;
                if certificate.body().phase() != VotePhase::Precommit {
                    return Err(ParentPrecommitReceiptError::WrongPhase);
                }
                Ok(Self {
                    certificate: Some(certificate),
                })
            }
            _ => Err(ParentPrecommitReceiptError::UnsupportedKind),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let Some(certificate) = &self.certificate else {
            let mut bytes = Vec::with_capacity(PARENT_PRECOMMIT_RECEIPT_MIN_BYTES);
            bytes.extend_from_slice(&PARENT_PRECOMMIT_RECEIPT_VERSION.to_be_bytes());
            bytes.push(NOT_SAMPLED);
            return bytes;
        };
        let certificate = certificate.encode();
        let certificate_len = u32::try_from(certificate.len())
            .expect("validated parent precommit receipt certificate fits its frame");
        let mut bytes = Vec::with_capacity(
            PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES
                .checked_add(certificate.len())
                .expect("validated parent precommit receipt has a bounded length"),
        );
        bytes.extend_from_slice(&PARENT_PRECOMMIT_RECEIPT_VERSION.to_be_bytes());
        bytes.push(SAMPLED);
        bytes.extend_from_slice(&certificate_len.to_be_bytes());
        bytes.extend_from_slice(&certificate);
        bytes
    }

    pub fn id(&self) -> Hash384 {
        sha384_domain_hash(PARENT_PRECOMMIT_RECEIPT_DOMAIN, &[&self.encode()])
    }

    pub fn certificate(&self) -> Option<&Certificate> {
        self.certificate.as_ref()
    }

    pub fn maximum_encoded_bytes(max_signers: u32) -> Result<usize, ParentPrecommitReceiptError> {
        PARENT_PRECOMMIT_RECEIPT_SAMPLED_FRAME_BYTES
            .checked_add(maximum_certificate_encoded_bytes(max_signers)?)
            .ok_or(ParentPrecommitReceiptError::EncodingLimit)
    }
}

fn maximum_certificate_encoded_bytes(
    max_signers: u32,
) -> Result<usize, ParentPrecommitReceiptError> {
    let signer_bytes = usize::try_from(max_signers)
        .map_err(|_| ParentPrecommitReceiptError::EncodingLimit)?
        .checked_mul(CERTIFICATE_SIGNATURE_BYTES)
        .ok_or(ParentPrecommitReceiptError::EncodingLimit)?;
    VOTE_BODY_BYTES
        .checked_add(4)
        .and_then(|bytes| bytes.checked_add(signer_bytes))
        .ok_or(ParentPrecommitReceiptError::EncodingLimit)
}

#[cfg(test)]
#[path = "tests/parent_precommit_receipt.rs"]
mod tests;
