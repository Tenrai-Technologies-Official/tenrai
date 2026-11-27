//! Canonical owner authorization plus its sponsor-signed, private-lane funding transaction.

use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_wire::{
    Decoder, Encoder, NativeOperation, TransactionLimits, TransactionType, WireTransaction,
};
use thiserror::Error;

use super::{TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES, Tsp2RecipientRegistryAuthorization};

pub const TSP2_REGISTRATION_FRAME_VERSION: u16 = 1;
pub const TSP2_FUNDED_REGISTRATION_ID_DOMAIN: &[u8] = b"TRAI_TSP2_FUNDED_REGISTRATION_ID_V1";
pub const TSP2_REGISTRATION_FRAME_FIXED_BYTES: usize =
    2 + TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES + 4;
pub const TSP2_REGISTRATION_MAX_FUNDING_BYTES: usize = 47_104;
pub const TSP2_REGISTRATION_MAX_FRAME_BYTES: usize =
    TSP2_REGISTRATION_FRAME_FIXED_BYTES + TSP2_REGISTRATION_MAX_FUNDING_BYTES;
pub const TSP2_REGISTRATION_MAX_INPUTS: u32 = 8;
pub const TSP2_REGISTRATION_MAX_OUTPUTS: u32 = 8;
pub const TSP2_REGISTRATION_MAX_SPONSOR_SIGNATURE_CHECKS: u32 = 10;
pub const TSP2_REGISTRATION_MAX_INLINE_KEYS: u64 = 24;
pub const TSP2_REGISTRATION_MAX_CUT_BYTES: u64 = 16 * TSP2_REGISTRATION_MAX_FRAME_BYTES as u64;
pub const TSP2_REGISTRATION_MAX_CUT_SIGNATURE_CHECKS: u64 =
    16 * (1 + TSP2_REGISTRATION_MAX_SPONSOR_SIGNATURE_CHECKS as u64);

/// Registration resources stay bounded even if a later ledger profile permits larger work
/// transactions. A new registration resource version must explicitly lift these limits.
pub fn tsp2_registration_transaction_limits(ledger: TransactionLimits) -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: ledger
            .max_wire_bytes
            .min(TSP2_REGISTRATION_MAX_FUNDING_BYTES),
        max_inputs: ledger.max_inputs.min(TSP2_REGISTRATION_MAX_INPUTS),
        max_outputs: ledger.max_outputs.min(TSP2_REGISTRATION_MAX_OUTPUTS),
        max_operation_bytes: ledger.max_operation_bytes.min(48),
        max_witnesses: ledger.max_witnesses.min(TSP2_REGISTRATION_MAX_INPUTS),
        max_signature_checks: ledger
            .max_signature_checks
            .min(TSP2_REGISTRATION_MAX_SPONSOR_SIGNATURE_CHECKS),
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Tsp2RegistrationFrameError {
    #[error("unsupported funded registration version {0}")]
    Version(u16),
    #[error("the funded registration encoding is invalid")]
    Encoding,
    #[error("the funding transaction is not bound to this owner authorization")]
    Binding,
    #[error("the funding transaction is invalid: {0}")]
    Funding(String),
}

/// An owner may have no transparent coins; an independent sponsor signs `funding`.
/// Construction checks structure only. Admission verifies both parties and the funding inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2RegistrationFrame {
    authorization: Tsp2RecipientRegistryAuthorization,
    funding: WireTransaction,
}

impl Tsp2RegistrationFrame {
    pub fn new(
        authorization: Tsp2RecipientRegistryAuthorization,
        funding: WireTransaction,
        limits: TransactionLimits,
    ) -> Result<Self, Tsp2RegistrationFrameError> {
        let limits = tsp2_registration_transaction_limits(limits);
        funding
            .validate(limits)
            .map_err(|error| Tsp2RegistrationFrameError::Funding(error.to_string()))?;
        let body = funding.body();
        if body.transaction_type() != TransactionType::PrivateRegister
            || body.chain_id() != authorization.chain_id()
            || !matches!(body.operation(), Some(NativeOperation::PrivateRegister { authorization_id })
                if *authorization_id == authorization.id())
        {
            return Err(Tsp2RegistrationFrameError::Binding);
        }
        Ok(Self {
            authorization,
            funding,
        })
    }

    pub fn from_canonical_bytes(
        bytes: &[u8],
        limits: TransactionLimits,
    ) -> Result<Self, Tsp2RegistrationFrameError> {
        let limits = tsp2_registration_transaction_limits(limits);
        let maximum = TSP2_REGISTRATION_FRAME_FIXED_BYTES
            .checked_add(limits.max_wire_bytes)
            .ok_or(Tsp2RegistrationFrameError::Encoding)?;
        if bytes.len() > maximum {
            return Err(Tsp2RegistrationFrameError::Encoding);
        }
        let invalid = |_| Tsp2RegistrationFrameError::Encoding;
        let mut decoder = Decoder::new(bytes);
        let version = decoder.u16().map_err(invalid)?;
        if version != TSP2_REGISTRATION_FRAME_VERSION {
            return Err(Tsp2RegistrationFrameError::Version(version));
        }
        let authorization = Tsp2RecipientRegistryAuthorization::from_bytes(
            decoder
                .bytes(TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES)
                .map_err(invalid)?,
        )
        .map_err(|_| Tsp2RegistrationFrameError::Encoding)?;
        let length = usize::try_from(decoder.u32().map_err(invalid)?)
            .map_err(|_| Tsp2RegistrationFrameError::Encoding)?;
        if length > limits.max_wire_bytes {
            return Err(Tsp2RegistrationFrameError::Encoding);
        }
        let funding = WireTransaction::from_bytes(decoder.bytes(length).map_err(invalid)?, limits)
            .map_err(|error| Tsp2RegistrationFrameError::Funding(error.to_string()))?;
        decoder.ensure_finished().map_err(invalid)?;
        let frame = Self::new(authorization, funding, limits)?;
        if frame.canonical_bytes() != bytes {
            return Err(Tsp2RegistrationFrameError::Encoding);
        }
        Ok(frame)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u16(TSP2_REGISTRATION_FRAME_VERSION);
        encoder.bytes(&self.authorization.encode());
        encoder.length_prefixed(&self.funding.canonical_bytes());
        encoder.finish()
    }

    /// Includes funding witnesses. Peers cannot substitute other bytes for an announced item.
    pub fn id(&self) -> Hash384 {
        sha384_domain_hash(
            TSP2_FUNDED_REGISTRATION_ID_DOMAIN,
            &[&self.canonical_bytes()],
        )
    }

    pub const fn authorization(&self) -> &Tsp2RecipientRegistryAuthorization {
        &self.authorization
    }

    pub const fn funding(&self) -> &WireTransaction {
        &self.funding
    }
}
