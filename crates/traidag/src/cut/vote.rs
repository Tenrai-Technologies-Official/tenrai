use super::ActiveCommittee;
use crate::{Decoder, Encoder};
use tenrai_auth::{
    ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, MlDsa65PublicKey, MlDsa65Signature,
    SigningError,
};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const VOTE_DOMAIN: &[u8] = b"TRAI_VOTE_V1";
pub const VOTE_CONTEXT: &[u8] = b"TRAI/CUT/VOTE/1";
pub const NIL_DOMAIN: &[u8] = b"TRAI_NIL_V1";
pub const VOTE_BODY_BYTES: usize = 163;
pub const VOTE_BYTES: usize = VOTE_BODY_BYTES + 4 + 3_309;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum VotePhase {
    Prevote = 0,
    Precommit = 1,
    Handoff = 2,
}

impl VotePhase {
    fn from_byte(value: u8) -> Result<Self, VoteError> {
        match value {
            0 => Ok(Self::Prevote),
            1 => Ok(Self::Precommit),
            2 => Ok(Self::Handoff),
            _ => Err(VoteError::UnsupportedPhase),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct VoteBody {
    chain_id: Hash384,
    protocol_version: u16,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
    phase: VotePhase,
    value_digest: Hash384,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Vote {
    body: VoteBody,
    signer_index: u32,
    signature: [u8; 3_309],
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VoteError {
    #[error("unsupported vote phase")]
    UnsupportedPhase,
    #[error("vote input is not canonical")]
    NonCanonicalEncoding,
    #[error("vote validator set does not match the committee")]
    ValidatorSetMismatch,
    #[error("vote signer index is outside the active committee")]
    UnknownSigner,
    #[error("ML-DSA vote signature verification failed")]
    Signature,
    #[error("ML-DSA vote signing failed: {0}")]
    Signing(#[from] SigningError),
}

impl VoteBody {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        chain_id: Hash384,
        protocol_version: u16,
        validator_set_id: Hash384,
        height: u64,
        view: u64,
        phase: VotePhase,
        value_digest: Hash384,
    ) -> Self {
        Self {
            chain_id,
            protocol_version,
            validator_set_id,
            height,
            view,
            phase,
            value_digest,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VoteError> {
        let bytes: &[u8; VOTE_BODY_BYTES] = bytes
            .try_into()
            .map_err(|_| VoteError::NonCanonicalEncoding)?;
        let mut decoder = Decoder::new(bytes);
        let body = Self {
            chain_id: decoder
                .hash384()
                .map_err(|_| VoteError::NonCanonicalEncoding)?,
            protocol_version: decoder.u16().map_err(|_| VoteError::NonCanonicalEncoding)?,
            validator_set_id: decoder
                .hash384()
                .map_err(|_| VoteError::NonCanonicalEncoding)?,
            height: decoder.u64().map_err(|_| VoteError::NonCanonicalEncoding)?,
            view: decoder.u64().map_err(|_| VoteError::NonCanonicalEncoding)?,
            phase: VotePhase::from_byte(
                decoder.u8().map_err(|_| VoteError::NonCanonicalEncoding)?,
            )?,
            value_digest: decoder
                .hash384()
                .map_err(|_| VoteError::NonCanonicalEncoding)?,
        };
        decoder
            .ensure_finished()
            .map_err(|_| VoteError::NonCanonicalEncoding)?;
        Ok(body)
    }

    pub fn encode(&self) -> [u8; VOTE_BODY_BYTES] {
        let mut encoder = Encoder::default();
        encoder.hash384(self.chain_id);
        encoder.u16(self.protocol_version);
        encoder.hash384(self.validator_set_id);
        encoder.u64(self.height);
        encoder.u64(self.view);
        encoder.u8(self.phase as u8);
        encoder.hash384(self.value_digest);
        encoder
            .finish()
            .try_into()
            .expect("vote body has a fixed canonical length")
    }

    pub fn signable(&self) -> Hash384 {
        let bytes = self.encode();
        sha384_domain_hash(VOTE_DOMAIN, &[&bytes])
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

    pub const fn phase(&self) -> VotePhase {
        self.phase
    }

    pub const fn value_digest(&self) -> Hash384 {
        self.value_digest
    }
}

impl Vote {
    pub fn sign(
        body: VoteBody,
        signer_index: u32,
        key: &MlDsa65KeygenSeed,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, VoteError> {
        let signature = key.sign(body.signable().as_bytes(), VOTE_CONTEXT, signing_randomness)?;
        Ok(Self {
            body,
            signer_index,
            signature: signature.to_bytes(),
        })
    }

    /// A vote as a certificate carries it; the certificate already checked the signature.
    pub(crate) const fn from_certified_parts(
        body: VoteBody,
        signer_index: u32,
        signature: [u8; 3_309],
    ) -> Self {
        Self {
            body,
            signer_index,
            signature,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VoteError> {
        let bytes: &[u8; VOTE_BYTES] = bytes
            .try_into()
            .map_err(|_| VoteError::NonCanonicalEncoding)?;
        let body = VoteBody::from_bytes(&bytes[..VOTE_BODY_BYTES])?;
        let signer_index = u32::from_be_bytes(
            bytes[VOTE_BODY_BYTES..VOTE_BODY_BYTES + 4]
                .try_into()
                .expect("fixed vote index length"),
        );
        let signature = bytes[VOTE_BODY_BYTES + 4..]
            .try_into()
            .expect("fixed vote signature length");
        Ok(Self {
            body,
            signer_index,
            signature,
        })
    }

    pub fn encode(&self) -> [u8; VOTE_BYTES] {
        let mut bytes = [0; VOTE_BYTES];
        bytes[..VOTE_BODY_BYTES].copy_from_slice(&self.body.encode());
        bytes[VOTE_BODY_BYTES..VOTE_BODY_BYTES + 4]
            .copy_from_slice(&self.signer_index.to_be_bytes());
        bytes[VOTE_BODY_BYTES + 4..].copy_from_slice(&self.signature);
        bytes
    }

    pub fn verify(&self, committee: &ActiveCommittee) -> Result<(), VoteError> {
        if self.body.validator_set_id() != committee.validator_set_id() {
            return Err(VoteError::ValidatorSetMismatch);
        }
        let validator = committee
            .validator(self.signer_index)
            .ok_or(VoteError::UnknownSigner)?;
        let key = MlDsa65PublicKey::from_bytes(validator.consensus_public_key);
        let signature = MlDsa65Signature::from_bytes(self.signature);
        key.verify(self.body.signable().as_bytes(), VOTE_CONTEXT, &signature)
            .map_err(|_| VoteError::Signature)
    }

    pub const fn body(&self) -> VoteBody {
        self.body
    }

    pub const fn signer_index(&self) -> u32 {
        self.signer_index
    }

    pub const fn signature(&self) -> &[u8; 3_309] {
        &self.signature
    }
}

pub fn nil_value() -> Hash384 {
    sha384_domain_hash(NIL_DOMAIN, &[])
}

#[cfg(test)]
#[path = "tests/vote.rs"]
mod tests;
