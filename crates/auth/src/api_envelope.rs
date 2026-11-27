use crate::{
    ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES,
    MlDsa65KeygenSeed, MlDsa65PublicKey, MlDsa65Signature, MlDsa65SigningKey,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha384};
use tenrai_primitives::{Hash384, codec::Writer};

pub const ENVELOPE_VERSION: u16 = 1;
pub const NODE_IDENTITY_BYTES: usize = 32;
pub const REQUEST_NONCE_BYTES: usize = 32;
pub const DIGEST_BYTES: usize = 48;

pub const HEADER_IDENTITY: &str = "x-tenrai-node-identity";
pub const HEADER_NONCE: &str = "x-tenrai-request-nonce";
pub const HEADER_HEIGHT: &str = "x-tenrai-tip-height";
pub const HEADER_SIGNATURE: &str = "x-tenrai-signature";
pub const HEADER_VERSION: &str = "x-tenrai-envelope-version";

const ENVELOPE_DOMAIN: &[u8] = b"TRAI/API/ENVELOPE/1";
const SIGNING_CONTEXT: &[u8] = b"TRAI/API/RESPONSE/1";
const NODE_ID_DOMAIN: &[u8] = b"TRAI/P2P/MLDSA65/NODE-ID/1";
const MAX_METHOD_BYTES: usize = 16;
const MAX_TARGET_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseEnvelope<'a> {
    pub chain_id: Hash384,
    pub method: &'a str,
    pub target: &'a str,
    pub request_digest: [u8; DIGEST_BYTES],
    pub status: u16,
    pub response_digest: [u8; DIGEST_BYTES],
    pub identity: [u8; NODE_IDENTITY_BYTES],
    pub nonce: [u8; REQUEST_NONCE_BYTES],
    pub tip_height: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("request method or target exceeds its canonical bound")]
    Bounds,
    #[error("node response signing failed")]
    Signing,
    #[error("operating system randomness is unavailable")]
    Randomness,
    #[error("node response signature is invalid")]
    Signature,
}

impl ResponseEnvelope<'_> {
    pub fn signable(&self) -> Result<Vec<u8>, EnvelopeError> {
        if self.method.is_empty()
            || self.method.len() > MAX_METHOD_BYTES
            || self.target.is_empty()
            || self.target.len() > MAX_TARGET_BYTES
        {
            return Err(EnvelopeError::Bounds);
        }
        let mut writer = Writer::default();
        writer.bytes(ENVELOPE_DOMAIN);
        writer.u16(ENVELOPE_VERSION);
        writer.bytes(self.chain_id.as_bytes());
        writer.u8(self.method.len() as u8);
        writer.bytes(self.method.as_bytes());
        writer.u16(self.target.len() as u16);
        writer.bytes(self.target.as_bytes());
        writer.bytes(&self.request_digest);
        writer.u16(self.status);
        writer.bytes(&self.response_digest);
        writer.bytes(&self.identity);
        writer.bytes(&self.nonce);
        writer.u64(self.tip_height);
        Ok(writer.finish())
    }
}

pub fn body_digest(body: &[u8]) -> [u8; DIGEST_BYTES] {
    Sha384::digest(body).into()
}

pub fn node_identity(public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES]) -> [u8; NODE_IDENTITY_BYTES] {
    use sha3::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    };
    let mut hasher = Shake256::default();
    hasher.update(NODE_ID_DOMAIN);
    hasher.update(public_key);
    let mut identity = [0_u8; NODE_IDENTITY_BYTES];
    hasher.finalize_xof().read(&mut identity);
    identity
}

pub struct ResponseSigner {
    signing_key: MlDsa65SigningKey,
    public_key: MlDsa65PublicKey,
    identity: [u8; NODE_IDENTITY_BYTES],
}

impl ResponseSigner {
    pub fn new(seed: MlDsa65KeygenSeed) -> Self {
        let signing_key = seed.expand();
        let public_key = signing_key.public_key().clone();
        let identity = node_identity(public_key.as_bytes());
        Self {
            signing_key,
            public_key,
            identity,
        }
    }

    pub const fn identity(&self) -> &[u8; NODE_IDENTITY_BYTES] {
        &self.identity
    }

    pub fn public_key(&self) -> &[u8; ML_DSA65_PUBLIC_KEY_BYTES] {
        self.public_key.as_bytes()
    }

    pub fn sign(
        &self,
        envelope: &ResponseEnvelope<'_>,
    ) -> Result<[u8; ML_DSA65_SIGNATURE_BYTES], EnvelopeError> {
        let message = envelope.signable()?;
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| EnvelopeError::Randomness)?;
        self.signing_key
            .sign(&message, SIGNING_CONTEXT, randomness)
            .map(|signature| signature.to_bytes())
            .map_err(|_| EnvelopeError::Signing)
    }
}

pub fn verify(
    public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
    envelope: &ResponseEnvelope<'_>,
    signature: &[u8; ML_DSA65_SIGNATURE_BYTES],
) -> Result<(), EnvelopeError> {
    if node_identity(public_key) != envelope.identity {
        return Err(EnvelopeError::Signature);
    }
    let message = envelope.signable()?;
    MlDsa65PublicKey::from_bytes(*public_key)
        .verify(
            &message,
            SIGNING_CONTEXT,
            &MlDsa65Signature::from_bytes(*signature),
        )
        .map_err(|_| EnvelopeError::Signature)
}

pub fn fresh_nonce() -> Result<[u8; REQUEST_NONCE_BYTES], EnvelopeError> {
    let mut nonce = [0_u8; REQUEST_NONCE_BYTES];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| EnvelopeError::Randomness)?;
    Ok(nonce)
}

#[cfg(test)]
mod tests;
