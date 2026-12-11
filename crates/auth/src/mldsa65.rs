use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::verified_signatures::{VerifiedSignatures, remembered};
use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65SigningKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const ML_DSA65_KEYGEN_SEED_BYTES: usize = libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE;
pub const ML_DSA65_SIGNING_RANDOMNESS_BYTES: usize = libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE;
pub const ML_DSA65_PUBLIC_KEY_BYTES: usize = 1_952;
pub const ML_DSA65_SIGNATURE_BYTES: usize = 3_309;
pub const ML_DSA65_CONTEXT_MAX_BYTES: usize = 255;

const _: [(); 32] = [(); ML_DSA65_KEYGEN_SEED_BYTES];
const _: [(); 32] = [(); ML_DSA65_SIGNING_RANDOMNESS_BYTES];

/// Seed material accepted by FIPS 204 key generation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlDsa65KeygenSeed([u8; ML_DSA65_KEYGEN_SEED_BYTES]);

impl MlDsa65KeygenSeed {
    pub const fn from_bytes(bytes: [u8; ML_DSA65_KEYGEN_SEED_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; ML_DSA65_KEYGEN_SEED_BYTES] {
        &self.0
    }

    pub fn expand(&self) -> MlDsa65SigningKey {
        let mut seed_material = Zeroizing::new(self.0);
        let mut signing_key = MLDSA65SigningKey::zero();
        let mut public_key = [0_u8; ML_DSA65_PUBLIC_KEY_BYTES];

        ml_dsa_65::portable::generate_key_pair_mut(
            *seed_material,
            signing_key.as_ref_mut(),
            &mut public_key,
        );
        seed_material.zeroize();

        MlDsa65SigningKey {
            signing_key,
            public_key: MlDsa65PublicKey(public_key),
        }
    }

    /// Derives the public key without retaining the expanded signing key.
    pub fn public_key(&self) -> MlDsa65PublicKey {
        self.expand().public_key.clone()
    }

    /// Signs a FIPS 204 message/context pair with caller-provided fresh randomness.
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<MlDsa65Signature, SigningError> {
        self.expand().sign(message, context, signing_randomness)
    }
}

impl fmt::Debug for MlDsa65KeygenSeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlDsa65KeygenSeed([REDACTED])")
    }
}

pub struct MlDsa65SigningKey {
    signing_key: MLDSA65SigningKey,
    public_key: MlDsa65PublicKey,
}

impl MlDsa65SigningKey {
    pub const fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public_key
    }

    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<MlDsa65Signature, SigningError> {
        validate_context_for_signing(context)?;

        let mut randomness = Zeroizing::new(signing_randomness);
        let result = ml_dsa_65::sign(&self.signing_key, message, context, *randomness)
            .map(|signature| MlDsa65Signature(*signature.as_ref()))
            .map_err(|_| SigningError::Rejected);
        randomness.zeroize();
        result
    }
}

impl Drop for MlDsa65SigningKey {
    fn drop(&mut self) {
        self.signing_key.as_ref_mut().zeroize();
    }
}

impl fmt::Debug for MlDsa65SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlDsa65SigningKey([REDACTED])")
    }
}

/// Fixed-size ML-DSA-65 public key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsa65PublicKey([u8; ML_DSA65_PUBLIC_KEY_BYTES]);

impl MlDsa65PublicKey {
    pub const fn from_bytes(bytes: [u8; ML_DSA65_PUBLIC_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; ML_DSA65_PUBLIC_KEY_BYTES] {
        &self.0
    }

    pub const fn to_bytes(&self) -> [u8; ML_DSA65_PUBLIC_KEY_BYTES] {
        self.0
    }

    /// Answers a check this process already passed from `remember_verified_signatures`, when
    /// the node turned that on.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &MlDsa65Signature,
    ) -> Result<(), VerificationError> {
        self.verify_with(remembered(), message, context, signature)
    }

    pub(crate) fn verify_with(
        &self,
        passed: Option<&VerifiedSignatures>,
        message: &[u8],
        context: &[u8],
        signature: &MlDsa65Signature,
    ) -> Result<(), VerificationError> {
        validate_context_for_verification(context)?;
        let passed =
            passed.map(|passed| (passed, passed.key(&self.0, context, message, &signature.0)));
        if passed
            .as_ref()
            .is_some_and(|(passed, key)| passed.contains(key))
        {
            REMEMBERED.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        let verification_key = ml_dsa_65::MLDSA65VerificationKey::new(self.0);
        let signature = ml_dsa_65::MLDSA65Signature::new(signature.0);

        #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
        let started = std::time::Instant::now();
        let verified = ml_dsa_65::portable::verify(&verification_key, message, context, &signature);
        VERIFIED.fetch_add(1, Ordering::Relaxed);
        #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
        VERIFIED_NANOS.fetch_add(
            u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        verified.map_err(|_| VerificationError::InvalidSignature)?;
        if let Some((passed, key)) = passed {
            passed.insert(key);
        }
        Ok(())
    }
}

static VERIFIED: AtomicU64 = AtomicU64::new(0);
static VERIFIED_NANOS: AtomicU64 = AtomicU64::new(0);
static REMEMBERED: AtomicU64 = AtomicU64::new(0);

/// ML-DSA-65 signature checks since the start: those verified, the time they took, and those a
/// remembered pass answered.
pub fn signature_checks() -> (u64, std::time::Duration, u64) {
    (
        VERIFIED.load(Ordering::Relaxed),
        std::time::Duration::from_nanos(VERIFIED_NANOS.load(Ordering::Relaxed)),
        REMEMBERED.load(Ordering::Relaxed),
    )
}

/// Fixed-size ML-DSA-65 signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsa65Signature([u8; ML_DSA65_SIGNATURE_BYTES]);

impl MlDsa65Signature {
    pub const fn from_bytes(bytes: [u8; ML_DSA65_SIGNATURE_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.0
    }

    pub const fn to_bytes(&self) -> [u8; ML_DSA65_SIGNATURE_BYTES] {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SigningError {
    #[error("ML-DSA context is too long: {actual} bytes (maximum {maximum})")]
    ContextTooLong { actual: usize, maximum: usize },
    #[error("ML-DSA signing was rejected")]
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VerificationError {
    #[error("ML-DSA context is too long: {actual} bytes (maximum {maximum})")]
    ContextTooLong { actual: usize, maximum: usize },
    #[error("ML-DSA signature verification failed")]
    InvalidSignature,
}

fn validate_context_for_signing(context: &[u8]) -> Result<(), SigningError> {
    if context.len() > ML_DSA65_CONTEXT_MAX_BYTES {
        return Err(SigningError::ContextTooLong {
            actual: context.len(),
            maximum: ML_DSA65_CONTEXT_MAX_BYTES,
        });
    }
    Ok(())
}

fn validate_context_for_verification(context: &[u8]) -> Result<(), VerificationError> {
    if context.len() > ML_DSA65_CONTEXT_MAX_BYTES {
        return Err(VerificationError::ContextTooLong {
            actual: context.len(),
            maximum: ML_DSA65_CONTEXT_MAX_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
