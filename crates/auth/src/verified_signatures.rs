use crate::mldsa65::{ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha384};
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use thiserror::Error;

const DOMAIN: &[u8] = b"TRAI/AUTH/VERIFIED-SIGNATURE/1";
type VerificationCacheKey = [u8; 48];

/// Cache successful ML-DSA checks by a salted hash of key, context, message and signature.
/// The caller still checks the lock and input state at each use.
pub(crate) struct VerifiedSignatures {
    salt: [u8; 32],
    limit: usize,
    generations: Mutex<Generations>,
}

/// Two generations: a full one ages out, a pass found in the older one moves back.
#[derive(Default)]
struct Generations {
    current: HashSet<VerificationCacheKey>,
    previous: HashSet<VerificationCacheKey>,
}

#[derive(Debug, Error, Eq, PartialEq)]
#[error("the system gave no randomness to salt kept signature checks")]
pub struct SaltUnavailable;

static REMEMBERED: OnceLock<VerifiedSignatures> = OnceLock::new();

/// Keeps up to `entries` passed checks for the rest of the process. A node calls this once when
/// it starts; a process that never does verifies every signature in full, and so does one where
/// this failed. Later calls keep the first size.
pub fn remember_verified_signatures(entries: usize) -> Result<(), SaltUnavailable> {
    if REMEMBERED.get().is_none() {
        let _ = REMEMBERED.set(VerifiedSignatures::new(entries)?);
    }
    Ok(())
}

pub(crate) fn remembered() -> Option<&'static VerifiedSignatures> {
    REMEMBERED.get()
}

impl VerifiedSignatures {
    /// The salt keeps anyone from aiming at the keys of this process.
    pub(crate) fn new(entries: usize) -> Result<Self, SaltUnavailable> {
        let mut salt = [0_u8; 32];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| SaltUnavailable)?;
        Ok(Self {
            salt,
            limit: entries.div_ceil(2).max(1),
            generations: Mutex::new(Generations::default()),
        })
    }

    pub(crate) fn key(
        &self,
        public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
        context: &[u8],
        message: &[u8],
        signature: &[u8; ML_DSA65_SIGNATURE_BYTES],
    ) -> VerificationCacheKey {
        let mut digest = Sha384::new();
        digest.update(DOMAIN);
        digest.update(self.salt);
        digest.update(public_key);
        digest.update((context.len() as u64).to_be_bytes());
        digest.update(context);
        digest.update((message.len() as u64).to_be_bytes());
        digest.update(message);
        digest.update(signature);
        digest.finalize().into()
    }

    pub(crate) fn contains(&self, key: &VerificationCacheKey) -> bool {
        let Ok(mut generations) = self.generations.lock() else {
            return false;
        };
        if generations.current.contains(key) {
            return true;
        }
        if generations.previous.remove(key) {
            generations.insert(*key, self.limit);
            return true;
        }
        false
    }

    pub(crate) fn insert(&self, key: VerificationCacheKey) {
        if let Ok(mut generations) = self.generations.lock() {
            generations.insert(key, self.limit);
        }
    }
}

impl Generations {
    fn insert(&mut self, key: VerificationCacheKey, limit: usize) {
        if self.current.len() >= limit && !self.current.contains(&key) {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(key);
    }
}

#[cfg(test)]
mod tests;
