//! TSP-2 account keys use a hardened path and separate SHAKE256 expansions for
//! ML-KEM recovery, note authorization and ML-DSA registration. Each expansion
//! binds the network, account and derivation version.

use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroizing;

use crate::{
    ML_DSA65_KEYGEN_SEED_BYTES, MlDsa65KeygenSeed, MlKem768KeyPair,
    derivation::{HARDENED_COMPONENT_LIMIT, Mldsa65DerivationError, TENRAI_COIN_TYPE, WalletRoot},
};

/// The version of this derivation; part of every expansion.
pub const TSP2_KEY_DERIVATION_VERSION: u8 = 1;
/// Bytes of the owner-authorization secret.
pub const TSP2_OWNER_SECRET_BYTES: usize = 32;
/// Bytes of a network's chain id, as the private statement carries it.
pub const TSP2_CHAIN_ID_BYTES: usize = 48;

const TSP2_PURPOSE: u32 = 0x5450;
const DOMAIN: &[u8] = b"TENRAI-TSP2-KEYS";
const ML_KEM_LABEL: &[u8] = b"ML-KEM-768/KEYGEN-D-Z";
const OWNER_LABEL: &[u8] = b"OWNER-AUTHORIZATION-SECRET";
const REGISTRATION_LABEL: &[u8] = b"REGISTRATION/ML-DSA-65";
const ML_KEM_SEED_BYTES: usize = 64;

/// The keys of one private account on one network.
pub struct Tsp2AccountKeys {
    account: u32,
    chain_id: [u8; TSP2_CHAIN_ID_BYTES],
    ml_kem: MlKem768KeyPair,
    owner_secret: Zeroizing<[u8; TSP2_OWNER_SECRET_BYTES]>,
    registration: MlDsa65KeygenSeed,
}

impl Tsp2AccountKeys {
    pub const fn account(&self) -> u32 {
        self.account
    }

    pub const fn chain_id(&self) -> &[u8; TSP2_CHAIN_ID_BYTES] {
        &self.chain_id
    }

    /// The account's recipient key: senders encapsulate to its public key, the wallet decapsulates.
    pub const fn ml_kem_key_pair(&self) -> &MlKem768KeyPair {
        &self.ml_kem
    }

    /// The secret that spends the account's notes and derives their nullifiers. It enters only the
    /// local prover.
    pub fn owner_authorization_secret(&self) -> &[u8; TSP2_OWNER_SECRET_BYTES] {
        &self.owner_secret
    }

    /// The ML-DSA-65 key that registers the account's recipient record.
    pub const fn registration_keygen_seed(&self) -> &MlDsa65KeygenSeed {
        &self.registration
    }

    /// The recipient key, the owner secret and the registration key, for a wallet that keeps them apart.
    pub fn into_parts(
        self,
    ) -> (
        MlKem768KeyPair,
        Zeroizing<[u8; TSP2_OWNER_SECRET_BYTES]>,
        MlDsa65KeygenSeed,
    ) {
        (self.ml_kem, self.owner_secret, self.registration)
    }
}

impl core::fmt::Debug for Tsp2AccountKeys {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Tsp2AccountKeys")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Derives the keys of private account `account` on the network `chain_id`.
pub fn derive_tsp2_account_keys(
    root: &WalletRoot,
    chain_id: &[u8; TSP2_CHAIN_ID_BYTES],
    account: u32,
) -> Result<Tsp2AccountKeys, Mldsa65DerivationError> {
    if account >= HARDENED_COMPONENT_LIMIT {
        return Err(Mldsa65DerivationError::PathComponent);
    }
    let secret = root.hardened_secret(&[TSP2_PURPOSE, TENRAI_COIN_TYPE, account])?;
    let mut ml_kem_seed = Zeroizing::new([0; ML_KEM_SEED_BYTES]);
    expand(&secret, chain_id, account, ML_KEM_LABEL, &mut *ml_kem_seed);
    let mut owner_secret = Zeroizing::new([0; TSP2_OWNER_SECRET_BYTES]);
    expand(&secret, chain_id, account, OWNER_LABEL, &mut *owner_secret);
    let mut registration = Zeroizing::new([0; ML_DSA65_KEYGEN_SEED_BYTES]);
    expand(
        &secret,
        chain_id,
        account,
        REGISTRATION_LABEL,
        &mut *registration,
    );
    Ok(Tsp2AccountKeys {
        account,
        chain_id: *chain_id,
        ml_kem: MlKem768KeyPair::from_derived_keygen_seed(ml_kem_seed),
        owner_secret,
        registration: MlDsa65KeygenSeed::from_bytes(*registration),
    })
}

fn expand(
    secret: &[u8; ML_DSA65_KEYGEN_SEED_BYTES],
    chain_id: &[u8; TSP2_CHAIN_ID_BYTES],
    account: u32,
    label: &[u8],
    output: &mut [u8],
) {
    let mut xof = Shake256::default();
    xof.update(DOMAIN);
    xof.update(&[TSP2_KEY_DERIVATION_VERSION]);
    xof.update(
        &u16::try_from(label.len())
            .expect("labels are short")
            .to_be_bytes(),
    );
    xof.update(label);
    xof.update(chain_id);
    xof.update(&account.to_be_bytes());
    xof.update(secret);
    xof.finalize_xof().read(output);
}

#[cfg(test)]
#[path = "tsp2_keys_tests.rs"]
mod tests;
