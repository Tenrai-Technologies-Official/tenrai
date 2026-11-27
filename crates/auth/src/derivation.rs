use argon2::{Algorithm, Argon2, Params, Version};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha384, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ML_DSA65_KEYGEN_SEED_BYTES, MlDsa65KeygenSeed, MlDsa65PublicKey};

type HmacSha512 = Hmac<Sha512>;

pub const HARDENED_COMPONENT_LIMIT: u32 = 1 << 31;
pub const MAX_PASSPHRASE_BYTES: usize = 256;
pub const WALLET_DERIVATION_VERSION: u8 = 1;

const MASTER_LABEL: &[u8] = b"TENRAI-HD-v1/MLDSA65/SEED";
const PASSPHRASE_DOMAIN: &[u8] = b"TENRAI-HD-v1/MLDSA65/PASSPHRASE";
const FINGERPRINT_DOMAIN: &[u8] = b"TENRAI-HD-v1/WALLET-FINGERPRINT";
const BIP44_PURPOSE: u32 = 44;
pub(crate) const TENRAI_COIN_TYPE: u32 = 0x5452;
const MESSENGER_PURPOSE: u32 = 0x544D;
const ARGON2_MEMORY_KIB: u32 = 65_536;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_PARALLELISM: u32 = 1;
const ARGON2_OUTPUT_BYTES: usize = 32;
const ARGON2_SALT_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Mldsa65DerivationPath {
    account: u32,
    branch: u8,
    index: u32,
}

impl Mldsa65DerivationPath {
    pub fn new(account: u32, branch: u8, index: u32) -> Result<Self, Mldsa65DerivationError> {
        if account >= HARDENED_COMPONENT_LIMIT || index >= HARDENED_COMPONENT_LIMIT {
            return Err(Mldsa65DerivationError::PathComponent);
        }
        if branch > 1 {
            return Err(Mldsa65DerivationError::Branch);
        }
        Ok(Self {
            account,
            branch,
            index,
        })
    }

    pub const fn account(self) -> u32 {
        self.account
    }

    pub const fn branch(self) -> u8 {
        self.branch
    }

    pub const fn index(self) -> u32 {
        self.index
    }

    fn components(self) -> [u32; 5] {
        [
            BIP44_PURPOSE,
            TENRAI_COIN_TYPE,
            self.account,
            u32::from(self.branch),
            self.index,
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Mldsa65DerivationError {
    #[error("ML-DSA-65 wallets require exactly 32 bytes of BIP-39 entropy")]
    EntropyLength,
    #[error("wallet passphrases must not exceed 256 bytes")]
    PassphraseLength,
    #[error("ML-DSA-65 derivation components must be below 2^31")]
    PathComponent,
    #[error("ML-DSA-65 derivation branch must be receive (0) or change (1)")]
    Branch,
    #[error("ML-DSA-65 derivation failed")]
    Crypto,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct WalletRoot {
    secret: [u8; ML_DSA65_KEYGEN_SEED_BYTES],
    chain_code: [u8; ML_DSA65_KEYGEN_SEED_BYTES],
}

impl WalletRoot {
    /// The secret of the hardened child at `components`; the chain code stays inside.
    pub(crate) fn hardened_secret(
        &self,
        components: &[u32],
    ) -> Result<Zeroizing<[u8; ML_DSA65_KEYGEN_SEED_BYTES]>, Mldsa65DerivationError> {
        let mut secret = Zeroizing::new(self.secret);
        let mut chain_code = Zeroizing::new(self.chain_code);
        for component in components {
            derive_child(&mut secret, &mut chain_code, *component)?;
        }
        Ok(secret)
    }

    pub fn new(entropy: &[u8], passphrase: &str) -> Result<Self, Mldsa65DerivationError> {
        if entropy.len() != ML_DSA65_KEYGEN_SEED_BYTES {
            return Err(Mldsa65DerivationError::EntropyLength);
        }
        let normalised = Zeroizing::new(passphrase.nfkd().collect::<String>());
        if normalised.len() > MAX_PASSPHRASE_BYTES {
            return Err(Mldsa65DerivationError::PassphraseLength);
        }

        let mut stretched = Zeroizing::new([0_u8; ARGON2_OUTPUT_BYTES]);
        let params = Params::new(
            ARGON2_MEMORY_KIB,
            ARGON2_ITERATIONS,
            ARGON2_PARALLELISM,
            Some(ARGON2_OUTPUT_BYTES),
        )
        .map_err(|_| Mldsa65DerivationError::Crypto)?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(
                normalised.as_bytes(),
                &passphrase_salt(entropy),
                &mut *stretched,
            )
            .map_err(|_| Mldsa65DerivationError::Crypto)?;

        let mut master =
            HmacSha512::new_from_slice(MASTER_LABEL).map_err(|_| Mldsa65DerivationError::Crypto)?;
        master.update(&[WALLET_DERIVATION_VERSION]);
        master.update(entropy);
        master.update(&*stretched);
        let mut material = master.finalize().into_bytes();

        let mut root = Self {
            secret: [0; ML_DSA65_KEYGEN_SEED_BYTES],
            chain_code: [0; ML_DSA65_KEYGEN_SEED_BYTES],
        };
        root.secret
            .copy_from_slice(&material[..ML_DSA65_KEYGEN_SEED_BYTES]);
        root.chain_code
            .copy_from_slice(&material[ML_DSA65_KEYGEN_SEED_BYTES..]);
        material.zeroize();
        Ok(root)
    }
}

impl core::fmt::Debug for WalletRoot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("WalletRoot([REDACTED])")
    }
}

fn passphrase_salt(entropy: &[u8]) -> [u8; ARGON2_SALT_BYTES] {
    let digest = Sha512::new()
        .chain_update(PASSPHRASE_DOMAIN)
        .chain_update([WALLET_DERIVATION_VERSION])
        .chain_update(entropy)
        .finalize();
    let mut salt = [0_u8; ARGON2_SALT_BYTES];
    salt.copy_from_slice(&digest[..ARGON2_SALT_BYTES]);
    salt
}

pub fn derive_mldsa65_keygen_seed(
    root: &WalletRoot,
    path: Mldsa65DerivationPath,
) -> Result<MlDsa65KeygenSeed, Mldsa65DerivationError> {
    let mut secret = Zeroizing::new(root.secret);
    let mut chain_code = Zeroizing::new(root.chain_code);

    for component in path.components() {
        derive_child(&mut secret, &mut chain_code, component)?;
    }

    chain_code.zeroize();
    Ok(MlDsa65KeygenSeed::from_bytes(*secret))
}

/// The messenger's branch shares no path with address keys.
pub(crate) fn derive_messenger_secret(
    root: &WalletRoot,
) -> Result<Zeroizing<[u8; ML_DSA65_KEYGEN_SEED_BYTES]>, Mldsa65DerivationError> {
    let mut secret = Zeroizing::new(root.secret);
    let mut chain_code = Zeroizing::new(root.chain_code);
    for component in [MESSENGER_PURPOSE, TENRAI_COIN_TYPE, 0] {
        derive_child(&mut secret, &mut chain_code, component)?;
    }
    Ok(secret)
}

fn derive_child(
    secret: &mut [u8; ML_DSA65_KEYGEN_SEED_BYTES],
    chain_code: &mut [u8; ML_DSA65_KEYGEN_SEED_BYTES],
    component: u32,
) -> Result<(), Mldsa65DerivationError> {
    let hardened = component
        .checked_add(HARDENED_COMPONENT_LIMIT)
        .ok_or(Mldsa65DerivationError::PathComponent)?;
    let mut data = [0_u8; 1 + ML_DSA65_KEYGEN_SEED_BYTES + 4];
    data[1..1 + ML_DSA65_KEYGEN_SEED_BYTES].copy_from_slice(secret);
    data[1 + ML_DSA65_KEYGEN_SEED_BYTES..].copy_from_slice(&hardened.to_be_bytes());
    let mut mac =
        HmacSha512::new_from_slice(chain_code).map_err(|_| Mldsa65DerivationError::Crypto)?;
    mac.update(&data);
    data.zeroize();
    let mut material = mac.finalize().into_bytes();
    secret.copy_from_slice(&material[..ML_DSA65_KEYGEN_SEED_BYTES]);
    chain_code.copy_from_slice(&material[ML_DSA65_KEYGEN_SEED_BYTES..]);
    material.zeroize();
    Ok(())
}

pub fn wallet_fingerprint(public_key: &MlDsa65PublicKey) -> String {
    let digest = Sha384::new()
        .chain_update(FINGERPRINT_DOMAIN)
        .chain_update(public_key.as_bytes())
        .finalize();
    let first = u16::from_be_bytes([digest[0], digest[1]]);
    let second = u16::from_be_bytes([digest[2], digest[3]]);
    format!("TRAI-{first:04X}-{second:04X}")
}

#[cfg(test)]
mod tests;
