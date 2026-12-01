mod recovery;

use rand_core::{OsRng, RngCore};
use std::path::Path;
use tenrai_auth::{
    ADDRESS_PROOF_CHALLENGE_BYTES, ADDRESS_PROOF_CONTEXT, AddressProof,
    ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, MlDsa65PublicKey, SealedSecretError,
    Tsp2AccountKeys, WalletRoot, address_proof_message, derive_tsp2_account_keys,
    sealed_secret::{self, WALLET_SEED_FORMAT},
    wallet_fingerprint, write_heartbeat_fee_key, write_validator_key,
};
use tenrai_primitives::{Address, AddressNetwork, Hash384, SpendLock};
use tenrai_wire::{
    MLDSA65_SIGNATURE_BYTES, OPERATION_CONTEXT, POSSESSION_CONTEXT, SPEND_CONTEXT,
    VALIDATOR_HEARTBEAT_CONTEXT,
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub use recovery::{AddressBranch, DerivationPath, MnemonicWords};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningPurpose {
    Spend,
    Operation,
    Possession,
    Validator,
    AddressProof,
    RefundWatch,
}

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("wallet file already exists")]
    Exists,
    #[error("wallet file is malformed or uses an unsupported format")]
    Malformed,
    #[error("wallet password is incorrect or the file was modified")]
    Unlock,
    #[error("wallet cryptography failed")]
    Crypto,
    #[error("wallet I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("recovery phrase must be a valid 24-word English BIP-39 phrase")]
    Mnemonic,
    #[error("word {0} of the recovery phrase is not in the English word list")]
    UnknownWord(usize),
    #[error(
        "every word is in the word list, but the phrase does not check out; a word is wrong or two are swapped"
    )]
    Checksum,
    #[error("new wallet passwords must contain at least 12 bytes")]
    WeakPassword,
    #[error("wallet recovery passphrases must not exceed 256 bytes")]
    PassphraseLength,
    #[error("wallet derivation account and index must be below 2^31")]
    DerivationPath,
}

/// A new seed wallet; the phrase is exposed exactly once.
pub struct CreatedWallet {
    wallet: Wallet,
    recovery_phrase: Zeroizing<String>,
}

impl CreatedWallet {
    pub fn recovery_phrase(&self) -> &str {
        &self.recovery_phrase
    }

    pub fn into_wallet(self) -> Wallet {
        self.wallet
    }
}

pub struct LockedWallet {
    entropy: Zeroizing<Vec<u8>>,
}

impl LockedWallet {
    pub fn unlock(self, passphrase: &str) -> Result<Wallet, WalletError> {
        Wallet::from_entropy(self.entropy, passphrase)
    }

    /// The wallet one passphrase derives; the seed stays, so another can be tried.
    pub fn unlock_with(&self, passphrase: &str) -> Result<Wallet, WalletError> {
        Wallet::from_entropy(self.entropy.clone(), passphrase)
    }
}

pub struct Wallet {
    entropy: Zeroizing<Vec<u8>>,
    root: WalletRoot,
}

impl Wallet {
    pub fn create(
        path: impl AsRef<Path>,
        password: &[u8],
        words: MnemonicWords,
        passphrase: &str,
    ) -> Result<CreatedWallet, WalletError> {
        validate_new_password(password)?;
        let mut entropy = Zeroizing::new(vec![0; words.entropy_bytes()]);
        OsRng.fill_bytes(entropy.as_mut_slice());
        let wallet = Self::from_entropy(entropy, passphrase)?;
        let recovery_phrase = wallet.recovery_phrase()?;
        wallet.write_new(path.as_ref(), password)?;
        Ok(CreatedWallet {
            wallet,
            recovery_phrase,
        })
    }

    pub fn import_mnemonic(
        path: impl AsRef<Path>,
        password: &[u8],
        phrase: &str,
        passphrase: &str,
    ) -> Result<Self, WalletError> {
        validate_new_password(password)?;
        let wallet = Self::from_entropy(recovery::entropy_from_phrase(phrase)?, passphrase)?;
        wallet.write_new(path.as_ref(), password)?;
        Ok(wallet)
    }

    /// Restores from a wallet file written elsewhere, such as by the web wallet; the copy keeps its password.
    pub fn import_vault(
        path: impl AsRef<Path>,
        sealed: &[u8],
        password: &[u8],
        passphrase: &str,
    ) -> Result<Self, WalletError> {
        let entropy = sealed_secret::open(sealed, password, WALLET_SEED_FORMAT)?;
        recovery::phrase_from_entropy(&entropy)?;
        let wallet = Self::from_entropy(entropy, passphrase)?;
        wallet.write_new(path.as_ref(), password)?;
        Ok(wallet)
    }

    pub fn open(path: impl AsRef<Path>, password: &[u8]) -> Result<LockedWallet, WalletError> {
        let entropy = sealed_secret::read(path, password, WALLET_SEED_FORMAT)?;
        recovery::phrase_from_entropy(&entropy)?;
        Ok(LockedWallet { entropy })
    }

    pub fn lock(&self) -> SpendLock {
        self.lock_at(DerivationPath::DEFAULT)
            .expect("validated wallet entropy derives a default ML-DSA-65 lock")
    }

    pub fn lock_at(&self, path: DerivationPath) -> Result<SpendLock, WalletError> {
        let public_key = self.public_key_at(path)?;
        Ok(SpendLock::for_mldsa65(public_key.as_bytes()))
    }

    pub fn address(&self) -> Address {
        Address::new(self.lock())
    }

    pub fn address_at(&self, path: DerivationPath) -> Result<Address, WalletError> {
        Ok(Address::new(self.lock_at(path)?))
    }

    pub fn address_text(&self, network: AddressNetwork) -> String {
        self.address().to_text(network)
    }

    pub fn address_text_at(
        &self,
        path: DerivationPath,
        network: AddressNetwork,
    ) -> Result<String, WalletError> {
        Ok(self.address_at(path)?.to_text(network))
    }

    pub fn fingerprint(&self) -> String {
        wallet_fingerprint(&self.public_key())
    }

    pub fn recovery_phrase(&self) -> Result<Zeroizing<String>, WalletError> {
        recovery::phrase_from_entropy(&self.entropy)
    }

    pub fn public_key(&self) -> MlDsa65PublicKey {
        self.public_key_at(DerivationPath::DEFAULT)
            .expect("validated wallet entropy derives a default ML-DSA-65 public key")
    }

    pub fn public_key_at(&self, path: DerivationPath) -> Result<MlDsa65PublicKey, WalletError> {
        Ok(self.keygen_seed_at(path)?.public_key())
    }

    /// The keys of a private account on `chain_id`. They come from the same root as every other
    /// key, so the recovery phrase restores them.
    pub fn private_account_keys(
        &self,
        chain_id: Hash384,
        account: u32,
    ) -> Result<Tsp2AccountKeys, WalletError> {
        derive_tsp2_account_keys(&self.root, chain_id.as_bytes(), account)
            .map_err(|_| WalletError::Crypto)
    }

    /// Full-wallet local journal authority, isolated from every account/prover/export key.
    pub fn operations_key(
        &self,
        chain_id: Hash384,
        genesis_id: Hash384,
    ) -> Result<tenrai_auth::WalletOperationsKey, WalletError> {
        tenrai_auth::derive_wallet_operations_key(
            &self.root,
            chain_id.as_bytes(),
            genesis_id.as_bytes(),
        )
        .map_err(|_| WalletError::Crypto)
    }

    /// A retained public cache cannot authenticate the wallet's operational journal.
    pub fn coin_cache_key(
        &self,
        chain_id: Hash384,
        genesis_id: Hash384,
        account: u32,
    ) -> Result<tenrai_auth::WalletCoinCacheKey, WalletError> {
        tenrai_auth::derive_wallet_coin_cache_key(
            &self.root,
            chain_id.as_bytes(),
            genesis_id.as_bytes(),
            account,
        )
        .map_err(|_| WalletError::Crypto)
    }

    pub fn export_vault(&self, path: impl AsRef<Path>, password: &[u8]) -> Result<(), WalletError> {
        self.write_new(path.as_ref(), password)
    }

    /// Exports one derived validator key without exposing the wallet root.
    pub fn export_validator_key(
        &self,
        path: impl AsRef<Path>,
        password: &[u8],
        derivation: DerivationPath,
    ) -> Result<(), WalletError> {
        let seed = self.keygen_seed_at(derivation)?;
        write_validator_key(path, password, &seed)?;
        Ok(())
    }

    /// Exports one derived hot key used only for validator heartbeat fees.
    pub fn export_heartbeat_fee_key(
        &self,
        path: impl AsRef<Path>,
        password: &[u8],
        derivation: DerivationPath,
    ) -> Result<(), WalletError> {
        let seed = self.keygen_seed_at(derivation)?;
        write_heartbeat_fee_key(path, password, &seed)?;
        Ok(())
    }

    /// Signs with the key at `path`; spends and staking-owner operations use separate contexts.
    pub(crate) fn sign_at(
        &self,
        path: DerivationPath,
        message: &[u8],
        purpose: SigningPurpose,
    ) -> Result<(MlDsa65PublicKey, [u8; MLDSA65_SIGNATURE_BYTES]), WalletError> {
        let key = self.keygen_seed_at(path)?.expand();
        let context = match purpose {
            SigningPurpose::Spend => SPEND_CONTEXT,
            SigningPurpose::Operation => OPERATION_CONTEXT,
            SigningPurpose::Possession => POSSESSION_CONTEXT,
            SigningPurpose::Validator => VALIDATOR_HEARTBEAT_CONTEXT,
            SigningPurpose::AddressProof => ADDRESS_PROOF_CONTEXT,
            SigningPurpose::RefundWatch => crate::refund_watch::REFUND_WATCH_CONTEXT,
        };
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng.fill_bytes(&mut randomness);
        let signature = key.sign(message, context, randomness);
        randomness.zeroize();
        let signature = signature.map_err(|_| WalletError::Crypto)?;
        Ok((key.public_key().clone(), signature.to_bytes()))
    }

    /// Signs a verifier's challenge with the key behind the address at `path`.
    pub fn prove_address(
        &self,
        path: DerivationPath,
        network: AddressNetwork,
        challenge: [u8; ADDRESS_PROOF_CHALLENGE_BYTES],
        expires_at: u64,
    ) -> Result<AddressProof, WalletError> {
        let address = self.address_at(path)?;
        let message = address_proof_message(network, &address, &challenge, expires_at);
        let (public_key, signature) =
            self.sign_at(path, &message.0, SigningPurpose::AddressProof)?;
        Ok(AddressProof {
            network,
            address,
            challenge,
            expires_at,
            public_key: public_key.to_bytes(),
            signature,
        })
    }

    fn from_entropy(entropy: Zeroizing<Vec<u8>>, passphrase: &str) -> Result<Self, WalletError> {
        let root = recovery::wallet_root(&entropy, passphrase)?;
        Ok(Self { entropy, root })
    }

    fn keygen_seed_at(&self, path: DerivationPath) -> Result<MlDsa65KeygenSeed, WalletError> {
        recovery::keygen_seed_from_root(&self.root, path)
    }

    fn write_new(&self, path: &Path, password: &[u8]) -> Result<(), WalletError> {
        sealed_secret::write_new(path, password, WALLET_SEED_FORMAT, &self.entropy)?;
        Ok(())
    }
}

fn validate_new_password(password: &[u8]) -> Result<(), WalletError> {
    sealed_secret::validate_password(password).map_err(Into::into)
}

impl From<SealedSecretError> for WalletError {
    fn from(error: SealedSecretError) -> Self {
        match error {
            SealedSecretError::Exists => Self::Exists,
            SealedSecretError::Malformed => Self::Malformed,
            SealedSecretError::Unlock => Self::Unlock,
            SealedSecretError::Crypto => Self::Crypto,
            SealedSecretError::WeakPassword => Self::WeakPassword,
            SealedSecretError::Io(error) => Self::Io(error),
        }
    }
}

#[cfg(test)]
#[path = "vault/tests.rs"]
mod tests;
