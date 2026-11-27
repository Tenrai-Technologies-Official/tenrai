use bip39::{Language, Mnemonic};
use tenrai_auth::{
    MlDsa65KeygenSeed, Mldsa65DerivationPath, WalletRoot, derive_mldsa65_keygen_seed,
};
use zeroize::Zeroizing;

use super::WalletError;

const HARDENED_INDEX: u32 = 1 << 31;

/// A deterministic address location inside a Tenrai seed wallet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DerivationPath {
    account: u32,
    branch: AddressBranch,
    index: u32,
}

/// Receive addresses are published; change addresses remain internal to the wallet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AddressBranch {
    Receive,
    Change,
}

impl AddressBranch {
    pub(super) const fn component(self) -> u8 {
        match self {
            Self::Receive => 0,
            Self::Change => 1,
        }
    }
}

impl DerivationPath {
    pub const DEFAULT: Self = Self {
        account: 0,
        branch: AddressBranch::Receive,
        index: 0,
    };

    pub fn new(account: u32, branch: AddressBranch, index: u32) -> Result<Self, WalletError> {
        if account >= HARDENED_INDEX || index >= HARDENED_INDEX {
            return Err(WalletError::DerivationPath);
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

    pub const fn branch(self) -> AddressBranch {
        self.branch
    }

    pub const fn index(self) -> u32 {
        self.index
    }
}

/// The sole supported recovery-phrase size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MnemonicWords {
    TwentyFour,
}

impl MnemonicWords {
    pub const fn word_count(self) -> usize {
        24
    }

    pub const fn entropy_bytes(self) -> usize {
        32
    }

    pub fn from_word_count(value: usize) -> Result<Self, WalletError> {
        if value == 24 {
            Ok(Self::TwentyFour)
        } else {
            Err(WalletError::Mnemonic)
        }
    }
}

pub(super) fn entropy_from_phrase(phrase: &str) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let words = Zeroizing::new(
        phrase
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|word| !word.is_empty())
            .map(str::to_lowercase)
            .collect::<Vec<_>>(),
    );
    let joined = Zeroizing::new(words.join(" "));
    let mnemonic =
        Mnemonic::parse_in(Language::English, joined.as_str()).map_err(|error| match error {
            bip39::Error::UnknownWord(index) => WalletError::UnknownWord(index + 1),
            bip39::Error::InvalidChecksum => WalletError::Checksum,
            _ => WalletError::Mnemonic,
        })?;
    MnemonicWords::from_word_count(mnemonic.word_count())?;
    Ok(Zeroizing::new(mnemonic.to_entropy()))
}

pub(super) fn phrase_from_entropy(entropy: &[u8]) -> Result<Zeroizing<String>, WalletError> {
    let mnemonic =
        Mnemonic::from_entropy_in(Language::English, entropy).map_err(|_| WalletError::Mnemonic)?;
    MnemonicWords::from_word_count(mnemonic.word_count())?;
    Ok(Zeroizing::new(mnemonic.to_string()))
}

pub(super) fn wallet_root(entropy: &[u8], passphrase: &str) -> Result<WalletRoot, WalletError> {
    let mnemonic =
        Mnemonic::from_entropy_in(Language::English, entropy).map_err(|_| WalletError::Mnemonic)?;
    MnemonicWords::from_word_count(mnemonic.word_count())?;
    WalletRoot::new(entropy, passphrase).map_err(|error| match error {
        tenrai_auth::Mldsa65DerivationError::PassphraseLength => WalletError::PassphraseLength,
        _ => WalletError::Crypto,
    })
}

pub(super) fn keygen_seed_from_root(
    root: &WalletRoot,
    path: DerivationPath,
) -> Result<MlDsa65KeygenSeed, WalletError> {
    let path = Mldsa65DerivationPath::new(path.account(), path.branch().component(), path.index())
        .map_err(|_| WalletError::DerivationPath)?;
    derive_mldsa65_keygen_seed(root, path).map_err(|_| WalletError::Crypto)
}

#[cfg(test)]
mod tests;
