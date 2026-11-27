use tenrai_primitives::Hash384;
use tenrai_traidag::GenesisDescriptor;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreIdentity {
    chain_id: Hash384,
    genesis_hash: Hash384,
    params_hash: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum IdentityError {
    #[error("chain ID must not be zero")]
    ZeroChainId,
    #[error("genesis hash must not be zero")]
    ZeroGenesisHash,
    #[error("parameter hash must not be zero")]
    ZeroParametersHash,
}

impl StoreIdentity {
    pub fn from_genesis(genesis: GenesisDescriptor) -> Result<Self, IdentityError> {
        Self::new(
            genesis.chain_id(),
            genesis.genesis_id(),
            genesis.params_hash(),
        )
    }

    pub(crate) fn new(
        chain_id: Hash384,
        genesis_hash: Hash384,
        params_hash: Hash384,
    ) -> Result<Self, IdentityError> {
        if chain_id == Hash384::ZERO {
            return Err(IdentityError::ZeroChainId);
        }
        if genesis_hash == Hash384::ZERO {
            return Err(IdentityError::ZeroGenesisHash);
        }
        if params_hash == Hash384::ZERO {
            return Err(IdentityError::ZeroParametersHash);
        }
        Ok(Self {
            chain_id,
            genesis_hash,
            params_hash,
        })
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn genesis_hash(self) -> Hash384 {
        self.genesis_hash
    }

    pub const fn params_hash(self) -> Hash384 {
        self.params_hash
    }
}

#[cfg(test)]
#[path = "tests/identity.rs"]
mod tests;
