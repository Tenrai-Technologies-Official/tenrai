use crate::PaymentAnchor;
use tenrai_primitives::Hash384;
use thiserror::Error;

/// The finalized roots used to authorize a native stake operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakeAnchor {
    payment: PaymentAnchor,
    validator_registry_root: Hash384,
    stake_state_root: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StakeAnchorError {
    #[error("stake anchor validator registry root must be nonzero")]
    ZeroValidatorRegistryRoot,
    #[error("stake anchor stake-state root must be nonzero")]
    ZeroStakeStateRoot,
}

impl StakeAnchor {
    pub fn new(
        payment: PaymentAnchor,
        validator_registry_root: Hash384,
        stake_state_root: Hash384,
    ) -> Result<Self, StakeAnchorError> {
        if validator_registry_root == Hash384::ZERO {
            return Err(StakeAnchorError::ZeroValidatorRegistryRoot);
        }
        if stake_state_root == Hash384::ZERO {
            return Err(StakeAnchorError::ZeroStakeStateRoot);
        }
        Ok(Self {
            payment,
            validator_registry_root,
            stake_state_root,
        })
    }

    pub const fn payment(self) -> PaymentAnchor {
        self.payment
    }

    pub const fn validator_registry_root(self) -> Hash384 {
        self.validator_registry_root
    }

    pub const fn stake_state_root(self) -> Hash384 {
        self.stake_state_root
    }
}
