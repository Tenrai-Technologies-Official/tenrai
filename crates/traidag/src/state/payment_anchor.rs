use crate::ResolvedWorkAnchor;
use tenrai_primitives::Hash384;
use thiserror::Error;

/// A resolved work anchor paired with transparent authorization-state roots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaymentAnchor {
    resolved: ResolvedWorkAnchor,
    utxo_root: Hash384,
    key_registry_root: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PaymentAnchorError {
    #[error("payment anchor UTXO root must be nonzero")]
    ZeroUtxoRoot,
    #[error("payment anchor key-registry root must be nonzero")]
    ZeroKeyRegistryRoot,
}

impl PaymentAnchor {
    pub fn new(
        resolved: ResolvedWorkAnchor,
        utxo_root: Hash384,
        key_registry_root: Hash384,
    ) -> Result<Self, PaymentAnchorError> {
        if utxo_root == Hash384::ZERO {
            return Err(PaymentAnchorError::ZeroUtxoRoot);
        }
        if key_registry_root == Hash384::ZERO {
            return Err(PaymentAnchorError::ZeroKeyRegistryRoot);
        }
        Ok(Self {
            resolved,
            utxo_root,
            key_registry_root,
        })
    }

    pub const fn resolved(self) -> ResolvedWorkAnchor {
        self.resolved
    }

    pub const fn work_ref(self) -> Hash384 {
        self.resolved.work_ref()
    }

    pub const fn utxo_root(self) -> Hash384 {
        self.utxo_root
    }

    pub const fn key_registry_root(self) -> Hash384 {
        self.key_registry_root
    }
}
