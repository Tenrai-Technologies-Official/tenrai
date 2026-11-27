//! Canonical transparent transaction wire format.

#[cfg(test)]
#[path = "tests/adversarial.rs"]
mod adversarial_tests;
mod auth;
mod body;
#[cfg(test)]
#[path = "tests/body.rs"]
mod body_tests;
mod evidence;
mod mass;
#[cfg(test)]
#[path = "tests/native.rs"]
mod native_tests;
mod payload;
mod types;
mod wire;

pub use auth::{
    AnchorInput, AuthorizationError, Mldsa65KeyResolver, OPERATION_CONTEXT,
    OperationAuthorityTarget, OperationAuthorizationError, POSSESSION_CONTEXT, SPEND_CONTEXT,
    VALIDATOR_HEARTBEAT_CONTEXT, verify_input_authorizations,
    verify_input_authorizations_with_resolver, verify_operation_authorizations,
    verify_operation_authorizations_with_resolver, verify_spend_authorization,
};
pub use body::{
    NativeOperation, TransactionBody, TransactionType, VALIDATOR_HEARTBEAT_DOMAIN,
    operation_authority_count,
};
pub use evidence::{EQUIVOCATION_VOTE_BYTES, EquivocationEvidence, EquivocationKind};
pub use mass::{TransactionMassError, TransactionMassRules};
pub use payload::OpaquePayload;
pub use types::{
    INLINE_WITNESS_BYTES, MIN_WITNESS_BYTES, MLDSA65_SIGNATURE_BYTES, OutPoint,
    REFERENCED_WITNESS_BYTES, TransactionError, TransactionLimits, TxOutput, WITNESS_BYTES,
};
pub(crate) use wire::WitnessKey;
pub use wire::{
    HTLC_PREIMAGE_BYTES, IndexedSignature, NATIVE_LOCK_MIN_PROTOCOL_VERSION, WireTransaction,
    Witness,
};

#[cfg(test)]
#[path = "tests/size.rs"]
mod size_tests;
