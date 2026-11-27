#![forbid(unsafe_code)]

mod codec;
mod transaction;
mod validator_endpoint;

pub use codec::{CanonicalDecodeError, Decoder, Encoder};
pub use transaction::{
    AnchorInput, AuthorizationError, EQUIVOCATION_VOTE_BYTES, EquivocationEvidence,
    EquivocationKind, HTLC_PREIMAGE_BYTES, INLINE_WITNESS_BYTES, IndexedSignature,
    MIN_WITNESS_BYTES, MLDSA65_SIGNATURE_BYTES, Mldsa65KeyResolver,
    NATIVE_LOCK_MIN_PROTOCOL_VERSION, NativeOperation, OPERATION_CONTEXT, OpaquePayload,
    OperationAuthorityTarget, OperationAuthorizationError, OutPoint, POSSESSION_CONTEXT,
    REFERENCED_WITNESS_BYTES, SPEND_CONTEXT, TransactionBody, TransactionError, TransactionLimits,
    TransactionMassError, TransactionMassRules, TransactionType, TxOutput,
    VALIDATOR_HEARTBEAT_CONTEXT, VALIDATOR_HEARTBEAT_DOMAIN, WITNESS_BYTES, WireTransaction,
    Witness, operation_authority_count, verify_input_authorizations,
    verify_input_authorizations_with_resolver, verify_operation_authorizations,
    verify_operation_authorizations_with_resolver, verify_spend_authorization,
};
pub use validator_endpoint::{
    MAX_VALIDATOR_OVERLAY_DNS_BYTES, MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES,
    MAX_VALIDATOR_OVERLAY_NODE_AUTH_IDENTITY_BYTES, MAX_VALIDATOR_OVERLAY_PEER_ID_BYTES,
    MAX_VALIDATOR_OVERLAY_ROUTES, ValidatorOverlayEndpoint, ValidatorOverlayEndpointError,
    ValidatorOverlayHost, ValidatorOverlayRoute, ValidatorOverlayTransport,
};

#[cfg(test)]
#[path = "tests/validator_endpoint.rs"]
mod validator_endpoint_tests;
