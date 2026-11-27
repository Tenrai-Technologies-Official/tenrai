//! ML-DSA authorization checks for transparent transactions.

use super::{NativeOperation, TransactionError, WireTransaction, Witness};
use tenrai_auth::{MlDsa65PublicKey, MlDsa65Signature, VerificationError};
use tenrai_primitives::{AuthProfile, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, ThresholdDescriptor};
use thiserror::Error;

pub const SPEND_CONTEXT: &[u8] = b"TRAI/UTXO/SPEND/1";
pub const OPERATION_CONTEXT: &[u8] = b"TRAI/POS/OPERATION/1";
pub const POSSESSION_CONTEXT: &[u8] = b"TRAI/POS/POSSESSION/1";
pub const VALIDATOR_HEARTBEAT_CONTEXT: &[u8] = b"TRAI/POS/HEARTBEAT/1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnchorInput {
    pub amount: u128,
    pub lock: SpendLock,
}

/// The anchored owner record required by a native operation.
#[expect(
    clippy::large_enum_variant,
    reason = "checked once per operation and never stored; the admission code relies on Copy"
)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationAuthorityTarget {
    Registry(SpendLock),
    Position(SpendLock),
    ValidatorConsensus([u8; MLDSA65_PUBLIC_KEY_BYTES]),
}

/// Resolves a public key committed by an anchored spend lock.
pub trait Mldsa65KeyResolver {
    fn resolve_mldsa65_public_key(&self, lock: SpendLock)
    -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]>;
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthorizationError {
    #[error("anchor input count does not match the transaction")]
    InputCount,
    #[error("referenced ML-DSA witness requires a key resolver")]
    ReferencedKeyResolverRequired,
    #[error("referenced ML-DSA witness key is unavailable")]
    ReferencedKeyUnavailable,
    #[error("witness does not match the anchor lock")]
    LockMismatch,
    #[error("ML-DSA signature verification failed")]
    Signature,
    #[error("native lock condition is not satisfied by the signed transaction interval")]
    NativeCondition,
    #[error("native locks require the signed transaction validity interval")]
    NativeContextRequired,
    #[error(transparent)]
    Transaction(#[from] TransactionError),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OperationAuthorizationError {
    #[error("transaction does not carry a native operation")]
    NotNativeOperation,
    #[error("native operation is missing its anchored owner record")]
    MissingAuthorityTarget,
    #[error("native operation received an incompatible owner record")]
    UnexpectedAuthorityTarget,
    #[error("native operation witness count is inconsistent")]
    WitnessCount,
    #[error("referenced ML-DSA witness requires a key resolver")]
    ReferencedKeyResolverRequired,
    #[error("referenced ML-DSA witness key is unavailable")]
    ReferencedKeyUnavailable,
    #[error("operation owner witness does not match the committed lock")]
    LockMismatch,
    #[error("operation ML-DSA signature verification failed")]
    Signature,
    #[error(transparent)]
    Transaction(#[from] TransactionError),
}

pub fn verify_input_authorizations(
    transaction: &WireTransaction,
    anchor_inputs: &[AnchorInput],
) -> Result<(), AuthorizationError> {
    verify_input_authorizations_inner(transaction, anchor_inputs, None)
}

pub fn verify_input_authorizations_with_resolver(
    transaction: &WireTransaction,
    anchor_inputs: &[AnchorInput],
    resolver: &dyn Mldsa65KeyResolver,
) -> Result<(), AuthorizationError> {
    verify_input_authorizations_inner(transaction, anchor_inputs, Some(resolver))
}

fn verify_input_authorizations_inner(
    transaction: &WireTransaction,
    anchor_inputs: &[AnchorInput],
    resolver: Option<&dyn Mldsa65KeyResolver>,
) -> Result<(), AuthorizationError> {
    if transaction.body().inputs().len() != anchor_inputs.len() {
        return Err(AuthorizationError::InputCount);
    }

    for (index, (witness, anchor_input)) in transaction
        .witnesses()
        .iter()
        .zip(anchor_inputs)
        .take(transaction.body().inputs().len())
        .enumerate()
    {
        let message = transaction.body().spend_message(
            u32::try_from(index).map_err(|_| TransactionError::InvalidInputIndex)?,
            anchor_input.amount,
            anchor_input.lock,
        )?;
        if anchor_input.lock.auth_profile() == AuthProfile::NativeV1 {
            if transaction.body().protocol_version() < super::NATIVE_LOCK_MIN_PROTOCOL_VERSION {
                return Err(TransactionError::NativeLocksUnavailable.into());
            }
            verify_native_input(
                witness,
                anchor_input.lock,
                message,
                transaction.body().valid_from_height(),
                transaction.body().valid_until_height(),
            )?;
        } else {
            verify_spend_authorization(
                witness,
                anchor_input.lock,
                message,
                SPEND_CONTEXT,
                resolver,
            )?;
        }
    }
    Ok(())
}

/// Verifies one spend-lock witness for a caller-supplied, domain-separated message.
pub fn verify_spend_authorization(
    witness: &Witness,
    lock: SpendLock,
    message: tenrai_primitives::Hash384,
    context: &[u8],
    resolver: Option<&dyn Mldsa65KeyResolver>,
) -> Result<(), AuthorizationError> {
    witness.validate()?;
    match lock.auth_profile() {
        AuthProfile::MlDsa65 => verify_direct_spend(witness, lock, message, context, resolver),
        AuthProfile::ThresholdMlDsa65 => {
            verify_threshold_spend(witness, lock, message, context, resolver)
        }
        AuthProfile::NativeV1 => Err(AuthorizationError::NativeContextRequired),
    }
}

fn verify_native_input(
    witness: &Witness,
    lock: SpendLock,
    message: tenrai_primitives::Hash384,
    valid_from: u64,
    valid_until: u64,
) -> Result<(), AuthorizationError> {
    witness.validate()?;
    let Witness::Native {
        descriptor,
        branch,
        preimage,
        public_key,
        signature,
    } = witness
    else {
        return Err(AuthorizationError::LockMismatch);
    };
    if descriptor.lock() != lock {
        return Err(AuthorizationError::LockMismatch);
    }
    let recipient = descriptor
        .authorization_lock(*branch, preimage, valid_from, valid_until)
        .map_err(|_| AuthorizationError::NativeCondition)?;
    if SpendLock::for_mldsa65(public_key) != recipient {
        return Err(AuthorizationError::LockMismatch);
    }
    MlDsa65PublicKey::from_bytes(**public_key)
        .verify(
            message.as_bytes(),
            SPEND_CONTEXT,
            &MlDsa65Signature::from_bytes(*signature),
        )
        .map_err(map_verification_error)
}

/// Verifies native-operation witnesses against `target` from anchored state.
pub fn verify_operation_authorizations(
    transaction: &WireTransaction,
    target: Option<OperationAuthorityTarget>,
) -> Result<(), OperationAuthorizationError> {
    verify_operation_authorizations_inner(transaction, target, None)
}

pub fn verify_operation_authorizations_with_resolver(
    transaction: &WireTransaction,
    target: Option<OperationAuthorityTarget>,
    resolver: &dyn Mldsa65KeyResolver,
) -> Result<(), OperationAuthorizationError> {
    verify_operation_authorizations_inner(transaction, target, Some(resolver))
}

fn verify_operation_authorizations_inner(
    transaction: &WireTransaction,
    target: Option<OperationAuthorityTarget>,
    resolver: Option<&dyn Mldsa65KeyResolver>,
) -> Result<(), OperationAuthorizationError> {
    let body = transaction.body();
    let operation = body
        .operation()
        .ok_or(OperationAuthorizationError::NotNativeOperation)?;
    let input_count = body.inputs().len();
    let witnesses = transaction.witnesses();

    let required = operation_authorities(operation, target)?;
    let mut offset = input_count;
    if let Some((role, lock)) = required.owner {
        let witness = witnesses
            .get(offset)
            .ok_or(OperationAuthorizationError::WitnessCount)?;
        verify_lock_signature(
            witness,
            lock,
            body.operation_authorization_message(role),
            OPERATION_CONTEXT,
            resolver,
        )?;
        offset = offset
            .checked_add(1)
            .ok_or(OperationAuthorizationError::WitnessCount)?;
    }
    if let Some(public_key) = required.possession_key {
        let witness = witnesses
            .get(offset)
            .ok_or(OperationAuthorizationError::WitnessCount)?;
        let witness_key =
            resolve_witness_key(witness, SpendLock::for_mldsa65(&public_key), resolver)
                .map_err(map_operation_key_resolution_error)?;
        if witness_key != public_key {
            return Err(OperationAuthorizationError::LockMismatch);
        }
        let signature = witness
            .direct_signature()
            .ok_or(OperationAuthorizationError::LockMismatch)?;
        verify_signature(
            witness_key,
            signature,
            body.proof_of_possession_message(),
            POSSESSION_CONTEXT,
        )?;
        offset = offset
            .checked_add(1)
            .ok_or(OperationAuthorizationError::WitnessCount)?;
    }
    if let Some(public_key) = required.validator_key {
        let witness = witnesses
            .get(offset)
            .ok_or(OperationAuthorizationError::WitnessCount)?;
        let witness_key =
            resolve_witness_key(witness, SpendLock::for_mldsa65(&public_key), resolver)
                .map_err(map_operation_key_resolution_error)?;
        if witness_key != public_key {
            return Err(OperationAuthorizationError::LockMismatch);
        }
        let signature = witness
            .direct_signature()
            .ok_or(OperationAuthorizationError::LockMismatch)?;
        verify_signature(
            witness_key,
            signature,
            body.validator_heartbeat_message(),
            VALIDATOR_HEARTBEAT_CONTEXT,
        )?;
        offset = offset
            .checked_add(1)
            .ok_or(OperationAuthorizationError::WitnessCount)?;
    }
    if offset != witnesses.len() {
        return Err(OperationAuthorizationError::WitnessCount);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct RequiredOperationAuthorities {
    owner: Option<(u8, SpendLock)>,
    possession_key: Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
    validator_key: Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
}

fn operation_authorities(
    operation: &NativeOperation,
    target: Option<OperationAuthorityTarget>,
) -> Result<RequiredOperationAuthorities, OperationAuthorizationError> {
    match operation {
        NativeOperation::Register {
            consensus_public_key,
            owner_lock,
            ..
        } => require_embedded_owner(target, 0, *owner_lock, Some(*consensus_public_key)),
        NativeOperation::Bond { owner_lock, .. } => {
            require_embedded_owner(target, 1, *owner_lock, None)
        }
        NativeOperation::Exit { .. }
        | NativeOperation::Rotate { .. }
        | NativeOperation::Commission { .. }
        | NativeOperation::Endpoint { .. } => {
            require_target(target, 0, AuthorityKind::Registry, operation)
        }
        NativeOperation::Unbond { .. }
        | NativeOperation::Withdraw { .. }
        | NativeOperation::RewardLock { .. } => {
            require_target(target, 1, AuthorityKind::Position, operation)
        }
        NativeOperation::Heartbeat { .. } => require_validator_consensus(target),
        // The input witnesses authorize an ENTER; no operation authority signs it.
        NativeOperation::Evidence { .. }
        | NativeOperation::PrivateEnter { .. }
        | NativeOperation::PrivateRegister { .. } => {
            if target.is_some() {
                return Err(OperationAuthorizationError::UnexpectedAuthorityTarget);
            }
            Ok(RequiredOperationAuthorities {
                owner: None,
                possession_key: None,
                validator_key: None,
            })
        }
    }
}

fn require_embedded_owner(
    target: Option<OperationAuthorityTarget>,
    role: u8,
    owner_lock: SpendLock,
    possession_key: Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
) -> Result<RequiredOperationAuthorities, OperationAuthorizationError> {
    if target.is_some() {
        return Err(OperationAuthorizationError::UnexpectedAuthorityTarget);
    }
    Ok(RequiredOperationAuthorities {
        owner: Some((role, owner_lock)),
        possession_key,
        validator_key: None,
    })
}

enum AuthorityKind {
    Registry,
    Position,
}

fn require_target(
    target: Option<OperationAuthorityTarget>,
    role: u8,
    kind: AuthorityKind,
    operation: &NativeOperation,
) -> Result<RequiredOperationAuthorities, OperationAuthorizationError> {
    let lock = match (kind, target) {
        (AuthorityKind::Registry, Some(OperationAuthorityTarget::Registry(lock)))
        | (AuthorityKind::Position, Some(OperationAuthorityTarget::Position(lock))) => lock,
        (_, Some(_)) => return Err(OperationAuthorizationError::UnexpectedAuthorityTarget),
        (_, None) => return Err(OperationAuthorizationError::MissingAuthorityTarget),
    };
    let possession_key = operation.possession_public_key().copied();
    Ok(RequiredOperationAuthorities {
        owner: Some((role, lock)),
        possession_key,
        validator_key: None,
    })
}

fn require_validator_consensus(
    target: Option<OperationAuthorityTarget>,
) -> Result<RequiredOperationAuthorities, OperationAuthorizationError> {
    let public_key = match target {
        Some(OperationAuthorityTarget::ValidatorConsensus(public_key)) => public_key,
        Some(_) => return Err(OperationAuthorizationError::UnexpectedAuthorityTarget),
        None => return Err(OperationAuthorizationError::MissingAuthorityTarget),
    };
    Ok(RequiredOperationAuthorities {
        owner: None,
        possession_key: None,
        validator_key: Some(public_key),
    })
}

fn verify_lock_signature(
    witness: &Witness,
    lock: SpendLock,
    message: tenrai_primitives::Hash384,
    context: &[u8],
    resolver: Option<&dyn Mldsa65KeyResolver>,
) -> Result<(), OperationAuthorizationError> {
    if lock.auth_profile() != AuthProfile::MlDsa65 {
        return Err(OperationAuthorizationError::LockMismatch);
    }
    let public_key =
        resolve_witness_key(witness, lock, resolver).map_err(map_operation_key_resolution_error)?;
    if SpendLock::for_mldsa65(&public_key) != lock {
        return Err(OperationAuthorizationError::LockMismatch);
    }
    let signature = witness
        .direct_signature()
        .ok_or(OperationAuthorizationError::LockMismatch)?;
    verify_signature(public_key, signature, message, context)
}

fn verify_direct_spend(
    witness: &Witness,
    lock: SpendLock,
    message: tenrai_primitives::Hash384,
    context: &[u8],
    resolver: Option<&dyn Mldsa65KeyResolver>,
) -> Result<(), AuthorizationError> {
    let public_key =
        resolve_witness_key(witness, lock, resolver).map_err(map_input_key_resolution_error)?;
    if SpendLock::for_mldsa65(&public_key) != lock {
        return Err(AuthorizationError::LockMismatch);
    }
    let signature = witness
        .direct_signature()
        .ok_or(AuthorizationError::LockMismatch)?;
    MlDsa65PublicKey::from_bytes(public_key)
        .verify(
            message.as_bytes(),
            context,
            &MlDsa65Signature::from_bytes(*signature),
        )
        .map_err(map_verification_error)
}

fn verify_threshold_spend(
    witness: &Witness,
    lock: SpendLock,
    message: tenrai_primitives::Hash384,
    context: &[u8],
    resolver: Option<&dyn Mldsa65KeyResolver>,
) -> Result<(), AuthorizationError> {
    match witness {
        Witness::ThresholdInline {
            descriptor,
            signatures,
        } => {
            if SpendLock::for_threshold_mldsa65(descriptor) != lock {
                return Err(AuthorizationError::LockMismatch);
            }
            verify_threshold_signatures(descriptor.members(), signatures, message, context)
        }
        Witness::ThresholdReferenced {
            policy,
            member_locks,
            signatures,
        } => {
            let resolver = resolver.ok_or(AuthorizationError::ReferencedKeyResolverRequired)?;
            let mut members = Vec::with_capacity(member_locks.len());
            for member_lock in member_locks {
                let public_key = resolver
                    .resolve_mldsa65_public_key(*member_lock)
                    .ok_or(AuthorizationError::ReferencedKeyUnavailable)?;
                if SpendLock::for_mldsa65(&public_key) != *member_lock {
                    return Err(AuthorizationError::LockMismatch);
                }
                members.push(public_key);
            }
            let descriptor = ThresholdDescriptor::from_canonical_members(*policy, members)
                .map_err(|_| AuthorizationError::LockMismatch)?;
            if SpendLock::for_threshold_mldsa65(&descriptor) != lock {
                return Err(AuthorizationError::LockMismatch);
            }
            verify_threshold_signatures(descriptor.members(), signatures, message, context)
        }
        Witness::Direct { .. } | Witness::Native { .. } => Err(AuthorizationError::LockMismatch),
    }
}

fn verify_threshold_signatures(
    members: &[[u8; MLDSA65_PUBLIC_KEY_BYTES]],
    signatures: &[super::IndexedSignature],
    message: tenrai_primitives::Hash384,
    context: &[u8],
) -> Result<(), AuthorizationError> {
    for signature in signatures {
        let public_key = members
            .get(usize::from(signature.member_index()))
            .ok_or(AuthorizationError::LockMismatch)?;
        MlDsa65PublicKey::from_bytes(*public_key)
            .verify(
                message.as_bytes(),
                context,
                &MlDsa65Signature::from_bytes(*signature.signature()),
            )
            .map_err(map_verification_error)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ReferencedKeyResolutionError {
    ResolverRequired,
    KeyUnavailable,
    WrongWitness,
}

fn resolve_witness_key(
    witness: &Witness,
    lock: SpendLock,
    resolver: Option<&dyn Mldsa65KeyResolver>,
) -> Result<[u8; MLDSA65_PUBLIC_KEY_BYTES], ReferencedKeyResolutionError> {
    match witness {
        Witness::Direct {
            key: super::WitnessKey::Inline(public_key),
            ..
        } => Ok(**public_key),
        Witness::Direct {
            key: super::WitnessKey::Referenced,
            ..
        } => resolver
            .ok_or(ReferencedKeyResolutionError::ResolverRequired)?
            .resolve_mldsa65_public_key(lock)
            .ok_or(ReferencedKeyResolutionError::KeyUnavailable),
        Witness::ThresholdInline { .. }
        | Witness::ThresholdReferenced { .. }
        | Witness::Native { .. } => Err(ReferencedKeyResolutionError::WrongWitness),
    }
}

fn map_input_key_resolution_error(error: ReferencedKeyResolutionError) -> AuthorizationError {
    match error {
        ReferencedKeyResolutionError::ResolverRequired => {
            AuthorizationError::ReferencedKeyResolverRequired
        }
        ReferencedKeyResolutionError::KeyUnavailable => {
            AuthorizationError::ReferencedKeyUnavailable
        }
        ReferencedKeyResolutionError::WrongWitness => AuthorizationError::LockMismatch,
    }
}

fn map_operation_key_resolution_error(
    error: ReferencedKeyResolutionError,
) -> OperationAuthorizationError {
    match error {
        ReferencedKeyResolutionError::ResolverRequired => {
            OperationAuthorizationError::ReferencedKeyResolverRequired
        }
        ReferencedKeyResolutionError::KeyUnavailable => {
            OperationAuthorizationError::ReferencedKeyUnavailable
        }
        ReferencedKeyResolutionError::WrongWitness => OperationAuthorizationError::LockMismatch,
    }
}

fn verify_signature(
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    signature: &[u8; super::MLDSA65_SIGNATURE_BYTES],
    message: tenrai_primitives::Hash384,
    context: &[u8],
) -> Result<(), OperationAuthorizationError> {
    MlDsa65PublicKey::from_bytes(public_key)
        .verify(
            message.as_bytes(),
            context,
            &MlDsa65Signature::from_bytes(*signature),
        )
        .map_err(|_| OperationAuthorizationError::Signature)
}

fn map_verification_error(_: VerificationError) -> AuthorizationError {
    AuthorizationError::Signature
}

#[cfg(test)]
#[path = "tests/auth.rs"]
mod tests;
