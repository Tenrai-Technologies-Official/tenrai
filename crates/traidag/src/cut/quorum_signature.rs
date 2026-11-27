use super::ActiveCommittee;
use tenrai_auth::{ML_DSA65_SIGNATURE_BYTES, MlDsa65PublicKey, MlDsa65Signature};
use tenrai_primitives::Hash384;

pub(crate) trait WeightedSignature {
    fn signer_index(&self) -> u32;
    fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WeightedSignatureError {
    ValidatorSetMismatch,
    SignerOrder,
    TooManySigners,
    UnknownSigner,
    Signature,
    Arithmetic,
    InsufficientWeight,
}

pub(crate) fn validate_weighted_signature_order<S: WeightedSignature>(
    signatures: &[S],
) -> Result<(), WeightedSignatureError> {
    if signatures
        .windows(2)
        .any(|pair| pair[0].signer_index() >= pair[1].signer_index())
    {
        return Err(WeightedSignatureError::SignerOrder);
    }
    Ok(())
}

pub(crate) fn verify_weighted_mldsa_signatures<S: WeightedSignature>(
    committee: &ActiveCommittee,
    validator_set_id: Hash384,
    signable: Hash384,
    signing_context: &[u8],
    signatures: &[S],
) -> Result<(), WeightedSignatureError> {
    let signed_weight = validate_signature_signers(committee, validator_set_id, signatures)?;
    if signed_weight < committee.quorum_weight() {
        return Err(WeightedSignatureError::InsufficientWeight);
    }
    verify_mldsa_signatures(
        committee,
        validator_set_id,
        signable,
        signing_context,
        signatures,
    )
}

/// Verifies canonical member signatures for a proof with no quorum requirement.
pub(crate) fn verify_member_mldsa_signatures<S: WeightedSignature>(
    committee: &ActiveCommittee,
    validator_set_id: Hash384,
    signable: Hash384,
    signing_context: &[u8],
    signatures: &[S],
) -> Result<u128, WeightedSignatureError> {
    let signed_weight = validate_signature_signers(committee, validator_set_id, signatures)?;
    verify_mldsa_signatures(
        committee,
        validator_set_id,
        signable,
        signing_context,
        signatures,
    )?;
    Ok(signed_weight)
}

fn validate_signature_signers<S: WeightedSignature>(
    committee: &ActiveCommittee,
    validator_set_id: Hash384,
    signatures: &[S],
) -> Result<u128, WeightedSignatureError> {
    if validator_set_id != committee.validator_set_id() {
        return Err(WeightedSignatureError::ValidatorSetMismatch);
    }
    if signatures.len() > committee.active().len() {
        return Err(WeightedSignatureError::TooManySigners);
    }
    validate_weighted_signature_order(signatures)?;

    signatures.iter().try_fold(0_u128, |signed_weight, signed| {
        let weight = committee
            .validator(signed.signer_index())
            .ok_or(WeightedSignatureError::UnknownSigner)?
            .weight;
        signed_weight
            .checked_add(weight)
            .ok_or(WeightedSignatureError::Arithmetic)
    })
}

fn verify_mldsa_signatures<S: WeightedSignature>(
    committee: &ActiveCommittee,
    validator_set_id: Hash384,
    signable: Hash384,
    signing_context: &[u8],
    signatures: &[S],
) -> Result<(), WeightedSignatureError> {
    for signed in signatures {
        verify_mldsa_signature(
            committee,
            validator_set_id,
            signed.signer_index(),
            signable,
            signing_context,
            signed.signature(),
        )?;
    }
    Ok(())
}

pub(crate) fn verify_mldsa_signature(
    committee: &ActiveCommittee,
    validator_set_id: Hash384,
    signer_index: u32,
    signable: Hash384,
    signing_context: &[u8],
    signature: &[u8; ML_DSA65_SIGNATURE_BYTES],
) -> Result<(), WeightedSignatureError> {
    if validator_set_id != committee.validator_set_id() {
        return Err(WeightedSignatureError::ValidatorSetMismatch);
    }
    let validator = committee
        .validator(signer_index)
        .ok_or(WeightedSignatureError::UnknownSigner)?;
    let key = MlDsa65PublicKey::from_bytes(validator.consensus_public_key);
    let signature = MlDsa65Signature::from_bytes(*signature);
    key.verify(signable.as_bytes(), signing_context, &signature)
        .map_err(|_| WeightedSignatureError::Signature)
}
