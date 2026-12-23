#![forbid(unsafe_code)]

//! Canonical offline packages for transparent threshold payments.

use std::collections::BTreeMap;
use tenrai_auth::{MlDsa65PublicKey, MlDsa65Signature};
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_BYTES, SpendLock, ThresholdDescriptor,
    ThresholdPolicy, sha384_domain_hash,
};
use tenrai_wire::{
    AnchorInput, Decoder, Encoder, IndexedSignature, MLDSA65_SIGNATURE_BYTES, Mldsa65KeyResolver,
    SPEND_CONTEXT, TransactionBody, TransactionError, TransactionLimits, TransactionType,
    WireTransaction, Witness, verify_input_authorizations,
    verify_input_authorizations_with_resolver,
};
use thiserror::Error;

const DESCRIPTOR_MAGIC: &[u8; 8] = b"TRMSIGD1";
const PACKAGE_MAGIC: &[u8; 8] = b"TRMSIGP2";
const PACKAGE_DIGEST_DOMAIN: &[u8] = b"TRAI_MULTISIG_PACKAGE_V2";
const DESCRIPTOR_FORMAT: u16 = 1;
#[cfg(test)]
const PACKAGE_MAGIC_V1: &[u8; 8] = b"TRMSIGP1";
#[cfg(test)]
const PACKAGE_FORMAT_V1: u16 = 1;
const PACKAGE_FORMAT_V2: u16 = 2;
const INLINE_WITNESS_PROFILE: u8 = 1;
const REFERENCED_WITNESS_PROFILE: u8 = 2;
pub const MAX_MULTISIG_DESCRIPTOR_BYTES: usize = 16 * 1024;
pub const MAX_MULTISIG_PACKAGE_BYTES: usize = 256 * 1024;
const MAX_OFFLINE_PACKAGE_INPUTS: u32 = 16;
const MAX_OFFLINE_SIGNATURE_CHECKS: u32 = 48;

#[derive(Debug, Error)]
pub enum MultisigError {
    #[error("the threshold descriptor is malformed")]
    Descriptor,
    #[error("the multisig package is malformed")]
    Package,
    #[error("the package only supports transparent payment transactions")]
    UnsupportedTransaction,
    #[error("the package contains an invalid multisig input")]
    InvalidInput,
    #[error("the signing key is not a member of this descriptor")]
    NotMember,
    #[error("this member has already signed input {input}")]
    DuplicateSignature { input: u32 },
    #[error("a partial signature is invalid")]
    InvalidSignature,
    #[error("referenced multisig witnesses require an explicit local key resolver")]
    ReferencedResolverRequired,
    #[error("the packages do not describe the same transaction")]
    DifferentPackage,
    #[error("the package is incomplete: {missing} signature(s) are still required")]
    Incomplete { missing: usize },
    #[error("the package values are not balanced")]
    ValueBalance,
    #[error("the package arithmetic overflowed")]
    Arithmetic,
    #[error(transparent)]
    Transaction(#[from] TransactionError),
}

/// The threshold witness representation bound to a package template.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MultisigWitnessProfile {
    Inline,
    Referenced { member_locks: Vec<SpendLock> },
}

impl MultisigWitnessProfile {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Inline => "threshold-ml-dsa-65-inline",
            Self::Referenced { .. } => "threshold-ml-dsa-65-referenced",
        }
    }

    /// Returns the canonical referenced profile for `descriptor`.
    pub fn referenced(descriptor: &ThresholdDescriptor) -> Self {
        Self::Referenced {
            member_locks: descriptor
                .members()
                .iter()
                .map(SpendLock::for_mldsa65)
                .collect(),
        }
    }

    pub fn member_locks(&self) -> Option<&[SpendLock]> {
        match self {
            Self::Inline => None,
            Self::Referenced { member_locks } => Some(member_locks),
        }
    }
}

/// A package prepared for offline threshold members. It carries no private key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MultisigPackage {
    descriptor: ThresholdDescriptor,
    witness_profile: MultisigWitnessProfile,
    body: TransactionBody,
    input_amounts: Vec<u128>,
    signatures: Vec<PackageSignature>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PackageSignature {
    input_index: u32,
    member_index: u8,
    signature: [u8; MLDSA65_SIGNATURE_BYTES],
}

impl MultisigPackage {
    pub fn new(
        descriptor: ThresholdDescriptor,
        body: TransactionBody,
        input_amounts: Vec<u128>,
    ) -> Result<Self, MultisigError> {
        Self::new_with_profile(
            descriptor,
            MultisigWitnessProfile::Inline,
            body,
            input_amounts,
        )
    }

    /// Creates a package with a fixed witness representation.
    pub fn new_with_profile(
        descriptor: ThresholdDescriptor,
        witness_profile: MultisigWitnessProfile,
        body: TransactionBody,
        input_amounts: Vec<u128>,
    ) -> Result<Self, MultisigError> {
        let package = Self {
            descriptor,
            witness_profile,
            body,
            input_amounts,
            signatures: Vec::new(),
        };
        package.validate()?;
        Ok(package)
    }

    pub fn descriptor(&self) -> &ThresholdDescriptor {
        &self.descriptor
    }

    /// Returns the representation that every completed input witness will use.
    pub fn witness_profile(&self) -> &MultisigWitnessProfile {
        &self.witness_profile
    }

    pub const fn body(&self) -> &TransactionBody {
        &self.body
    }

    pub fn input_amounts(&self) -> &[u128] {
        &self.input_amounts
    }

    pub fn input_count(&self) -> usize {
        self.input_amounts.len()
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    pub fn signature_indices(&self) -> impl ExactSizeIterator<Item = (u32, u8)> + '_ {
        self.signatures
            .iter()
            .map(|signature| (signature.input_index, signature.member_index))
    }

    pub fn required_signature_count(&self) -> usize {
        self.input_amounts
            .len()
            .saturating_mul(usize::from(self.descriptor.policy().threshold()))
    }

    pub fn missing_signature_count(&self) -> usize {
        let threshold = usize::from(self.descriptor.policy().threshold());
        (0..self.input_count())
            .map(|input_index| {
                let signatures = self
                    .signatures
                    .iter()
                    .filter(|signature| {
                        usize::try_from(signature.input_index).ok() == Some(input_index)
                    })
                    .count();
                threshold.saturating_sub(signatures)
            })
            .sum()
    }

    pub fn is_complete(&self) -> bool {
        self.missing_signature_count() == 0
    }

    pub fn fee(&self) -> Result<u128, MultisigError> {
        let inputs = self
            .input_amounts
            .iter()
            .try_fold(0_u128, |total, amount| checked_add(total, *amount))?;
        let outputs = self
            .body
            .outputs()
            .iter()
            .try_fold(0_u128, |total, output| checked_add(total, output.amount))?;
        inputs
            .checked_sub(outputs)
            .ok_or(MultisigError::ValueBalance)
    }

    pub fn template_digest(&self) -> Hash384 {
        sha384_domain_hash(PACKAGE_DIGEST_DOMAIN, &[&self.template_bytes()])
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, MultisigError> {
        self.validate()?;
        let mut encoder = Encoder::default();
        encoder.bytes(PACKAGE_MAGIC);
        encoder.u16(PACKAGE_FORMAT_V2);
        encode_descriptor(&mut encoder, &self.descriptor);
        encode_witness_profile(&mut encoder, &self.witness_profile);
        self.body.encode(&mut encoder);
        encoder.u32(u32::try_from(self.input_amounts.len()).map_err(|_| MultisigError::Package)?);
        for amount in &self.input_amounts {
            encoder.u128(*amount);
        }
        encoder.u32(u32::try_from(self.signatures.len()).map_err(|_| MultisigError::Package)?);
        for signature in &self.signatures {
            encoder.u32(signature.input_index);
            encoder.u8(signature.member_index);
            encoder.bytes(&signature.signature);
        }
        let bytes = encoder.finish();
        if bytes.len() > MAX_MULTISIG_PACKAGE_BYTES {
            return Err(MultisigError::Package);
        }
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8], limits: TransactionLimits) -> Result<Self, MultisigError> {
        Self::decode(bytes, limits)
    }

    /// Decodes a package for a disconnected signer under fixed offline bounds.
    pub fn from_bytes_offline(bytes: &[u8]) -> Result<Self, MultisigError> {
        Self::decode(bytes, offline_limits())
    }

    pub fn member_index(
        &self,
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    ) -> Result<u8, MultisigError> {
        self.validate()?;
        self.descriptor
            .members()
            .binary_search(&public_key)
            .map_err(|_| MultisigError::NotMember)
            .and_then(|index| u8::try_from(index).map_err(|_| MultisigError::Package))
    }

    /// Returns the exact spend messages a descriptor member must sign, in input order.
    pub fn member_signing_messages(
        &self,
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    ) -> Result<Vec<Hash384>, MultisigError> {
        self.member_index(public_key)?;
        let lock = SpendLock::for_threshold_mldsa65(&self.descriptor);
        self.input_amounts
            .iter()
            .enumerate()
            .map(|(input_index, amount)| {
                let input_index = u32::try_from(input_index).map_err(|_| MultisigError::Package)?;
                self.body
                    .spend_message(input_index, *amount, lock)
                    .map_err(Into::into)
            })
            .collect()
    }

    /// Adds one member's complete per-input signature set after verifying every signature.
    pub fn add_member_signatures(
        mut self,
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        signatures: Vec<[u8; MLDSA65_SIGNATURE_BYTES]>,
    ) -> Result<Self, MultisigError> {
        let member_index = self.member_index(public_key)?;
        if signatures.len() != self.input_count() {
            return Err(MultisigError::Package);
        }
        let mut additions = Vec::with_capacity(self.input_count());
        for (input_index, signature) in signatures.into_iter().enumerate() {
            let input_index = u32::try_from(input_index).map_err(|_| MultisigError::Package)?;
            if self.signatures.iter().any(|existing| {
                existing.input_index == input_index && existing.member_index == member_index
            }) {
                return Err(MultisigError::DuplicateSignature { input: input_index });
            }
            let signature = PackageSignature {
                input_index,
                member_index,
                signature,
            };
            self.verify_signature(&signature)?;
            additions.push(signature);
        }
        self.signatures.extend(additions);
        self.signatures.sort_by_key(signature_key);
        self.validate()?;
        Ok(self)
    }

    pub fn combine(packages: Vec<Self>) -> Result<Self, MultisigError> {
        let mut packages = packages.into_iter();
        let mut combined = packages.next().ok_or(MultisigError::Package)?;
        combined.validate()?;
        let template = combined.template_bytes();
        for package in packages {
            package.validate()?;
            if package.template_bytes() != template {
                return Err(MultisigError::DifferentPackage);
            }
            for signature in package.signatures {
                combined.insert_signature(signature)?;
            }
        }
        combined.validate()?;
        Ok(combined)
    }

    /// Builds and verifies a complete inline-witness transaction.
    pub fn complete(&self, limits: TransactionLimits) -> Result<WireTransaction, MultisigError> {
        if matches!(
            &self.witness_profile,
            MultisigWitnessProfile::Referenced { .. }
        ) {
            return Err(MultisigError::ReferencedResolverRequired);
        }
        self.complete_inner(limits, None)
    }

    /// Builds and verifies a complete transaction with a local key resolver.
    pub fn complete_with_resolver(
        &self,
        limits: TransactionLimits,
        resolver: &dyn Mldsa65KeyResolver,
    ) -> Result<WireTransaction, MultisigError> {
        self.complete_inner(limits, Some(resolver))
    }

    /// Completes a referenced package using its descriptor keys locally.
    pub fn complete_with_descriptor_resolver(
        &self,
        limits: TransactionLimits,
    ) -> Result<WireTransaction, MultisigError> {
        let resolver = DescriptorKeyResolver::from_descriptor(&self.descriptor);
        self.complete_with_resolver(limits, &resolver)
    }

    fn complete_inner(
        &self,
        limits: TransactionLimits,
        resolver: Option<&dyn Mldsa65KeyResolver>,
    ) -> Result<WireTransaction, MultisigError> {
        self.validate()?;
        let missing = self.missing_signature_count();
        if missing != 0 {
            return Err(MultisigError::Incomplete { missing });
        }
        let transaction = WireTransaction::new(self.body.clone(), self.witnesses()?, limits)?;
        let lock = SpendLock::for_threshold_mldsa65(&self.descriptor);
        let anchors = self
            .input_amounts
            .iter()
            .map(|amount| AnchorInput {
                amount: *amount,
                lock,
            })
            .collect::<Vec<_>>();
        match (&self.witness_profile, resolver) {
            (MultisigWitnessProfile::Inline, _) => {
                verify_input_authorizations(&transaction, &anchors)
            }
            (MultisigWitnessProfile::Referenced { .. }, Some(resolver)) => {
                verify_input_authorizations_with_resolver(&transaction, &anchors, resolver)
            }
            (MultisigWitnessProfile::Referenced { .. }, None) => {
                return Err(MultisigError::ReferencedResolverRequired);
            }
        }
        .map_err(|_| MultisigError::InvalidSignature)?;
        Ok(transaction)
    }

    fn decode(bytes: &[u8], limits: TransactionLimits) -> Result<Self, MultisigError> {
        if bytes.len() > MAX_MULTISIG_PACKAGE_BYTES {
            return Err(MultisigError::Package);
        }
        let mut decoder = Decoder::new(bytes);
        if decoder.fixed::<8>().map_err(|_| MultisigError::Package)? != *PACKAGE_MAGIC
            || decoder.u16().map_err(|_| MultisigError::Package)? != PACKAGE_FORMAT_V2
        {
            return Err(MultisigError::Package);
        }
        let descriptor = decode_descriptor(&mut decoder)?;
        let witness_profile = decode_witness_profile(&mut decoder, &descriptor)?;
        let body =
            TransactionBody::decode(&mut decoder, limits).map_err(|_| MultisigError::Package)?;
        let input_count = usize::try_from(decoder.u32().map_err(|_| MultisigError::Package)?)
            .map_err(|_| MultisigError::Package)?;
        if input_count != body.inputs().len()
            || input_count > usize::try_from(limits.max_inputs).unwrap_or(0)
        {
            return Err(MultisigError::Package);
        }
        if input_count > decoder.remaining() / 16 {
            return Err(MultisigError::Package);
        }
        let mut input_amounts = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            input_amounts.push(decoder.u128().map_err(|_| MultisigError::Package)?);
        }
        let signature_count = usize::try_from(decoder.u32().map_err(|_| MultisigError::Package)?)
            .map_err(|_| MultisigError::Package)?;
        let maximum = input_count
            .checked_mul(usize::from(descriptor.policy().threshold()))
            .ok_or(MultisigError::Package)?;
        let encoded_signature = 4 + 1 + MLDSA65_SIGNATURE_BYTES;
        if signature_count > maximum || signature_count > decoder.remaining() / encoded_signature {
            return Err(MultisigError::Package);
        }
        let mut signatures = Vec::with_capacity(signature_count);
        for _ in 0..signature_count {
            signatures.push(PackageSignature {
                input_index: decoder.u32().map_err(|_| MultisigError::Package)?,
                member_index: decoder.u8().map_err(|_| MultisigError::Package)?,
                signature: decoder.fixed().map_err(|_| MultisigError::Package)?,
            });
        }
        decoder
            .ensure_finished()
            .map_err(|_| MultisigError::Package)?;
        let package = Self {
            descriptor,
            witness_profile,
            body,
            input_amounts,
            signatures,
        };
        package.validate()?;
        Ok(package)
    }

    fn template_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encode_descriptor(&mut encoder, &self.descriptor);
        encode_witness_profile(&mut encoder, &self.witness_profile);
        self.body.encode(&mut encoder);
        encoder
            .u32(u32::try_from(self.input_amounts.len()).expect("validated package input count"));
        for amount in &self.input_amounts {
            encoder.u128(*amount);
        }
        encoder.finish()
    }

    fn witnesses(&self) -> Result<Vec<Witness>, MultisigError> {
        let mut witnesses = Vec::with_capacity(self.input_count());
        for input_index in 0..self.input_count() {
            let input_index = u32::try_from(input_index).map_err(|_| MultisigError::Package)?;
            let signatures = self
                .signatures
                .iter()
                .filter(|signature| signature.input_index == input_index)
                .map(|signature| IndexedSignature::new(signature.member_index, signature.signature))
                .collect();
            let witness = match &self.witness_profile {
                MultisigWitnessProfile::Inline => {
                    Witness::threshold_inline(self.descriptor.clone(), signatures)
                }
                MultisigWitnessProfile::Referenced { member_locks } => {
                    Witness::threshold_referenced(
                        self.descriptor.policy(),
                        member_locks.clone(),
                        signatures,
                    )
                }
            };
            witnesses.push(witness);
        }
        Ok(witnesses)
    }

    fn insert_signature(&mut self, signature: PackageSignature) -> Result<(), MultisigError> {
        if self
            .signatures
            .iter()
            .any(|existing| signature_key(existing) == signature_key(&signature))
        {
            return Err(MultisigError::DuplicateSignature {
                input: signature.input_index,
            });
        }
        self.verify_signature(&signature)?;
        self.signatures.push(signature);
        self.signatures.sort_by_key(signature_key);
        Ok(())
    }

    fn validate(&self) -> Result<(), MultisigError> {
        if self.body.transaction_type() != TransactionType::Payment
            || self.body.operation().is_some()
        {
            return Err(MultisigError::UnsupportedTransaction);
        }
        if self.input_amounts.is_empty() || self.input_amounts.len() != self.body.inputs().len() {
            return Err(MultisigError::InvalidInput);
        }
        if self.input_amounts.contains(&0) {
            return Err(MultisigError::InvalidInput);
        }
        validate_witness_profile(&self.descriptor, &self.witness_profile)?;
        let maximum = self
            .input_amounts
            .len()
            .checked_mul(usize::from(self.descriptor.policy().threshold()))
            .ok_or(MultisigError::Package)?;
        if self.signatures.len() > maximum {
            return Err(MultisigError::Package);
        }
        validate_signature_order(&self.signatures, self.descriptor.policy().threshold())?;
        for signature in &self.signatures {
            self.verify_signature(signature)?;
        }
        self.fee()?;
        Ok(())
    }

    fn verify_signature(&self, signature: &PackageSignature) -> Result<(), MultisigError> {
        let input_index =
            usize::try_from(signature.input_index).map_err(|_| MultisigError::Package)?;
        let amount = *self
            .input_amounts
            .get(input_index)
            .ok_or(MultisigError::Package)?;
        let public_key = self
            .descriptor
            .members()
            .get(usize::from(signature.member_index))
            .ok_or(MultisigError::Package)?;
        let lock = SpendLock::for_threshold_mldsa65(&self.descriptor);
        let message = self
            .body
            .spend_message(signature.input_index, amount, lock)?;
        MlDsa65PublicKey::from_bytes(*public_key)
            .verify(
                message.as_bytes(),
                SPEND_CONTEXT,
                &MlDsa65Signature::from_bytes(signature.signature),
            )
            .map_err(|_| MultisigError::InvalidSignature)
    }
}

struct DescriptorKeyResolver(BTreeMap<SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES]>);

impl DescriptorKeyResolver {
    fn from_descriptor(descriptor: &ThresholdDescriptor) -> Self {
        Self(
            descriptor
                .members()
                .iter()
                .map(|key| (SpendLock::for_mldsa65(key), *key))
                .collect(),
        )
    }
}

impl Mldsa65KeyResolver for DescriptorKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.0.get(&lock).copied()
    }
}

pub fn encode_multisig_descriptor(
    descriptor: &ThresholdDescriptor,
) -> Result<Vec<u8>, MultisigError> {
    let mut encoder = Encoder::default();
    encoder.bytes(DESCRIPTOR_MAGIC);
    encoder.u16(DESCRIPTOR_FORMAT);
    encode_descriptor(&mut encoder, descriptor);
    let bytes = encoder.finish();
    if bytes.len() > MAX_MULTISIG_DESCRIPTOR_BYTES {
        return Err(MultisigError::Descriptor);
    }
    Ok(bytes)
}

pub fn decode_multisig_descriptor(bytes: &[u8]) -> Result<ThresholdDescriptor, MultisigError> {
    if bytes.len() > MAX_MULTISIG_DESCRIPTOR_BYTES {
        return Err(MultisigError::Descriptor);
    }
    let mut decoder = Decoder::new(bytes);
    if decoder
        .fixed::<8>()
        .map_err(|_| MultisigError::Descriptor)?
        != *DESCRIPTOR_MAGIC
        || decoder.u16().map_err(|_| MultisigError::Descriptor)? != DESCRIPTOR_FORMAT
    {
        return Err(MultisigError::Descriptor);
    }
    let descriptor = decode_descriptor(&mut decoder)?;
    decoder
        .ensure_finished()
        .map_err(|_| MultisigError::Descriptor)?;
    Ok(descriptor)
}

const fn offline_limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: MAX_MULTISIG_PACKAGE_BYTES,
        max_inputs: MAX_OFFLINE_PACKAGE_INPUTS,
        max_outputs: MAX_OFFLINE_PACKAGE_INPUTS,
        max_operation_bytes: 0,
        max_witnesses: MAX_OFFLINE_PACKAGE_INPUTS,
        max_signature_checks: MAX_OFFLINE_SIGNATURE_CHECKS,
    }
}

fn encode_descriptor(encoder: &mut Encoder, descriptor: &ThresholdDescriptor) {
    encoder.u8(descriptor.policy().threshold());
    encoder.u8(u8::try_from(descriptor.members().len()).expect("fixed member count"));
    for member in descriptor.members() {
        encoder.bytes(member);
    }
}

fn decode_descriptor(decoder: &mut Decoder<'_>) -> Result<ThresholdDescriptor, MultisigError> {
    let threshold = decoder.u8().map_err(|_| MultisigError::Descriptor)?;
    let count = usize::from(decoder.u8().map_err(|_| MultisigError::Descriptor)?);
    let policy = ThresholdPolicy::from_parts(threshold, count).ok_or(MultisigError::Descriptor)?;
    if count > decoder.remaining() / MLDSA65_PUBLIC_KEY_BYTES {
        return Err(MultisigError::Descriptor);
    }
    let mut members = Vec::with_capacity(count);
    for _ in 0..count {
        members.push(decoder.fixed().map_err(|_| MultisigError::Descriptor)?);
    }
    ThresholdDescriptor::from_canonical_members(policy, members)
        .map_err(|_| MultisigError::Descriptor)
}

fn encode_witness_profile(encoder: &mut Encoder, profile: &MultisigWitnessProfile) {
    match profile {
        MultisigWitnessProfile::Inline => encoder.u8(INLINE_WITNESS_PROFILE),
        MultisigWitnessProfile::Referenced { member_locks } => {
            encoder.u8(REFERENCED_WITNESS_PROFILE);
            for member_lock in member_locks {
                encoder.bytes(member_lock.as_bytes());
            }
        }
    }
}

fn decode_witness_profile(
    decoder: &mut Decoder<'_>,
    descriptor: &ThresholdDescriptor,
) -> Result<MultisigWitnessProfile, MultisigError> {
    let profile = match decoder.u8().map_err(|_| MultisigError::Package)? {
        INLINE_WITNESS_PROFILE => MultisigWitnessProfile::Inline,
        REFERENCED_WITNESS_PROFILE => {
            let member_count = descriptor.members().len();
            if member_count > decoder.remaining() / SPEND_LOCK_BYTES {
                return Err(MultisigError::Package);
            }
            let mut member_locks = Vec::with_capacity(member_count);
            for _ in 0..member_count {
                member_locks.push(
                    SpendLock::from_bytes(decoder.fixed().map_err(|_| MultisigError::Package)?)
                        .map_err(|_| MultisigError::Package)?,
                );
            }
            MultisigWitnessProfile::Referenced { member_locks }
        }
        _ => return Err(MultisigError::Package),
    };
    validate_witness_profile(descriptor, &profile)?;
    Ok(profile)
}

fn validate_witness_profile(
    descriptor: &ThresholdDescriptor,
    profile: &MultisigWitnessProfile,
) -> Result<(), MultisigError> {
    let MultisigWitnessProfile::Referenced { member_locks } = profile else {
        return Ok(());
    };
    if member_locks.len() != descriptor.members().len()
        || member_locks
            .iter()
            .zip(descriptor.members())
            .any(|(member_lock, public_key)| *member_lock != SpendLock::for_mldsa65(public_key))
    {
        return Err(MultisigError::Package);
    }
    Ok(())
}

fn validate_signature_order(
    signatures: &[PackageSignature],
    threshold: u8,
) -> Result<(), MultisigError> {
    let mut previous = None;
    let mut count = 0_usize;
    for signature in signatures {
        let key = signature_key(signature);
        if previous.is_some_and(|last| last >= key) {
            return Err(MultisigError::Package);
        }
        if previous.is_some_and(|(input, _)| input != key.0) {
            count = 0;
        }
        count += 1;
        if count > usize::from(threshold) {
            return Err(MultisigError::Package);
        }
        previous = Some(key);
    }
    Ok(())
}

fn signature_key(signature: &PackageSignature) -> (u32, u8) {
    (signature.input_index, signature.member_index)
}

fn checked_add(left: u128, right: u128) -> Result<u128, MultisigError> {
    left.checked_add(right).ok_or(MultisigError::Arithmetic)
}

#[cfg(test)]
mod tests;
