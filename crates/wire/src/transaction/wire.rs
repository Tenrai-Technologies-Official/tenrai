//! Transaction witness encoding.

use super::{
    MIN_WITNESS_BYTES, MLDSA65_SIGNATURE_BYTES, TransactionBody, TransactionError,
    TransactionLimits, operation_authority_count,
};
use crate::{Decoder, Encoder};
use tenrai_primitives::{
    AuthProfile, Hash384, MAX_NATIVE_LOCK_DESCRIPTOR_BYTES, MAX_NATIVE_PREIMAGE_BYTES,
    MLDSA65_PUBLIC_KEY_BYTES, NativeBranch, NativeLock, SpendLock, ThresholdDescriptor,
    ThresholdPolicy, sha384_domain_hash,
};

pub const WITNESS_ID_DOMAIN: &[u8] = b"TRAI_WITNESS_V1";
const MLDSA65_INLINE_WITNESS_PROFILE: u8 = 1;
const MLDSA65_REFERENCED_WITNESS_PROFILE: u8 = 2;
const THRESHOLD_INLINE_WITNESS_PROFILE: u8 = 3;
const THRESHOLD_REFERENCED_WITNESS_PROFILE: u8 = 4;
const NATIVE_WITNESS_PROFILE: u8 = 5;
pub use tenrai_primitives::{HTLC_PREIMAGE_BYTES, NATIVE_LOCK_MIN_PROTOCOL_VERSION};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Witness {
    Direct {
        key: WitnessKey,
        signature: [u8; MLDSA65_SIGNATURE_BYTES],
    },
    ThresholdInline {
        descriptor: ThresholdDescriptor,
        signatures: Vec<IndexedSignature>,
    },
    ThresholdReferenced {
        policy: ThresholdPolicy,
        member_locks: Vec<SpendLock>,
        signatures: Vec<IndexedSignature>,
    },
    Native {
        descriptor: NativeLock,
        branch: NativeBranch,
        preimage: Vec<u8>,
        public_key: Box<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
        signature: [u8; MLDSA65_SIGNATURE_BYTES],
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WitnessKey {
    Inline(Box<[u8; MLDSA65_PUBLIC_KEY_BYTES]>),
    Referenced,
}

/// One threshold member's signature for the current input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedSignature {
    member_index: u8,
    signature: [u8; MLDSA65_SIGNATURE_BYTES],
}

impl IndexedSignature {
    pub const fn new(member_index: u8, signature: [u8; MLDSA65_SIGNATURE_BYTES]) -> Self {
        Self {
            member_index,
            signature,
        }
    }

    pub const fn member_index(&self) -> u8 {
        self.member_index
    }

    pub const fn signature(&self) -> &[u8; MLDSA65_SIGNATURE_BYTES] {
        &self.signature
    }
}

impl Witness {
    /// Creates an inline ML-DSA witness.
    pub fn new(
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        signature: [u8; MLDSA65_SIGNATURE_BYTES],
    ) -> Self {
        Self::Direct {
            key: WitnessKey::Inline(Box::new(public_key)),
            signature,
        }
    }

    pub fn inline(
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        signature: [u8; MLDSA65_SIGNATURE_BYTES],
    ) -> Self {
        Self::new(public_key, signature)
    }

    pub const fn referenced(signature: [u8; MLDSA65_SIGNATURE_BYTES]) -> Self {
        Self::Direct {
            key: WitnessKey::Referenced,
            signature,
        }
    }

    pub fn threshold_inline(
        descriptor: ThresholdDescriptor,
        signatures: Vec<IndexedSignature>,
    ) -> Self {
        Self::ThresholdInline {
            descriptor,
            signatures,
        }
    }

    pub fn threshold_referenced(
        policy: ThresholdPolicy,
        member_locks: Vec<SpendLock>,
        signatures: Vec<IndexedSignature>,
    ) -> Self {
        Self::ThresholdReferenced {
            policy,
            member_locks,
            signatures,
        }
    }

    pub fn native(
        descriptor: NativeLock,
        branch: NativeBranch,
        preimage: Vec<u8>,
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        signature: [u8; MLDSA65_SIGNATURE_BYTES],
    ) -> Result<Self, TransactionError> {
        let witness = Self::Native {
            descriptor,
            branch,
            preimage,
            public_key: Box::new(public_key),
            signature,
        };
        witness.validate()?;
        Ok(witness)
    }

    pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, TransactionError> {
        let witness = match decoder.u8()? {
            MLDSA65_INLINE_WITNESS_PROFILE => Self::Direct {
                key: WitnessKey::Inline(Box::new(decoder.fixed()?)),
                signature: decoder.fixed()?,
            },
            MLDSA65_REFERENCED_WITNESS_PROFILE => Self::Direct {
                key: WitnessKey::Referenced,
                signature: decoder.fixed()?,
            },
            THRESHOLD_INLINE_WITNESS_PROFILE => {
                let policy = decode_threshold_policy(decoder)?;
                let mut members = Vec::with_capacity(policy.member_count());
                for _ in 0..policy.member_count() {
                    members.push(decoder.fixed()?);
                }
                let descriptor = ThresholdDescriptor::from_canonical_members(policy, members)
                    .map_err(|_| TransactionError::InvalidThresholdWitness)?;
                let signatures = decode_indexed_signatures(decoder, policy)?;
                Self::ThresholdInline {
                    descriptor,
                    signatures,
                }
            }
            THRESHOLD_REFERENCED_WITNESS_PROFILE => {
                let policy = decode_threshold_policy(decoder)?;
                let mut member_locks = Vec::with_capacity(policy.member_count());
                for _ in 0..policy.member_count() {
                    let lock = SpendLock::from_bytes(decoder.fixed()?)
                        .map_err(|_| TransactionError::InvalidLock)?;
                    member_locks.push(lock);
                }
                let signatures = decode_indexed_signatures(decoder, policy)?;
                Self::ThresholdReferenced {
                    policy,
                    member_locks,
                    signatures,
                }
            }
            NATIVE_WITNESS_PROFILE => {
                let length = usize::from(decoder.u16()?);
                if length > MAX_NATIVE_LOCK_DESCRIPTOR_BYTES {
                    return Err(TransactionError::InvalidNativeWitness);
                }
                let descriptor = NativeLock::from_bytes(decoder.bytes(length)?)
                    .map_err(|_| TransactionError::InvalidNativeWitness)?;
                let branch = NativeBranch::from_byte(decoder.u8()?)
                    .map_err(|_| TransactionError::InvalidNativeWitness)?;
                let length = usize::from(decoder.u8()?);
                if length > MAX_NATIVE_PREIMAGE_BYTES {
                    return Err(TransactionError::InvalidNativeWitness);
                }
                Self::Native {
                    descriptor,
                    branch,
                    preimage: decoder.bytes(length)?.to_vec(),
                    public_key: Box::new(decoder.fixed()?),
                    signature: decoder.fixed()?,
                }
            }
            _ => return Err(TransactionError::UnsupportedWitnessProfile),
        };
        witness.validate()?;
        Ok(witness)
    }

    pub fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Direct {
                key: WitnessKey::Inline(public_key),
                signature,
            } => {
                encoder.u8(MLDSA65_INLINE_WITNESS_PROFILE);
                encoder.bytes(public_key.as_ref());
                encoder.bytes(signature);
            }
            Self::Direct {
                key: WitnessKey::Referenced,
                signature,
            } => {
                encoder.u8(MLDSA65_REFERENCED_WITNESS_PROFILE);
                encoder.bytes(signature);
            }
            Self::ThresholdInline {
                descriptor,
                signatures,
            } => {
                encode_threshold_header(encoder, descriptor.policy());
                for member in descriptor.members() {
                    encoder.bytes(member);
                }
                encode_indexed_signatures(encoder, signatures);
            }
            Self::ThresholdReferenced {
                policy,
                member_locks,
                signatures,
            } => {
                encoder.u8(THRESHOLD_REFERENCED_WITNESS_PROFILE);
                encoder.u8(policy.threshold());
                encoder.u8(u8::try_from(member_locks.len()).expect("validated member count"));
                for lock in member_locks {
                    encoder.bytes(lock.as_bytes());
                }
                encode_indexed_signatures(encoder, signatures);
            }
            Self::Native {
                descriptor,
                branch,
                preimage,
                public_key,
                signature,
            } => {
                let descriptor = descriptor.canonical_bytes();
                encoder.u8(NATIVE_WITNESS_PROFILE);
                encoder.u16(u16::try_from(descriptor.len()).expect("bounded native descriptor"));
                encoder.bytes(&descriptor);
                encoder.u8(branch.as_byte());
                encoder.u8(u8::try_from(preimage.len()).expect("bounded native preimage"));
                encoder.bytes(preimage);
                encoder.bytes(public_key.as_ref());
                encoder.bytes(signature);
            }
        }
    }

    pub fn inline_public_key(&self) -> Option<&[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        match self {
            Self::Direct {
                key: WitnessKey::Inline(public_key),
                ..
            } => Some(public_key.as_ref()),
            Self::Native { public_key, .. } => Some(public_key.as_ref()),
            _ => None,
        }
    }

    pub fn is_referenced(&self) -> bool {
        matches!(
            self,
            Self::Direct {
                key: WitnessKey::Referenced,
                ..
            } | Self::ThresholdReferenced { .. }
        )
    }

    pub fn direct_signature(&self) -> Option<&[u8; MLDSA65_SIGNATURE_BYTES]> {
        match self {
            Self::Direct { signature, .. } => Some(signature),
            _ => None,
        }
    }

    pub fn threshold_inline_descriptor(&self) -> Option<&ThresholdDescriptor> {
        match self {
            Self::ThresholdInline { descriptor, .. } => Some(descriptor),
            _ => None,
        }
    }

    pub fn threshold_referenced_members(&self) -> Option<(ThresholdPolicy, &[SpendLock])> {
        match self {
            Self::ThresholdReferenced {
                policy,
                member_locks,
                ..
            } => Some((*policy, member_locks)),
            _ => None,
        }
    }

    pub fn indexed_signatures(&self) -> Option<&[IndexedSignature]> {
        match self {
            Self::ThresholdInline { signatures, .. }
            | Self::ThresholdReferenced { signatures, .. } => Some(signatures),
            _ => None,
        }
    }

    pub fn signature_count(&self) -> u32 {
        match self {
            Self::Direct { .. } | Self::Native { .. } => 1,
            Self::ThresholdInline { signatures, .. }
            | Self::ThresholdReferenced { signatures, .. } => {
                u32::try_from(signatures.len()).expect("threshold signature count is bounded")
            }
        }
    }

    pub fn validate(&self) -> Result<(), TransactionError> {
        match self {
            Self::Direct { .. } => Ok(()),
            Self::ThresholdInline {
                descriptor,
                signatures,
            } => validate_indexed_signatures(descriptor.policy(), signatures),
            Self::ThresholdReferenced {
                policy,
                member_locks,
                signatures,
            } => {
                if member_locks.len() != policy.member_count()
                    || member_locks
                        .iter()
                        .any(|lock| lock.auth_profile() != AuthProfile::MlDsa65)
                    || contains_duplicate_locks(member_locks)
                {
                    return Err(TransactionError::InvalidThresholdWitness);
                }
                validate_indexed_signatures(*policy, signatures)
            }
            Self::Native {
                descriptor,
                branch,
                preimage,
                ..
            } => {
                descriptor
                    .validate()
                    .map_err(|_| TransactionError::InvalidNativeWitness)?;
                let canonical_shape = match (descriptor, branch) {
                    (NativeLock::Timelock { .. }, NativeBranch::Claim)
                    | (NativeLock::Htlc { .. }, NativeBranch::Refund) => preimage.is_empty(),
                    (NativeLock::Hashlock { .. }, NativeBranch::Claim) => {
                        !preimage.is_empty() && preimage.len() <= MAX_NATIVE_PREIMAGE_BYTES
                    }
                    (NativeLock::Htlc { .. }, NativeBranch::Claim) => {
                        preimage.len() == HTLC_PREIMAGE_BYTES
                    }
                    _ => false,
                };
                canonical_shape
                    .then_some(())
                    .ok_or(TransactionError::InvalidNativeWitness)
            }
        }
    }
}

fn decode_threshold_policy(decoder: &mut Decoder<'_>) -> Result<ThresholdPolicy, TransactionError> {
    let threshold = decoder.u8()?;
    let member_count = usize::from(decoder.u8()?);
    ThresholdPolicy::from_parts(threshold, member_count)
        .ok_or(TransactionError::InvalidThresholdWitness)
}

fn decode_indexed_signatures(
    decoder: &mut Decoder<'_>,
    policy: ThresholdPolicy,
) -> Result<Vec<IndexedSignature>, TransactionError> {
    let mut signatures = Vec::with_capacity(usize::from(policy.threshold()));
    for _ in 0..policy.threshold() {
        signatures.push(IndexedSignature::new(decoder.u8()?, decoder.fixed()?));
    }
    Ok(signatures)
}

fn encode_threshold_header(encoder: &mut Encoder, policy: ThresholdPolicy) {
    encoder.u8(THRESHOLD_INLINE_WITNESS_PROFILE);
    encoder.u8(policy.threshold());
    encoder.u8(u8::try_from(policy.member_count()).expect("threshold member count fits"));
}

fn encode_indexed_signatures(encoder: &mut Encoder, signatures: &[IndexedSignature]) {
    for signature in signatures {
        encoder.u8(signature.member_index());
        encoder.bytes(signature.signature());
    }
}

fn validate_indexed_signatures(
    policy: ThresholdPolicy,
    signatures: &[IndexedSignature],
) -> Result<(), TransactionError> {
    if signatures.len() != usize::from(policy.threshold()) {
        return Err(TransactionError::InvalidThresholdWitness);
    }
    let mut previous = None;
    for signature in signatures {
        let index = signature.member_index();
        if usize::from(index) >= policy.member_count()
            || previous.is_some_and(|previous| previous >= index)
        {
            return Err(TransactionError::InvalidThresholdWitness);
        }
        previous = Some(index);
    }
    Ok(())
}

fn contains_duplicate_locks(locks: &[SpendLock]) -> bool {
    locks.iter().enumerate().any(|(index, lock)| {
        locks
            .iter()
            .skip(index + 1)
            .any(|candidate| candidate == lock)
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireTransaction {
    body: TransactionBody,
    witnesses: Vec<Witness>,
}

impl WireTransaction {
    pub fn new(
        body: TransactionBody,
        witnesses: Vec<Witness>,
        limits: TransactionLimits,
    ) -> Result<Self, TransactionError> {
        let transaction = Self { body, witnesses };
        transaction.validate(limits)?;
        Ok(transaction)
    }

    pub fn from_bytes(bytes: &[u8], limits: TransactionLimits) -> Result<Self, TransactionError> {
        if bytes.len() > limits.max_wire_bytes {
            return Err(TransactionError::WireTooLarge);
        }
        let mut decoder = Decoder::new(bytes);
        let body = TransactionBody::decode(&mut decoder, limits)?;
        let count = decoder.u32()?;
        if count > limits.max_witnesses {
            return Err(TransactionError::TooManyWitnesses);
        }
        let count = usize::try_from(count).map_err(|_| TransactionError::TooManyWitnesses)?;
        if count > decoder.remaining() / MIN_WITNESS_BYTES {
            return Err(TransactionError::NonCanonicalEncoding);
        }
        let mut witnesses = Vec::with_capacity(count);
        for _ in 0..count {
            witnesses.push(Witness::decode(&mut decoder)?);
        }
        decoder
            .ensure_finished()
            .map_err(|_| TransactionError::NonCanonicalEncoding)?;
        Self::new(body, witnesses, limits)
    }

    pub fn encode(&self, encoder: &mut Encoder) {
        self.body.encode(encoder);
        encoder.u32(u32::try_from(self.witnesses.len()).expect("validated witness count"));
        for witness in &self.witnesses {
            witness.encode(encoder);
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        self.encode(&mut encoder);
        encoder.finish()
    }

    pub fn transaction_id(&self) -> Hash384 {
        self.body.transaction_id()
    }

    pub fn witness_id(&self) -> Hash384 {
        let transaction_id = self.transaction_id();
        let witnesses = self.witness_bytes();
        sha384_domain_hash(WITNESS_ID_DOMAIN, &[transaction_id.as_bytes(), &witnesses])
    }

    pub const fn body(&self) -> &TransactionBody {
        &self.body
    }

    pub fn witnesses(&self) -> &[Witness] {
        &self.witnesses
    }

    /// Returns the ML-DSA verification work carried by this transaction.
    pub fn authorization_count(&self) -> u32 {
        self.witnesses.iter().fold(0u32, |total, witness| {
            total
                .checked_add(witness.signature_count())
                .expect("validated signature count")
        })
    }

    /// Total ML-DSA checks for this transaction.
    pub fn signature_check_count(&self) -> u32 {
        self.authorization_count()
            .checked_add(self.body.embedded_signature_checks())
            .expect("validated signature count")
    }

    pub fn validate(&self, limits: TransactionLimits) -> Result<(), TransactionError> {
        self.body.validate_against(limits)?;
        let max_witnesses = usize::try_from(limits.max_witnesses)
            .map_err(|_| TransactionError::TooManyWitnesses)?;
        if self.witnesses.len() > max_witnesses {
            return Err(TransactionError::TooManyWitnesses);
        }
        for witness in &self.witnesses {
            witness.validate()?;
            if matches!(witness, Witness::Native { .. })
                && self.body.protocol_version() < NATIVE_LOCK_MIN_PROTOCOL_VERSION
            {
                return Err(TransactionError::NativeLocksUnavailable);
            }
        }
        if self.signature_check_count() > limits.max_signature_checks {
            return Err(TransactionError::TooManySignatureChecks);
        }
        let expected = self
            .body
            .inputs()
            .len()
            .checked_add(operation_authority_count(self.body.transaction_type()) as usize)
            .ok_or(TransactionError::WitnessCount)?;
        if self.witnesses.len() != expected {
            return Err(TransactionError::WitnessCount);
        }
        let encoded_length = self.canonical_bytes().len();
        if u32::try_from(encoded_length).is_err() || encoded_length > limits.max_wire_bytes {
            return Err(TransactionError::WireTooLarge);
        }
        Ok(())
    }

    fn witness_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u32(u32::try_from(self.witnesses.len()).expect("validated witness count"));
        for witness in &self.witnesses {
            witness.encode(&mut encoder);
        }
        encoder.finish()
    }
}

#[cfg(test)]
#[path = "tests/wire.rs"]
mod tests;
