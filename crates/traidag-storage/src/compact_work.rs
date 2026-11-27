//! Local history projections. These are never canonical work or authorization proofs.

use std::collections::BTreeSet;
use tenrai_primitives::{
    Hash384, MAX_NATIVE_LOCK_DESCRIPTOR_BYTES, MAX_NATIVE_PREIMAGE_BYTES, NativeBranch, NativeLock,
    NativeLockError,
};
use tenrai_traidag::transaction::operation_authority_count;
use tenrai_traidag::{
    CanonicalDecodeError, Decoder, Encoder, MIN_WITNESS_BYTES, PAYLOAD_COLLECTION_DOMAIN,
    ParentSet, RuleSchedule, TransactionBody, TransactionError, TransactionType, WireTransaction,
    Witness, WorkBody, WorkHeader, collection_root,
};
use thiserror::Error;

mod transaction;

const VERSION: u8 = 1;
const BODY_CONTEXT_BYTES: usize = 2 + 48 + 48;

/// Facts retained after local signature pruning. The witness identifier is an opaque receipt:
/// without its witness bytes it cannot authenticate the body's association to the payload root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactTransaction {
    body: TransactionBody,
    witness_id: Hash384,
    wire_bytes: u32,
    mass: u64,
    witnesses: u32,
    signature_checks: u32,
    native_spends: Vec<CompactNativeSpend>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactNativeSpend {
    input_index: u32,
    descriptor: NativeLock,
    branch: NativeBranch,
    preimage: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactWork {
    parents: ParentSet,
    transactions: Vec<CompactTransaction>,
}

#[derive(Debug, Error)]
pub enum CompactWorkError {
    #[error("compact work is malformed or exceeds its local bounds")]
    Invalid,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    #[error(transparent)]
    Native(#[from] NativeLockError),
}

impl CompactTransaction {
    pub(crate) fn from_wire(
        transaction: &WireTransaction,
        mass: u64,
    ) -> Result<Self, CompactWorkError> {
        let native_spends = transaction
            .witnesses()
            .iter()
            .take(transaction.body().inputs().len())
            .enumerate()
            .filter_map(|(index, witness)| match witness {
                Witness::Native {
                    descriptor,
                    branch,
                    preimage,
                    ..
                } => Some(CompactNativeSpend {
                    input_index: index as u32,
                    descriptor: *descriptor,
                    branch: *branch,
                    preimage: preimage.clone(),
                }),
                _ => None,
            })
            .collect();
        Ok(Self {
            body: transaction.body().clone(),
            witness_id: transaction.witness_id(),
            wire_bytes: u32::try_from(transaction.canonical_bytes().len())
                .map_err(|_| CompactWorkError::Invalid)?,
            mass,
            witnesses: u32::try_from(transaction.witnesses().len())
                .map_err(|_| CompactWorkError::Invalid)?,
            signature_checks: transaction.signature_check_count(),
            native_spends,
        })
    }

    pub fn body(&self) -> &TransactionBody {
        &self.body
    }
    pub const fn witness_id(&self) -> Hash384 {
        self.witness_id
    }
    pub const fn wire_bytes(&self) -> u32 {
        self.wire_bytes
    }
    pub const fn mass(&self) -> u64 {
        self.mass
    }
    pub const fn witnesses(&self) -> u32 {
        self.witnesses
    }
    pub const fn signature_checks(&self) -> u32 {
        self.signature_checks
    }
    pub fn native_spends(&self) -> &[CompactNativeSpend] {
        &self.native_spends
    }
}

impl CompactNativeSpend {
    pub const fn input_index(&self) -> u32 {
        self.input_index
    }
    pub const fn descriptor(&self) -> NativeLock {
        self.descriptor
    }
    pub const fn branch(&self) -> NativeBranch {
        self.branch
    }
    pub fn preimage(&self) -> &[u8] {
        &self.preimage
    }
}

impl CompactWork {
    pub(crate) fn from_validated(
        body: &WorkBody,
        rules: RuleSchedule,
        registration_height: u64,
    ) -> Result<Self, CompactWorkError> {
        let mass = rules
            .at(registration_height)
            .execution_rules()
            .work_mass()
            .transaction;
        let transactions = body
            .transactions()
            .iter()
            .map(|transaction| {
                let mass = mass
                    .mass(transaction)
                    .map_err(|_| CompactWorkError::Invalid)?;
                CompactTransaction::from_wire(transaction, mass)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            parents: body.parents().clone(),
            transactions,
        })
    }

    pub fn parents(&self) -> &ParentSet {
        &self.parents
    }
    pub fn transactions(&self) -> &[CompactTransaction] {
        &self.transactions
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u8(VERSION);
        self.parents.encode(&mut encoder);
        encoder.u32(self.transactions.len() as u32);
        let context = self
            .transactions
            .first()
            .map(|tx| tx.body.canonical_bytes()[..BODY_CONTEXT_BYTES].to_vec());
        if let Some(context) = &context {
            encoder.bytes(context);
        }
        for tx in &self.transactions {
            let bytes = tx.body.canonical_bytes();
            let shared = Some(&bytes[..BODY_CONTEXT_BYTES]) == context.as_deref();
            encoder.u8(u8::from(shared));
            encoder.length_prefixed(if shared {
                &bytes[BODY_CONTEXT_BYTES..]
            } else {
                &bytes
            });
            tx.encode_facts(&mut encoder);
        }
        encoder.finish()
    }

    pub(crate) fn decode(
        bytes: &[u8],
        header: &WorkHeader,
        rules: RuleSchedule,
        registration_height: u64,
    ) -> Result<Self, CompactWorkError> {
        let limits = rules.at(registration_height).execution_rules().work_body();
        // A projection retains fewer bytes than its canonical source. The small per-input
        // descriptor framing allowance also covers empty work and local metadata.
        let maximum = limits
            .max_body_bytes
            .checked_add(4096)
            .ok_or(CompactWorkError::Invalid)?;
        if bytes.len() > maximum {
            return Err(CompactWorkError::Invalid);
        }
        let mut decoder = Decoder::new(bytes);
        if decoder.u8()? != VERSION {
            return Err(CompactWorkError::Invalid);
        }
        let parents = ParentSet::decode(&mut decoder).map_err(|_| CompactWorkError::Invalid)?;
        if parents.root() != header.parents_root() {
            return Err(CompactWorkError::Invalid);
        }
        let count = decoder.u32()?;
        if count > limits.max_transactions || count as usize > decoder.remaining() / 73 {
            return Err(CompactWorkError::Invalid);
        }
        let context = if count == 0 {
            Vec::new()
        } else {
            decoder.bytes(BODY_CONTEXT_BYTES)?.to_vec()
        };
        let mut transactions = Vec::with_capacity(count as usize);
        let mut ids = BTreeSet::new();
        for _ in 0..count {
            let shared = match decoder.u8()? {
                0 => false,
                1 => true,
                _ => return Err(CompactWorkError::Invalid),
            };
            let length = decoder.u32()? as usize;
            if length > limits.transaction_limits.max_wire_bytes {
                return Err(CompactWorkError::Invalid);
            }
            let mut raw_body = if shared { context.clone() } else { Vec::new() };
            raw_body.extend_from_slice(decoder.bytes(length)?);
            let mut body_decoder = Decoder::new(&raw_body);
            let body = TransactionBody::decode(&mut body_decoder, limits.transaction_limits)?;
            body_decoder.ensure_finished()?;
            if body.chain_id() != header.chain_id() || !ids.insert(body.transaction_id()) {
                return Err(CompactWorkError::Invalid);
            }
            transactions.push(CompactTransaction::decode_facts(
                body,
                &mut decoder,
                limits.transaction_limits,
            )?);
        }
        decoder.ensure_finished()?;
        let result = Self {
            parents,
            transactions,
        };
        if result.encode() != bytes {
            return Err(CompactWorkError::Invalid);
        }
        result.check_header(header, rules, registration_height)?;
        Ok(result)
    }

    fn check_header(
        &self,
        header: &WorkHeader,
        rules: RuleSchedule,
        registration_height: u64,
    ) -> Result<(), CompactWorkError> {
        let mass_rules = rules.at(registration_height).execution_rules().work_mass();
        let mut mass = mass_rules
            .base_body_mass
            .checked_add(
                mass_rules
                    .parent_mass
                    .checked_mul(self.parents.as_slice().len() as u64)
                    .ok_or(CompactWorkError::Invalid)?,
            )
            .ok_or(CompactWorkError::Invalid)?;
        let mut parent_encoding = Encoder::default();
        self.parents.encode(&mut parent_encoding);
        let mut length = parent_encoding
            .finish()
            .len()
            .checked_add(4)
            .ok_or(CompactWorkError::Invalid)?;
        let limits = rules.at(registration_height).execution_rules().work_body();
        let mut authorizations = 0u32;
        let mut payload = 0usize;
        let mut evidence = 0u32;
        if self.parents.as_slice().contains(&header.block_id()) {
            return Err(CompactWorkError::Invalid);
        }
        for tx in &self.transactions {
            tx.require_mass(mass_rules.transaction)?;
            mass = mass.checked_add(tx.mass).ok_or(CompactWorkError::Invalid)?;
            length = length
                .checked_add(4)
                .and_then(|v| v.checked_add(tx.wire_bytes as usize))
                .ok_or(CompactWorkError::Invalid)?;
            authorizations = authorizations
                .checked_add(tx.signature_checks)
                .ok_or(CompactWorkError::Invalid)?;
            payload = payload
                .checked_add(tx.body.payload().len())
                .ok_or(CompactWorkError::Invalid)?;
            if matches!(
                tx.body.transaction_type(),
                TransactionType::PrivateEnter | TransactionType::PrivateRegister
            ) {
                return Err(CompactWorkError::Invalid);
            }
            if tx.body.transaction_type() == TransactionType::Evidence {
                evidence += 1;
            }
        }
        if authorizations > limits.max_authorizations
            || payload > limits.max_transparent_payload_bytes
            || evidence > 1
            || length > limits.max_body_bytes
            || mass > mass_rules.max_payload_mass
        {
            return Err(CompactWorkError::Invalid);
        }
        let ids: Vec<&[u8]> = self
            .transactions
            .iter()
            .map(|tx| tx.witness_id.as_bytes().as_slice())
            .collect();
        let payload_root = collection_root(PAYLOAD_COLLECTION_DOMAIN, &ids)
            .map_err(|_| CompactWorkError::Invalid)?;
        if payload_root != header.payload_root()
            || mass != header.payload_mass()
            || length != header.payload_length() as usize
        {
            return Err(CompactWorkError::Invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/compact_work.rs"]
mod tests;
