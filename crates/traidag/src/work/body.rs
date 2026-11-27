use super::{ParentSet, ParentSetError, WorkHeader, WorkMassError, WorkMassRules};
use crate::{Decoder, Encoder};
use crate::{
    PAYLOAD_COLLECTION_DOMAIN, TransactionError, TransactionLimits, TransactionType,
    WireTransaction, collection_root,
};
use std::collections::BTreeSet;
use tenrai_primitives::Hash384;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkBodyLimits {
    pub max_body_bytes: usize,
    pub max_transactions: u32,
    pub max_authorizations: u32,
    pub max_transparent_payload_bytes: usize,
    pub transaction_limits: TransactionLimits,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkBody {
    parents: ParentSet,
    transactions: Vec<WireTransaction>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WorkBodyError {
    #[error("work body exceeds the manifest byte limit")]
    BodyTooLarge,
    #[error("work body encoding is not canonical")]
    NonCanonicalEncoding,
    #[error("work body has too many transactions")]
    TooManyTransactions,
    #[error("work body exceeds the authorization limit")]
    TooManyAuthorizations,
    #[error("work body exceeds the transparent payload limit")]
    TransparentPayloadTooLarge,
    #[error("work body contains more than one bounded equivocation proof")]
    TooManyEvidence,
    #[error("work body repeats a transaction ID")]
    DuplicateTransaction,
    #[error(
        "work body contains the inputs of a private ENTER, which only the private lane executes"
    )]
    PrivateEnterTransaction,
    #[error("work body parent root does not match the header")]
    ParentsRootMismatch,
    #[error("work body payload root does not match the header")]
    PayloadRootMismatch,
    #[error("work body length does not match the header")]
    PayloadLengthMismatch,
    #[error("work body mass does not match the header")]
    PayloadMassMismatch,
    #[error("work body contains a transaction for another chain")]
    TransactionChainMismatch,
    #[error("work block references itself as a parent")]
    SelfParent,
    #[error(transparent)]
    Parents(#[from] ParentSetError),
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    #[error(transparent)]
    Mass(#[from] WorkMassError),
}

impl WorkBody {
    pub fn new(
        parents: ParentSet,
        transactions: Vec<WireTransaction>,
        limits: WorkBodyLimits,
    ) -> Result<Self, WorkBodyError> {
        let body = Self {
            parents,
            transactions,
        };
        body.validate(limits)?;
        Ok(body)
    }

    pub fn from_bytes(bytes: &[u8], limits: WorkBodyLimits) -> Result<Self, WorkBodyError> {
        if bytes.len() > limits.max_body_bytes {
            return Err(WorkBodyError::BodyTooLarge);
        }
        let mut decoder = Decoder::new(bytes);
        let parents = ParentSet::decode(&mut decoder)?;
        let transaction_count = decoder.u32().map_err(TransactionError::from)?;
        if transaction_count > limits.max_transactions {
            return Err(WorkBodyError::TooManyTransactions);
        }
        let capacity =
            usize::try_from(transaction_count).map_err(|_| WorkBodyError::TooManyTransactions)?;
        if capacity > decoder.remaining() / 4 {
            return Err(WorkBodyError::NonCanonicalEncoding);
        }
        let mut transactions = Vec::with_capacity(capacity);
        for _ in 0..transaction_count {
            let length = usize::try_from(decoder.u32().map_err(TransactionError::from)?)
                .map_err(|_| WorkBodyError::BodyTooLarge)?;
            if length > limits.transaction_limits.max_wire_bytes {
                return Err(WorkBodyError::BodyTooLarge);
            }
            transactions.push(WireTransaction::from_bytes(
                decoder.bytes(length).map_err(TransactionError::from)?,
                limits.transaction_limits,
            )?);
        }
        decoder
            .ensure_finished()
            .map_err(TransactionError::from)
            .map_err(|_| WorkBodyError::NonCanonicalEncoding)?;
        Self::new(parents, transactions, limits)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        self.parents.encode(&mut encoder);
        encoder.u32(u32::try_from(self.transactions.len()).expect("validated transaction count"));
        for transaction in &self.transactions {
            let bytes = transaction.canonical_bytes();
            encoder.length_prefixed(&bytes);
        }
        encoder.finish()
    }

    pub fn parents_root(&self) -> Hash384 {
        self.parents.root()
    }

    pub fn payload_root(&self) -> Hash384 {
        let ids: Vec<Hash384> = self
            .transactions
            .iter()
            .map(WireTransaction::witness_id)
            .collect();
        let items: Vec<&[u8]> = ids.iter().map(|id| id.as_bytes().as_slice()).collect();
        collection_root(PAYLOAD_COLLECTION_DOMAIN, &items)
            .expect("bounded transaction count fits the collection root encoding")
    }

    pub fn validate_header(
        &self,
        header: &WorkHeader,
        mass_rules: WorkMassRules,
    ) -> Result<(), WorkBodyError> {
        if self.parents_root() != header.parents_root() {
            return Err(WorkBodyError::ParentsRootMismatch);
        }
        if self.payload_root() != header.payload_root() {
            return Err(WorkBodyError::PayloadRootMismatch);
        }
        if u32::try_from(self.encode().len()).ok() != Some(header.payload_length()) {
            return Err(WorkBodyError::PayloadLengthMismatch);
        }
        if header.payload_mass() != mass_rules.payload_mass(self)? {
            return Err(WorkBodyError::PayloadMassMismatch);
        }
        let block_id = header.block_id();
        if self.parents.as_slice().contains(&block_id) {
            return Err(WorkBodyError::SelfParent);
        }
        for transaction in &self.transactions {
            if transaction.body().chain_id() != header.chain_id() {
                return Err(WorkBodyError::TransactionChainMismatch);
            }
        }
        Ok(())
    }

    pub fn parents(&self) -> &ParentSet {
        &self.parents
    }

    pub fn transactions(&self) -> &[WireTransaction] {
        &self.transactions
    }

    pub fn validate(&self, limits: WorkBodyLimits) -> Result<(), WorkBodyError> {
        if self.transactions.len()
            > usize::try_from(limits.max_transactions)
                .map_err(|_| WorkBodyError::TooManyTransactions)?
        {
            return Err(WorkBodyError::TooManyTransactions);
        }
        let mut transaction_ids = BTreeSet::new();
        let mut authorizations = 0u32;
        let mut transparent_payload_bytes = 0usize;
        let mut evidence_count = 0u8;
        for transaction in &self.transactions {
            transaction
                .validate(limits.transaction_limits)
                .map_err(WorkBodyError::Transaction)?;
            authorizations = authorizations
                .checked_add(transaction.signature_check_count())
                .ok_or(WorkBodyError::TooManyAuthorizations)?;
            if authorizations > limits.max_authorizations {
                return Err(WorkBodyError::TooManyAuthorizations);
            }
            transparent_payload_bytes = transparent_payload_bytes
                .checked_add(transaction.body().payload().len())
                .ok_or(WorkBodyError::TransparentPayloadTooLarge)?;
            if transparent_payload_bytes > limits.max_transparent_payload_bytes {
                return Err(WorkBodyError::TransparentPayloadTooLarge);
            }
            if transaction.body().transaction_type() == TransactionType::Evidence {
                evidence_count = evidence_count
                    .checked_add(1)
                    .ok_or(WorkBodyError::TooManyEvidence)?;
                if evidence_count > 1 {
                    return Err(WorkBodyError::TooManyEvidence);
                }
            }
            // ENTER consumes its inputs through the private transition so it creates the notes.
            if matches!(
                transaction.body().transaction_type(),
                TransactionType::PrivateEnter | TransactionType::PrivateRegister
            ) {
                return Err(WorkBodyError::PrivateEnterTransaction);
            }
            if !transaction_ids.insert(transaction.transaction_id()) {
                return Err(WorkBodyError::DuplicateTransaction);
            }
        }
        let encoded_length = self.encode().len();
        if u32::try_from(encoded_length).is_err() || encoded_length > limits.max_body_bytes {
            return Err(WorkBodyError::BodyTooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/body.rs"]
mod tests;
