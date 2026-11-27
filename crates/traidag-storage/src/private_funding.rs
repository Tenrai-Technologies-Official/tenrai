//! Local display receipts for public funding executed in a private cut, without a work block.

use crate::{CompactTransaction, CompactWorkError};
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, SpendLock};
use tenrai_traidag::{
    Decoder, Encoder, NativeOperation, PaymentRules, RuleSchedule, TransactionType,
    WireTransaction,
    tsp2::{
        class_frame::Tsp2EnterFrame,
        cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId},
        registration_frame::{Tsp2RegistrationFrame, tsp2_registration_transaction_limits},
    },
};

const VERSION: u16 = 1;
const MAX_FACT_BYTES: usize = (64 << 10) + 4096;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateFundingSource {
    Enter {
        statement_digest: Hash384,
    },
    Registration {
        frame_id: Hash384,
        authorization_id: Hash384,
        owner: SpendLock,
    },
}

/// The item ID is an opaque local validation receipt after its canonical frame is pruned.
/// This record never authorizes a spend, replaces a proof or authenticates missing signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivateFundingFacts {
    height: u64,
    source: PrivateFundingSource,
    transaction: CompactTransaction,
    input_total: u128,
    fee_atoms: u128,
}

impl PrivateFundingSource {
    pub fn item(self) -> Tsp2ItemId {
        match self {
            Self::Enter { statement_digest } => Tsp2ItemId::Statement(Tsp2StatementId {
                class: Tsp2StatementClass::Enter,
                digest: statement_digest,
            }),
            Self::Registration { frame_id, .. } => Tsp2ItemId::Registration(frame_id),
        }
    }
    pub fn execution_id(self) -> Hash384 {
        match self {
            Self::Enter { statement_digest } => statement_digest,
            Self::Registration { frame_id, .. } => frame_id,
        }
    }
}

impl PrivateFundingFacts {
    pub(crate) fn from_validated(
        height: u64,
        source: PrivateFundingSource,
        transaction: &WireTransaction,
        input_total: u128,
        fee_atoms: u128,
        rules: RuleSchedule,
    ) -> Result<Self, CompactWorkError> {
        let ledger = rules.at(height).execution_rules().ledger();
        let mass = ledger
            .mass_rules()
            .mass(transaction)
            .map_err(|_| CompactWorkError::Invalid)?;
        let value = Self {
            height,
            source,
            transaction: CompactTransaction::from_wire(transaction, mass)?,
            input_total,
            fee_atoms,
        };
        value.require_shape(rules)?;
        Ok(value)
    }

    pub const fn height(&self) -> u64 {
        self.height
    }
    pub const fn source(&self) -> PrivateFundingSource {
        self.source
    }
    pub const fn transaction(&self) -> &CompactTransaction {
        &self.transaction
    }
    pub const fn input_total(&self) -> u128 {
        self.input_total
    }
    pub const fn fee_atoms(&self) -> u128 {
        self.fee_atoms
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Encoder::default();
        out.u16(VERSION);
        out.u64(self.height);
        match self.source {
            PrivateFundingSource::Enter { statement_digest } => {
                out.u8(0);
                out.hash384(statement_digest);
            }
            PrivateFundingSource::Registration {
                frame_id,
                authorization_id,
                owner,
            } => {
                out.u8(1);
                out.hash384(frame_id);
                out.hash384(authorization_id);
                out.bytes(owner.as_bytes());
            }
        }
        out.bytes(&self.input_total.to_be_bytes());
        out.bytes(&self.fee_atoms.to_be_bytes());
        out.length_prefixed(&self.transaction.encode_record());
        out.finish()
    }

    pub(crate) fn decode(bytes: &[u8], rules: RuleSchedule) -> Result<Self, CompactWorkError> {
        if bytes.len() > MAX_FACT_BYTES {
            return Err(CompactWorkError::Invalid);
        }
        let mut input = Decoder::new(bytes);
        if input.u16()? != VERSION {
            return Err(CompactWorkError::Invalid);
        }
        let height = input.u64()?;
        let source = match input.u8()? {
            0 => PrivateFundingSource::Enter {
                statement_digest: input.hash384()?,
            },
            1 => PrivateFundingSource::Registration {
                frame_id: input.hash384()?,
                authorization_id: input.hash384()?,
                owner: SpendLock::from_bytes(input.fixed::<SPEND_LOCK_BYTES>()?)
                    .map_err(|_| CompactWorkError::Invalid)?,
            },
            _ => return Err(CompactWorkError::Invalid),
        };
        let input_total = u128::from_be_bytes(input.fixed::<16>()?);
        let fee_atoms = u128::from_be_bytes(input.fixed::<16>()?);
        let length = input.u32()? as usize;
        if length > MAX_FACT_BYTES {
            return Err(CompactWorkError::Invalid);
        }
        let limits = rules
            .at(height)
            .execution_rules()
            .ledger()
            .transaction_limits();
        let limits = match source {
            PrivateFundingSource::Enter { .. } => limits,
            PrivateFundingSource::Registration { .. } => {
                tsp2_registration_transaction_limits(limits)
            }
        };
        let transaction = CompactTransaction::decode_record(input.bytes(length)?, limits)?;
        input.ensure_finished()?;
        let value = Self {
            height,
            source,
            transaction,
            input_total,
            fee_atoms,
        };
        value.require_shape(rules)?;
        if value.encode() != bytes {
            return Err(CompactWorkError::Invalid);
        }
        Ok(value)
    }

    fn require_shape(&self, rules: RuleSchedule) -> Result<(), CompactWorkError> {
        let body = self.transaction.body();
        let execution = rules.at(self.height).execution_rules();
        self.transaction
            .require_mass(execution.ledger().mass_rules())?;
        if body.chain_id() != execution.chain_id()
            || !(body.valid_from_height()..=body.valid_until_height()).contains(&self.height)
            || self.input_total == 0
            || self.fee_atoms > self.input_total
        {
            return Err(CompactWorkError::Invalid);
        }
        match self.source {
            PrivateFundingSource::Enter { statement_digest } => {
                if body.transaction_type() != TransactionType::PrivateEnter
                    || !body.outputs().is_empty()
                    || PaymentRules::from_execution_rules(execution)
                        .signed_ledger_hash(body.protocol_version())
                        != Some(body.rules_hash())
                    || !matches!(body.operation(), Some(NativeOperation::PrivateEnter { statement_digest: id })
                        if *id == statement_digest)
                {
                    return Err(CompactWorkError::Invalid);
                }
            }
            PrivateFundingSource::Registration {
                authorization_id,
                owner,
                ..
            } => {
                if owner == SpendLock::BURN
                    || body.protocol_version() != execution.protocol_version()
                    || body.rules_hash() != execution.ledger().hash()
                    || body.transaction_type() != TransactionType::PrivateRegister
                    || !matches!(body.operation(), Some(NativeOperation::PrivateRegister { authorization_id: id })
                        if *id == authorization_id)
                {
                    return Err(CompactWorkError::Invalid);
                }
                let outputs = body
                    .outputs()
                    .iter()
                    .try_fold(0u128, |sum, out| sum.checked_add(out.amount))
                    .ok_or(CompactWorkError::Invalid)?;
                if self.input_total.checked_sub(outputs) != Some(self.fee_atoms) {
                    return Err(CompactWorkError::Invalid);
                }
            }
        }
        Ok(())
    }

    /// If canonical bytes are retained, bind their full receipt and public fields before serving.
    pub fn canonical_transaction(
        &self,
        bytes: &[u8],
        rules: RuleSchedule,
    ) -> Result<WireTransaction, CompactWorkError> {
        let profile = rules.at(self.height);
        let limits = PaymentRules::from_execution_rules(profile.execution_rules())
            .ledger()
            .transaction_limits();
        let transaction = match self.source {
            PrivateFundingSource::Enter { statement_digest } => {
                let private = profile
                    .tsp2_parameters()
                    .private_profile()
                    .ok_or(CompactWorkError::Invalid)?;
                let frame =
                    Tsp2EnterFrame::from_canonical_bytes(bytes, private.max_proof_bytes(), limits)
                        .map_err(|_| CompactWorkError::Invalid)?;
                if frame.statement().digest() != statement_digest
                    || frame.statement().prefix().fee_atoms != self.fee_atoms
                    || frame.statement().entered_atoms() != self.input_total
                {
                    return Err(CompactWorkError::Invalid);
                }
                frame.inputs().clone()
            }
            PrivateFundingSource::Registration {
                frame_id,
                authorization_id,
                owner,
            } => {
                let frame = Tsp2RegistrationFrame::from_canonical_bytes(bytes, limits)
                    .map_err(|_| CompactWorkError::Invalid)?;
                if frame.id() != frame_id
                    || frame.authorization().id() != authorization_id
                    || frame.authorization().owner() != owner
                {
                    return Err(CompactWorkError::Invalid);
                }
                frame.funding().clone()
            }
        };
        let mass = profile
            .execution_rules()
            .ledger()
            .mass_rules()
            .mass(&transaction)
            .map_err(|_| CompactWorkError::Invalid)?;
        if CompactTransaction::from_wire(&transaction, mass)? != self.transaction {
            return Err(CompactWorkError::Invalid);
        }
        Ok(transaction)
    }
}
