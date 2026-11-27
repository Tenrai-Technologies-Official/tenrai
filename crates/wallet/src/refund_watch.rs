//! Authenticated local instructions for refunding one known HTLC output.
//!
//! These records grant no authority to an API server. The daemon still needs an
//! unlocked wallet, a fresh authenticated funding proof and the selected rules.

use crate::{AddressBranch, DerivationPath, Rules, SigningPurpose, Wallet, WalletError};
use tenrai_auth::{MlDsa65PublicKey, MlDsa65Signature};
use tenrai_primitives::{
    AddressNetwork, Hash384, NATIVE_LOCK_MIN_PROTOCOL_VERSION, NativeBranch, NativeLock, SpendLock,
    sha384_domain_hash,
};
use tenrai_wire::{
    AnchorInput, CanonicalDecodeError, Decoder, Encoder, MLDSA65_SIGNATURE_BYTES, OutPoint,
    TransactionLimits, TransactionType, WireTransaction, Witness, verify_input_authorizations,
};
use thiserror::Error;

/// Exactly one ordinary payment input/output and an inline HTLC refund witness.
pub const MAX_REFUND_WATCH_WIRE_BYTES: usize = 5_634;
pub const MAX_REFUND_WATCH_ATTEMPTS: u8 = 8;
pub const REFUND_WATCH_CONTEXT: &[u8] = b"TRAI/WALLET/REFUND-WATCH/1";
const MAGIC: &[u8] = b"TRAI_RFW1";
const SCHEMA: u8 = 1;
const MAX_RECORD_BYTES: usize = MAX_REFUND_WATCH_WIRE_BYTES + 6_000;
const INTENT_DOMAIN: &[u8] = b"TRAI_REFUND_WATCH_INTENT_V1";
const RECORD_DOMAIN: &[u8] = b"TRAI_REFUND_WATCH_RECORD_V1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefundWatchIntent {
    pub network: AddressNetwork,
    pub genesis_id: Hash384,
    pub chain_id: Hash384,
    pub params_hash: Hash384,
    pub protocol_version: u16,
    pub outpoint: OutPoint,
    pub descriptor: NativeLock,
    pub path: DerivationPath,
    pub amount: u128,
    pub created_height: u64,
    pub max_fee: u128,
    pub nonce: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RefundWatchRecord {
    Enroll {
        intent: RefundWatchIntent,
    },
    Prepared {
        intent: RefundWatchIntent,
        attempt: u8,
        wire: Vec<u8>,
    },
    Cancel {
        intent: RefundWatchIntent,
        attempt: u8,
        wire: Option<Vec<u8>>,
    },
}

/// Private fields ensure canonical serialization only exposes validated records.
#[derive(Clone)]
pub struct SignedRefundWatchRecord {
    record: RefundWatchRecord,
    public_key: Box<[u8; 1_952]>,
    signature: Box<[u8; MLDSA65_SIGNATURE_BYTES]>,
}

impl std::fmt::Debug for SignedRefundWatchRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedRefundWatchRecord")
            .field("intent_id", &self.intent_id())
            .field("attempt", &self.record.attempt())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Error)]
pub enum RefundWatchError {
    #[error("invalid refund-watch intent: {0}")]
    Intent(&'static str),
    #[error("invalid refund-watch record")]
    Malformed,
    #[error("refund-watch signer does not own the descriptor refund branch")]
    Owner,
    #[error("refund-watch authorization signature is invalid")]
    Signature,
    #[error("invalid refund-watch pending transaction: {0}")]
    Pending(&'static str),
    #[error("refund-watch pending transaction does not match the selected rules")]
    Rules,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
    #[error(transparent)]
    Wallet(#[from] WalletError),
}

impl RefundWatchIntent {
    pub fn validate(&self) -> Result<(), RefundWatchError> {
        if self.genesis_id == Hash384::ZERO
            || self.chain_id == Hash384::ZERO
            || self.params_hash == Hash384::ZERO
            || self.outpoint.transaction_id == Hash384::ZERO
        {
            return Err(RefundWatchError::Intent("zero chain or output identity"));
        }
        if self.protocol_version < NATIVE_LOCK_MIN_PROTOCOL_VERSION {
            return Err(RefundWatchError::Intent("native locks are not activated"));
        }
        self.descriptor
            .validate()
            .map_err(|_| RefundWatchError::Intent("descriptor"))?;
        if !matches!(self.descriptor, NativeLock::Htlc { .. }) {
            return Err(RefundWatchError::Intent(
                "only HTLC refunds can be automated",
            ));
        }
        if self.amount == 0 || self.max_fee == 0 || self.max_fee >= self.amount {
            return Err(RefundWatchError::Intent(
                "fee cap must leave a positive refund",
            ));
        }
        Ok(())
    }

    /// Destination is fixed to the refund owner; no mutable payee is accepted.
    pub fn destination(&self) -> Result<SpendLock, RefundWatchError> {
        self.validate()?;
        match self.descriptor {
            NativeLock::Htlc { refund, .. } => Ok(refund),
            _ => Err(RefundWatchError::Intent(
                "only HTLC refunds can be automated",
            )),
        }
    }

    pub fn intent_id(&self) -> Hash384 {
        let mut encoder = Encoder::default();
        self.encode(&mut encoder);
        sha384_domain_hash(INTENT_DOMAIN, &[&encoder.finish()])
    }

    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(SCHEMA);
        encoder.u8(match self.network {
            AddressNetwork::Mainnet => 0,
            AddressNetwork::Testnet => 1,
            AddressNetwork::Development => 2,
        });
        encoder.hash384(self.genesis_id);
        encoder.hash384(self.chain_id);
        encoder.hash384(self.params_hash);
        encoder.u16(self.protocol_version);
        self.outpoint.encode(encoder);
        encoder.length_prefixed(&self.descriptor.canonical_bytes());
        encoder.u32(self.path.account());
        encoder.u8(match self.path.branch() {
            AddressBranch::Receive => 0,
            AddressBranch::Change => 1,
        });
        encoder.u32(self.path.index());
        encoder.u128(self.amount);
        encoder.u64(self.created_height);
        encoder.u128(self.max_fee);
        encoder.bytes(&self.nonce);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, RefundWatchError> {
        if decoder.u8()? != SCHEMA {
            return Err(RefundWatchError::Malformed);
        }
        let network = match decoder.u8()? {
            0 => AddressNetwork::Mainnet,
            1 => AddressNetwork::Testnet,
            2 => AddressNetwork::Development,
            _ => return Err(RefundWatchError::Malformed),
        };
        let genesis_id = decoder.hash384()?;
        let chain_id = decoder.hash384()?;
        let params_hash = decoder.hash384()?;
        let protocol_version = decoder.u16()?;
        let outpoint = OutPoint::decode(decoder)?;
        let descriptor = NativeLock::from_bytes(decoder.length_prefixed(124)?)
            .map_err(|_| RefundWatchError::Malformed)?;
        let account = decoder.u32()?;
        let branch = match decoder.u8()? {
            0 => AddressBranch::Receive,
            1 => AddressBranch::Change,
            _ => return Err(RefundWatchError::Malformed),
        };
        let path = DerivationPath::new(account, branch, decoder.u32()?)?;
        let intent = Self {
            network,
            genesis_id,
            chain_id,
            params_hash,
            protocol_version,
            outpoint,
            descriptor,
            path,
            amount: decoder.u128()?,
            created_height: decoder.u64()?,
            max_fee: decoder.u128()?,
            nonce: decoder.fixed()?,
        };
        intent.validate()?;
        Ok(intent)
    }
}

impl RefundWatchRecord {
    pub fn intent(&self) -> &RefundWatchIntent {
        match self {
            Self::Enroll { intent }
            | Self::Prepared { intent, .. }
            | Self::Cancel { intent, .. } => intent,
        }
    }

    pub fn attempt(&self) -> u8 {
        match self {
            Self::Enroll { .. } => 0,
            Self::Prepared { attempt, .. } | Self::Cancel { attempt, .. } => *attempt,
        }
    }

    pub fn wire(&self) -> Option<&[u8]> {
        match self {
            Self::Enroll { .. } => None,
            Self::Prepared { wire, .. } => Some(wire),
            Self::Cancel { wire, .. } => wire.as_deref(),
        }
    }

    fn validate(&self) -> Result<(), RefundWatchError> {
        self.intent().validate()?;
        let valid_attempt = match self {
            Self::Enroll { .. } => true,
            Self::Prepared { attempt, .. } => (1..=MAX_REFUND_WATCH_ATTEMPTS).contains(attempt),
            Self::Cancel { attempt, wire, .. } => match wire {
                None => *attempt == 0,
                Some(_) => (1..=MAX_REFUND_WATCH_ATTEMPTS).contains(attempt),
            },
        };
        if !valid_attempt {
            return Err(RefundWatchError::Malformed);
        }
        if let Some(wire) = self.wire() {
            checked_wire(self.intent(), wire)?;
        }
        Ok(())
    }

    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.bytes(MAGIC);
        encoder.u8(match self {
            Self::Enroll { .. } => 0,
            Self::Prepared { .. } => 1,
            Self::Cancel { .. } => 2,
        });
        self.intent().encode(&mut encoder);
        encoder.u8(self.attempt());
        encoder.length_prefixed(self.wire().unwrap_or_default());
        encoder.finish()
    }

    fn message(&self) -> Hash384 {
        sha384_domain_hash(RECORD_DOMAIN, &[&self.unsigned_bytes()])
    }
}

impl SignedRefundWatchRecord {
    pub fn record(&self) -> &RefundWatchRecord {
        &self.record
    }
    pub fn intent(&self) -> &RefundWatchIntent {
        self.record.intent()
    }
    pub fn intent_id(&self) -> Hash384 {
        self.intent().intent_id()
    }
    pub fn wire(&self) -> Option<&[u8]> {
        self.record.wire()
    }

    /// Decodes the authenticated identical pending wire for its ID, expiry and
    /// reconciliation. This does not establish current finality or availability.
    pub fn pending_transaction(&self) -> Result<Option<WireTransaction>, RefundWatchError> {
        self.verify()?;
        self.wire()
            .map(|wire| checked_wire(self.intent(), wire))
            .transpose()
    }

    pub fn verify(&self) -> Result<(), RefundWatchError> {
        self.record.validate()?;
        if SpendLock::for_mldsa65(&self.public_key) != self.intent().destination()? {
            return Err(RefundWatchError::Owner);
        }
        MlDsa65PublicKey::from_bytes(*self.public_key)
            .verify(
                self.record.message().as_bytes(),
                REFUND_WATCH_CONTEXT,
                &MlDsa65Signature::from_bytes(*self.signature),
            )
            .map_err(|_| RefundWatchError::Signature)
    }

    /// Checks current transaction rules; the caller also pins genesis/params and
    /// authenticates a fresh finalized proof for this precise funding output.
    pub fn verify_prepared(&self, rules: &Rules) -> Result<(), RefundWatchError> {
        self.verify()?;
        if let Some(wire) = self.wire() {
            let transaction = checked_wire(self.intent(), wire)?;
            if rules.network != self.intent().network
                || rules.chain_id() != self.intent().chain_id
                || rules.protocol_version() != self.intent().protocol_version
                || transaction.body().rules_hash() != rules.rules_hash()
            {
                return Err(RefundWatchError::Rules);
            }
            transaction
                .validate(rules.wire_limits())
                .map_err(|_| RefundWatchError::Rules)?;
            let mass = rules
                .mass_rules()
                .mass(&transaction)
                .map_err(|_| RefundWatchError::Rules)?;
            let minimum = u128::from(mass)
                .checked_mul(rules.minimum_fee_per_mass())
                .ok_or(RefundWatchError::Rules)?;
            let fee = self.intent().amount - transaction.body().outputs()[0].amount;
            if mass > rules.max_transaction_mass() || fee < minimum {
                return Err(RefundWatchError::Rules);
            }
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = self.record.unsigned_bytes();
        bytes.extend_from_slice(self.public_key.as_ref());
        bytes.extend_from_slice(self.signature.as_ref());
        bytes
    }

    /// No keys or passwords are decoded here. Only a bounded signed instruction
    /// and, for an existing attempt, the identical already-authorized wire.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RefundWatchError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(RefundWatchError::Malformed);
        }
        let mut decoder = Decoder::new(bytes);
        if decoder.bytes(MAGIC.len())? != MAGIC {
            return Err(RefundWatchError::Malformed);
        }
        let action = decoder.u8()?;
        let intent = RefundWatchIntent::decode(&mut decoder)?;
        let attempt = decoder.u8()?;
        let wire = decoder
            .length_prefixed(MAX_REFUND_WATCH_WIRE_BYTES)?
            .to_vec();
        let record = match action {
            0 if attempt == 0 && wire.is_empty() => RefundWatchRecord::Enroll { intent },
            1 => RefundWatchRecord::Prepared {
                intent,
                attempt,
                wire,
            },
            2 => RefundWatchRecord::Cancel {
                intent,
                attempt,
                wire: if wire.is_empty() { None } else { Some(wire) },
            },
            _ => return Err(RefundWatchError::Malformed),
        };
        let signed = Self {
            record,
            public_key: Box::new(decoder.fixed()?),
            signature: Box::new(decoder.fixed()?),
        };
        decoder.ensure_finished()?;
        signed.verify()?;
        Ok(signed)
    }
}

impl Wallet {
    /// Authorizes only a typed HTLC refund instruction owned by the selected key.
    /// Address-proof, spend and validator signatures cannot authorize these records.
    pub fn authorize_refund_watch(
        &self,
        record: &RefundWatchRecord,
    ) -> Result<SignedRefundWatchRecord, RefundWatchError> {
        record.validate()?;
        if self.lock_at(record.intent().path)? != record.intent().destination()? {
            return Err(RefundWatchError::Owner);
        }
        let (key, signature) = self.sign_at(
            record.intent().path,
            record.message().as_bytes(),
            SigningPurpose::RefundWatch,
        )?;
        let signed = SignedRefundWatchRecord {
            record: record.clone(),
            public_key: Box::new(key.to_bytes()),
            signature: Box::new(signature),
        };
        signed.verify()?;
        Ok(signed)
    }
}

fn checked_wire(
    intent: &RefundWatchIntent,
    wire: &[u8],
) -> Result<WireTransaction, RefundWatchError> {
    let reject = RefundWatchError::Pending;
    let transaction = WireTransaction::from_bytes(
        wire,
        TransactionLimits {
            max_wire_bytes: MAX_REFUND_WATCH_WIRE_BYTES,
            max_inputs: 1,
            max_outputs: 1,
            max_operation_bytes: 0,
            max_witnesses: 1,
            max_signature_checks: 1,
        },
    )
    .map_err(|_| reject("noncanonical or oversized wire"))?;
    let body = transaction.body();
    if body.protocol_version() != intent.protocol_version
        || body.chain_id() != intent.chain_id
        || body.transaction_type() != TransactionType::Payment
        || body.operation().is_some()
        || !body.payload().is_empty()
        || body.inputs() != [intent.outpoint]
        || body.outputs().len() != 1
        || body.outputs()[0].lock != intent.destination()?
        || body.valid_from_height() <= intent.created_height
    {
        return Err(reject(
            "transaction does not match the authorized output and destination",
        ));
    }
    let Some(fee) = intent.amount.checked_sub(body.outputs()[0].amount) else {
        return Err(reject("refund exceeds its funding amount"));
    };
    if fee > intent.max_fee {
        return Err(reject("fee exceeds its authorized cap"));
    }
    match transaction.witnesses() {
        [
            Witness::Native {
                descriptor,
                branch: NativeBranch::Refund,
                preimage,
                ..
            },
        ] if *descriptor == intent.descriptor && preimage.is_empty() => {}
        _ => {
            return Err(reject(
                "only the empty-preimage refund branch is authorized",
            ));
        }
    }
    verify_input_authorizations(
        &transaction,
        &[AnchorInput {
            amount: intent.amount,
            lock: intent.descriptor.lock(),
        }],
    )
    .map_err(|_| reject("funding authorization or refund height"))?;
    Ok(transaction)
}

#[cfg(test)]
mod tests;
