//! Transaction body and native-operation encoding.

use super::{
    EquivocationEvidence, OpaquePayload, OutPoint, TransactionError, TransactionLimits, TxOutput,
};
use crate::{Decoder, Encoder, ValidatorOverlayEndpoint};
use std::collections::BTreeSet;
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS,
    sha384_domain_hash,
};

mod decode;
pub use decode::*;

pub const TX_ID_DOMAIN: &[u8] = b"TRAI_TX_V1";
pub const SPEND_DOMAIN: &[u8] = b"TRAI_SPEND_V1";
pub const OPERATION_AUTH_DOMAIN: &[u8] = b"TRAI_OPAUTH_V1";
pub const PROOF_OF_POSSESSION_DOMAIN: &[u8] = b"TRAI_POP_V1";
pub const VALIDATOR_HEARTBEAT_DOMAIN: &[u8] = b"TRAI_VALIDATOR_HEARTBEAT_V1";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum TransactionType {
    Payment = 0,
    Register = 1,
    Bond = 2,
    Exit = 3,
    Unbond = 4,
    Withdraw = 5,
    Rotate = 6,
    RewardLock = 7,
    Evidence = 8,
    Heartbeat = 9,
    Commission = 10,
    Endpoint = 11,
    /// The transparent inputs of a TSP-2 ENTER: valid only inside the private lane of a cut, with
    /// its ENTER statement, capsules and proof (`protocol/tsp2-enter-exit.md`).
    PrivateEnter = 12,
    /// Sponsor-funded recipient publication, executable only with its private registration frame.
    PrivateRegister = 13,
}

impl TransactionType {
    fn from_byte(value: u8) -> Result<Self, TransactionError> {
        match value {
            0 => Ok(Self::Payment),
            1 => Ok(Self::Register),
            2 => Ok(Self::Bond),
            3 => Ok(Self::Exit),
            4 => Ok(Self::Unbond),
            5 => Ok(Self::Withdraw),
            6 => Ok(Self::Rotate),
            7 => Ok(Self::RewardLock),
            8 => Ok(Self::Evidence),
            9 => Ok(Self::Heartbeat),
            10 => Ok(Self::Commission),
            11 => Ok(Self::Endpoint),
            12 => Ok(Self::PrivateEnter),
            13 => Ok(Self::PrivateRegister),
            _ => Err(TransactionError::UnsupportedType),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeOperation {
    Register {
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        owner_lock: SpendLock,
        reward_lock: SpendLock,
        self_bond_amount: u128,
        commission_bps: u16,
    },
    Bond {
        validator_id: Hash384,
        owner_lock: SpendLock,
        reward_lock: SpendLock,
        amount: u128,
    },
    Exit {
        validator_id: Hash384,
        expected_owner_nonce: u64,
    },
    Unbond {
        position_id: Hash384,
        expected_position_nonce: u64,
    },
    Withdraw {
        position_id: Hash384,
        expected_position_nonce: u64,
    },
    Rotate {
        validator_id: Hash384,
        expected_owner_nonce: u64,
        new_consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
    },
    Commission {
        validator_id: Hash384,
        expected_owner_nonce: u64,
        commission_bps: u16,
    },
    Endpoint {
        validator_id: Hash384,
        expected_owner_nonce: u64,
        expected_consensus_key_version: u64,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
    },
    RewardLock {
        position_id: Hash384,
        expected_position_nonce: u64,
        new_reward_lock: SpendLock,
    },
    Evidence {
        evidence: EquivocationEvidence,
    },
    Heartbeat {
        validator_id: Hash384,
        expected_consensus_key_version: u64,
        expected_heartbeat_epoch: u64,
    },
    /// The digest of the ENTER statement the inputs pay for; the witnesses sign it with the body.
    PrivateEnter {
        statement_digest: Hash384,
    },
    PrivateRegister {
        authorization_id: Hash384,
    },
}

impl NativeOperation {
    pub const fn transaction_type(&self) -> TransactionType {
        match self {
            Self::Register { .. } => TransactionType::Register,
            Self::Bond { .. } => TransactionType::Bond,
            Self::Exit { .. } => TransactionType::Exit,
            Self::Unbond { .. } => TransactionType::Unbond,
            Self::Withdraw { .. } => TransactionType::Withdraw,
            Self::Rotate { .. } => TransactionType::Rotate,
            Self::Commission { .. } => TransactionType::Commission,
            Self::Endpoint { .. } => TransactionType::Endpoint,
            Self::RewardLock { .. } => TransactionType::RewardLock,
            Self::Evidence { .. } => TransactionType::Evidence,
            Self::Heartbeat { .. } => TransactionType::Heartbeat,
            Self::PrivateEnter { .. } => TransactionType::PrivateEnter,
            Self::PrivateRegister { .. } => TransactionType::PrivateRegister,
        }
    }

    pub const fn possession_public_key(&self) -> Option<&[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        match self {
            Self::Register {
                consensus_public_key,
                ..
            } => Some(consensus_public_key),
            Self::Rotate {
                new_consensus_public_key,
                ..
            }
            | Self::Endpoint {
                consensus_public_key: new_consensus_public_key,
                ..
            } => Some(new_consensus_public_key),
            _ => None,
        }
    }

    pub const fn embedded_signature_checks(&self) -> u32 {
        match self {
            Self::Evidence { .. } => 2,
            _ => 0,
        }
    }

    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Register {
                consensus_public_key,
                endpoint,
                owner_lock,
                reward_lock,
                self_bond_amount,
                commission_bps,
            } => {
                encoder.bytes(consensus_public_key);
                endpoint.encode(encoder);
                encoder.bytes(owner_lock.as_bytes());
                encoder.bytes(reward_lock.as_bytes());
                encoder.u128(*self_bond_amount);
                encoder.u16(*commission_bps);
            }
            Self::Bond {
                validator_id,
                owner_lock,
                reward_lock,
                amount,
            } => {
                encoder.hash384(*validator_id);
                encoder.bytes(owner_lock.as_bytes());
                encoder.bytes(reward_lock.as_bytes());
                encoder.u128(*amount);
            }
            Self::Exit {
                validator_id,
                expected_owner_nonce,
            } => {
                encoder.hash384(*validator_id);
                encoder.u64(*expected_owner_nonce);
            }
            Self::Unbond {
                position_id,
                expected_position_nonce,
            }
            | Self::Withdraw {
                position_id,
                expected_position_nonce,
            } => {
                encoder.hash384(*position_id);
                encoder.u64(*expected_position_nonce);
            }
            Self::Rotate {
                validator_id,
                expected_owner_nonce,
                new_consensus_public_key,
                endpoint,
            } => {
                encoder.hash384(*validator_id);
                encoder.u64(*expected_owner_nonce);
                encoder.bytes(new_consensus_public_key);
                endpoint.encode(encoder);
            }
            Self::Commission {
                validator_id,
                expected_owner_nonce,
                commission_bps,
            } => {
                encoder.hash384(*validator_id);
                encoder.u64(*expected_owner_nonce);
                encoder.u16(*commission_bps);
            }
            Self::Endpoint {
                validator_id,
                expected_owner_nonce,
                expected_consensus_key_version,
                consensus_public_key,
                endpoint,
            } => {
                encoder.hash384(*validator_id);
                encoder.u64(*expected_owner_nonce);
                encoder.u64(*expected_consensus_key_version);
                encoder.bytes(consensus_public_key);
                endpoint.encode(encoder);
            }
            Self::RewardLock {
                position_id,
                expected_position_nonce,
                new_reward_lock,
            } => {
                encoder.hash384(*position_id);
                encoder.u64(*expected_position_nonce);
                encoder.bytes(new_reward_lock.as_bytes());
            }
            Self::Evidence { evidence } => evidence.encode(encoder),
            Self::Heartbeat {
                validator_id,
                expected_consensus_key_version,
                expected_heartbeat_epoch,
            } => {
                encoder.hash384(*validator_id);
                encoder.u64(*expected_consensus_key_version);
                encoder.u64(*expected_heartbeat_epoch);
            }
            Self::PrivateEnter { statement_digest } => encoder.hash384(*statement_digest),
            Self::PrivateRegister { authorization_id } => encoder.hash384(*authorization_id),
        }
    }

    fn decode(kind: TransactionType, bytes: &[u8]) -> Result<Option<Self>, TransactionError> {
        if kind == TransactionType::Payment {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(TransactionError::PaymentOperation)
            };
        }

        let mut decoder = Decoder::new(bytes);
        let operation = match kind {
            TransactionType::Register => Self::Register {
                consensus_public_key: decoder.fixed()?,
                endpoint: ValidatorOverlayEndpoint::decode(&mut decoder)
                    .map_err(|_| TransactionError::InvalidOperation)?,
                owner_lock: decode_lock(&mut decoder)?,
                reward_lock: decode_lock(&mut decoder)?,
                self_bond_amount: decoder.u128()?,
                commission_bps: decoder.u16()?,
            },
            TransactionType::Bond => Self::Bond {
                validator_id: decoder.hash384()?,
                owner_lock: decode_lock(&mut decoder)?,
                reward_lock: decode_lock(&mut decoder)?,
                amount: decoder.u128()?,
            },
            TransactionType::Exit => Self::Exit {
                validator_id: decoder.hash384()?,
                expected_owner_nonce: decoder.u64()?,
            },
            TransactionType::Unbond => Self::Unbond {
                position_id: decoder.hash384()?,
                expected_position_nonce: decoder.u64()?,
            },
            TransactionType::Withdraw => Self::Withdraw {
                position_id: decoder.hash384()?,
                expected_position_nonce: decoder.u64()?,
            },
            TransactionType::Rotate => Self::Rotate {
                validator_id: decoder.hash384()?,
                expected_owner_nonce: decoder.u64()?,
                new_consensus_public_key: decoder.fixed()?,
                endpoint: ValidatorOverlayEndpoint::decode(&mut decoder)
                    .map_err(|_| TransactionError::InvalidOperation)?,
            },
            TransactionType::Commission => Self::Commission {
                validator_id: decoder.hash384()?,
                expected_owner_nonce: decoder.u64()?,
                commission_bps: decoder.u16()?,
            },
            TransactionType::Endpoint => Self::Endpoint {
                validator_id: decoder.hash384()?,
                expected_owner_nonce: decoder.u64()?,
                expected_consensus_key_version: decoder.u64()?,
                consensus_public_key: decoder.fixed()?,
                endpoint: ValidatorOverlayEndpoint::decode(&mut decoder)
                    .map_err(|_| TransactionError::InvalidOperation)?,
            },
            TransactionType::RewardLock => Self::RewardLock {
                position_id: decoder.hash384()?,
                expected_position_nonce: decoder.u64()?,
                new_reward_lock: decode_lock(&mut decoder)?,
            },
            TransactionType::Evidence => Self::Evidence {
                evidence: EquivocationEvidence::decode(&mut decoder)?,
            },
            TransactionType::Heartbeat => Self::Heartbeat {
                validator_id: decoder.hash384()?,
                expected_consensus_key_version: decoder.u64()?,
                expected_heartbeat_epoch: decoder.u64()?,
            },
            TransactionType::PrivateEnter => Self::PrivateEnter {
                statement_digest: decoder.hash384()?,
            },
            TransactionType::PrivateRegister => Self::PrivateRegister {
                authorization_id: decoder.hash384()?,
            },
            TransactionType::Payment => unreachable!(),
        };
        decoder
            .ensure_finished()
            .map_err(|_| TransactionError::NonCanonicalEncoding)?;
        Ok(Some(operation))
    }

    fn validate(&self, limits: TransactionLimits) -> Result<(), TransactionError> {
        match self {
            Self::Register { endpoint, .. }
            | Self::Rotate { endpoint, .. }
            | Self::Endpoint { endpoint, .. } => endpoint
                .validate()
                .map_err(|_| TransactionError::InvalidOperation)?,
            _ => {}
        }
        match self {
            Self::Register {
                self_bond_amount, ..
            }
            | Self::Bond {
                amount: self_bond_amount,
                ..
            } if *self_bond_amount == 0 => Err(TransactionError::InvalidOperation),
            Self::Register { commission_bps, .. } | Self::Commission { commission_bps, .. }
                if *commission_bps > 10_000 =>
            {
                Err(TransactionError::InvalidOperation)
            }
            Self::Evidence { evidence } if !evidence.is_canonical() => {
                Err(TransactionError::InvalidOperation)
            }
            Self::PrivateEnter { statement_digest }
            | Self::PrivateRegister {
                authorization_id: statement_digest,
            } if *statement_digest == Hash384::ZERO => Err(TransactionError::InvalidOperation),
            _ => Ok(()),
        }?;
        let encoded_length = self.encoded_length()?;
        if u32::try_from(encoded_length).is_err() || encoded_length > limits.max_operation_bytes {
            return Err(TransactionError::OperationTooLarge);
        }
        Ok(())
    }

    fn encoded_length(&self) -> Result<usize, TransactionError> {
        match self {
            Self::Register { endpoint, .. } => (MLDSA65_PUBLIC_KEY_BYTES + 41 + 41 + 16 + 2)
                .checked_add(endpoint.encoded_len())
                .ok_or(TransactionError::OperationTooLarge),
            Self::Bond { .. } => Ok(48 + 41 + 41 + 16),
            Self::Exit { .. } | Self::Unbond { .. } | Self::Withdraw { .. } => Ok(48 + 8),
            Self::Rotate { endpoint, .. } => (48 + 8 + MLDSA65_PUBLIC_KEY_BYTES)
                .checked_add(endpoint.encoded_len())
                .ok_or(TransactionError::OperationTooLarge),
            Self::Commission { .. } => Ok(48 + 8 + 2),
            Self::Endpoint { endpoint, .. } => (48 + 8 + 8 + MLDSA65_PUBLIC_KEY_BYTES)
                .checked_add(endpoint.encoded_len())
                .ok_or(TransactionError::OperationTooLarge),
            Self::RewardLock { .. } => Ok(48 + 8 + 41),
            Self::Evidence { evidence } => Ok(evidence.encoded_len()),
            Self::Heartbeat { .. } => Ok(48 + 8 + 8),
            Self::PrivateEnter { .. } | Self::PrivateRegister { .. } => Ok(48),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransactionBody {
    protocol_version: u16,
    chain_id: Hash384,
    rules_hash: Hash384,
    transaction_type: TransactionType,
    valid_from_height: u64,
    valid_until_height: u64,
    inputs: Vec<OutPoint>,
    outputs: Vec<TxOutput>,
    payload: OpaquePayload,
    operation: Option<NativeOperation>,
}
