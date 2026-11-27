use crate::{CanonicalDecodeError, Decoder, OutPoint};
use tenrai_primitives::{Hash384, SPEND_LOCK_BYTES, SpendLock, sha384_domain_hash};
use thiserror::Error;

pub const UTXO_MAP_DOMAIN: &[u8] = b"TRAI_UTXO_MAP_V1";
pub const UTXO_MAP_KEY_DOMAIN: &[u8] = b"TRAI_UTXO_KEY_V1";
pub const UTXO_OUTPOINT_BYTES: usize = 52;
pub const UTXO_RECORD_BYTES: usize = UTXO_OUTPOINT_BYTES + 16 + SPEND_LOCK_BYTES + 8 + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum UtxoSource {
    Regular = 0,
    Genesis = 1,
    WorkReward = 2,
    StakeReward = 3,
    /// The output of a private EXIT, at the EXIT's statement digest.
    PrivateExit = 4,
}

impl UtxoSource {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_byte(value: u8) -> Result<Self, UtxoRecordError> {
        match value {
            0 => Ok(Self::Regular),
            1 => Ok(Self::Genesis),
            2 => Ok(Self::WorkReward),
            3 => Ok(Self::StakeReward),
            4 => Ok(Self::PrivateExit),
            _ => Err(UtxoRecordError::UnsupportedSource),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UtxoRecord {
    outpoint: OutPoint,
    amount: u128,
    lock: SpendLock,
    created_finalized_height: u64,
    source: UtxoSource,
}

impl UtxoRecord {
    pub fn new(
        outpoint: OutPoint,
        amount: u128,
        lock: SpendLock,
        created_finalized_height: u64,
        source: UtxoSource,
    ) -> Result<Self, UtxoRecordError> {
        if amount == 0 {
            return Err(UtxoRecordError::ZeroAmount);
        }
        if lock.validate().is_err() {
            return Err(UtxoRecordError::InvalidLock);
        }
        Ok(Self {
            outpoint,
            amount,
            lock,
            created_finalized_height,
            source,
        })
    }

    pub const fn outpoint(self) -> OutPoint {
        self.outpoint
    }

    pub const fn amount(self) -> u128 {
        self.amount
    }

    pub const fn lock(self) -> SpendLock {
        self.lock
    }

    pub const fn created_finalized_height(self) -> u64 {
        self.created_finalized_height
    }

    pub const fn source(self) -> UtxoSource {
        self.source
    }

    pub const fn subtotal(self) -> u128 {
        self.amount
    }

    pub fn map_key(self) -> Hash384 {
        utxo_map_key(self.outpoint)
    }

    pub fn leaf_commitment(self) -> Hash384 {
        let bytes = self.encode();
        let key = self.map_key();
        sha384_domain_hash(
            UTXO_MAP_DOMAIN,
            &[
                b"_LEAF",
                key.as_bytes(),
                &bytes,
                &self.subtotal().to_be_bytes(),
            ],
        )
    }

    pub fn encode(self) -> [u8; UTXO_RECORD_BYTES] {
        let mut bytes = [0; UTXO_RECORD_BYTES];
        bytes[..UTXO_OUTPOINT_BYTES].copy_from_slice(&outpoint_bytes(self.outpoint));
        bytes[UTXO_OUTPOINT_BYTES..UTXO_OUTPOINT_BYTES + 16]
            .copy_from_slice(&self.amount.to_be_bytes());
        let lock_offset = UTXO_OUTPOINT_BYTES + 16;
        bytes[lock_offset..lock_offset + SPEND_LOCK_BYTES].copy_from_slice(self.lock.as_bytes());
        let height_offset = lock_offset + SPEND_LOCK_BYTES;
        bytes[height_offset..height_offset + 8]
            .copy_from_slice(&self.created_finalized_height.to_be_bytes());
        bytes[height_offset + 8] = self.source.as_byte();
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, UtxoRecordError> {
        if bytes.len() != UTXO_RECORD_BYTES {
            return Err(UtxoRecordError::InvalidLength);
        }

        let mut decoder = Decoder::new(bytes);
        let outpoint = OutPoint::decode(&mut decoder)?;
        let amount = decoder.u128()?;
        let lock =
            SpendLock::from_bytes(decoder.fixed()?).map_err(|_| UtxoRecordError::InvalidLock)?;
        let created_finalized_height = decoder.u64()?;
        let source = UtxoSource::from_byte(decoder.u8()?)?;
        decoder.ensure_finished()?;
        Self::new(outpoint, amount, lock, created_finalized_height, source)
    }
}

pub fn utxo_map_key(outpoint: OutPoint) -> Hash384 {
    let bytes = outpoint_bytes(outpoint);
    sha384_domain_hash(UTXO_MAP_KEY_DOMAIN, &[&bytes])
}

fn outpoint_bytes(outpoint: OutPoint) -> [u8; UTXO_OUTPOINT_BYTES] {
    let mut bytes = [0; UTXO_OUTPOINT_BYTES];
    const HASH384_BYTES: usize = 48;
    bytes[..HASH384_BYTES].copy_from_slice(outpoint.transaction_id.as_bytes());
    bytes[HASH384_BYTES..].copy_from_slice(&outpoint.output_index.to_be_bytes());
    bytes
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum UtxoRecordError {
    #[error("UTXO record length is invalid")]
    InvalidLength,
    #[error("UTXO record amount must be positive")]
    ZeroAmount,
    #[error("UTXO record lock is invalid")]
    InvalidLock,
    #[error("UTXO record source is unsupported")]
    UnsupportedSource,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

#[cfg(test)]
#[path = "tests/utxo_schema.rs"]
mod tests;
