//! Bounds shared by account-authenticated historical-recovery checkpoints.
use super::{Tsp2LocalScanBinding, Tsp2LocalScanCandidate as Row, Tsp2LocalScanOrder};
use crate::tsp2::wallet::Tsp2WalletError;
use crate::{Decoder, Encoder};
use tenrai_primitives::Hash384;

pub(in crate::tsp2::wallet) type Result<T> = std::result::Result<T, Tsp2WalletError>;
pub(in crate::tsp2::wallet) const MAX_SORT: usize = 48 << 10;
pub(in crate::tsp2::wallet) const MAX_JOIN: usize = 96 << 10;
pub(in crate::tsp2::wallet) const MAX_STREAM: usize = 16 << 10;

pub(in crate::tsp2::wallet) struct Read<'a>(Decoder<'a>);
impl<'a> Read<'a> {
    pub fn new(bytes: &'a [u8], maximum: usize) -> Result<Self> {
        if bytes.len() > maximum {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(Self(Decoder::new(bytes)))
    }
    pub fn u8(&mut self) -> Result<u8> {
        self.0.u8().map_err(bad)
    }
    pub fn u16(&mut self) -> Result<u16> {
        self.0.u16().map_err(bad)
    }
    pub fn u64(&mut self) -> Result<u64> {
        self.0.u64().map_err(bad)
    }
    pub fn hash(&mut self) -> Result<Hash384> {
        self.0.hash384().map_err(bad)
    }
    pub fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Tsp2WalletError::SealedState),
        }
    }
    pub fn order(&mut self) -> Result<Tsp2LocalScanOrder> {
        match self.u8()? {
            1 => Ok(Tsp2LocalScanOrder::Nullifier),
            2 => Ok(Tsp2LocalScanOrder::Leaf),
            _ => Err(Tsp2WalletError::SealedState),
        }
    }
    pub fn bytes(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let length = self.0.u32().map_err(bad)? as usize;
        if length > maximum {
            return Err(Tsp2WalletError::SealedState);
        }
        self.fixed(length)
    }
    pub fn fixed(&mut self, length: usize) -> Result<&'a [u8]> {
        self.0.bytes(length).map_err(bad)
    }
    pub fn row(&mut self) -> Result<Row> {
        Ok(Row {
            key: self.hash()?,
            leaf: self.u64()?,
        })
    }
    pub fn previous(&mut self) -> Result<Option<Row>> {
        if self.flag()? {
            Ok(Some(self.row()?))
        } else {
            Ok(None)
        }
    }
    pub fn rows(&mut self, maximum: usize) -> Result<Vec<Row>> {
        let count = usize::from(self.u16()?);
        if count > maximum {
            return Err(Tsp2WalletError::SealedState);
        }
        (0..count).map(|_| self.row()).collect()
    }
    pub fn binding(&mut self) -> Result<Tsp2LocalScanBinding> {
        Ok(Tsp2LocalScanBinding {
            anchor: self.hash()?,
            note_root: self.hash()?,
            nullifier_root: self.hash()?,
            generation: self.hash()?,
        })
    }
    pub fn end(self) -> Result<()> {
        self.0.ensure_finished().map_err(bad)
    }
}
fn bad<T>(_: T) -> Tsp2WalletError {
    Tsp2WalletError::SealedState
}

pub(in crate::tsp2::wallet) fn row(out: &mut Encoder, row: Row) {
    out.hash384(row.key);
    out.u64(row.leaf);
}
pub(in crate::tsp2::wallet) fn previous(out: &mut Encoder, value: Option<Row>) {
    out.u8(u8::from(value.is_some()));
    if let Some(value) = value {
        row(out, value);
    }
}
pub(in crate::tsp2::wallet) fn rows(out: &mut Encoder, values: &[Row]) -> Result<()> {
    out.u16(u16::try_from(values.len()).map_err(bad)?);
    for value in values {
        row(out, *value);
    }
    Ok(())
}
pub(in crate::tsp2::wallet) fn binding(out: &mut Encoder, value: Tsp2LocalScanBinding) {
    for hash in [
        value.anchor,
        value.note_root,
        value.nullifier_root,
        value.generation,
    ] {
        out.hash384(hash);
    }
}
pub(in crate::tsp2::wallet) fn sorted(values: &[Row], order: Tsp2LocalScanOrder) -> bool {
    values
        .windows(2)
        .all(|pair| pair[0].compare(pair[1], order).is_lt())
}
pub(in crate::tsp2::wallet) fn remaining(at: u64, end: u64) -> Option<usize> {
    if at > end {
        return None;
    }
    let page_end = (at / super::TSP2_LOCAL_SCAN_PAGE_ROWS as u64)
        .saturating_add(1)
        .saturating_mul(super::TSP2_LOCAL_SCAN_PAGE_ROWS as u64)
        .min(end);
    usize::try_from(page_end.checked_sub(at)?).ok()
}
