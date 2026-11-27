use super::*;
use tenrai_traidag::{Decoder, Encoder};

pub(super) struct Build {
    pub phase: u8,
    pub floor: u64,
    pub target: u64,
    pub root: Hash384,
    pub raw_after: Option<[u8; 9]>,
    pub key_after: Option<Hash384>,
    pub frontier: Tsp2NullifierKeyRootCheck,
}

impl Build {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Encoder::default();
        out.u16(1);
        out.u8(self.phase);
        out.u64(self.floor);
        out.u64(self.target);
        out.hash384(self.root);
        out.u8(u8::from(self.raw_after.is_some()));
        if let Some(cursor) = self.raw_after {
            out.bytes(&cursor);
        }
        out.u8(u8::from(self.key_after.is_some()));
        if let Some(cursor) = self.key_after {
            out.hash384(cursor);
        }
        let frontier = self.frontier.checkpoint();
        out.u32(u32::try_from(frontier.len()).expect("bounded key frontier"));
        out.bytes(&frontier);
        out.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        if bytes.len() > 64 * 1024 {
            return Err(StoreError::Corrupt);
        }
        let bad = |_| StoreError::Corrupt;
        let mut input = Decoder::new(bytes);
        if input.u16().map_err(bad)? != 1 {
            return Err(StoreError::Corrupt);
        }
        let phase = input.u8().map_err(bad)?;
        let floor = input.u64().map_err(bad)?;
        let target = input.u64().map_err(bad)?;
        let root = input.hash384().map_err(bad)?;
        if !(1..=3).contains(&phase) || floor > target {
            return Err(StoreError::Corrupt);
        }
        let raw_after = match input.u8().map_err(bad)? {
            0 => None,
            1 => Some(input.fixed::<9>().map_err(bad)?),
            _ => return Err(StoreError::Corrupt),
        };
        let key_after = match input.u8().map_err(bad)? {
            0 => None,
            1 => Some(input.hash384().map_err(bad)?),
            _ => return Err(StoreError::Corrupt),
        };
        let length = input.u32().map_err(bad)? as usize;
        if length > 32 * 1024 {
            return Err(StoreError::Corrupt);
        }
        let frontier =
            Tsp2NullifierKeyRootCheck::from_checkpoint(input.bytes(length).map_err(bad)?)
                .map_err(|_| StoreError::Corrupt)?;
        input.ensure_finished().map_err(bad)?;
        Ok(Self {
            phase,
            floor,
            target,
            root,
            raw_after,
            key_after,
            frontier,
        })
    }
}
