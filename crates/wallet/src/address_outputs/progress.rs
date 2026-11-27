//! Durable local walk positions never certify a complete balance or a finalized payment.
use super::*;
use serde::{Deserialize, Serialize};
use tenrai_client_api::UtxoPageAnchor;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventPosition {
    pub height: u64,
    pub spent: bool,
    pub outpoint: OutPointDto,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BaseProgress {
    pub last: Option<OutPointDto>,
    pub anchor: UtxoPageAnchor,
    pub watermark: u64,
    pub more: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TailProgress {
    pub after: u64,
    pub target: u64,
    pub cursor: Option<UtxoCursor>,
    pub previous: Option<EventPosition>,
    pub base: Option<BaseProgress>,
    pub expected: Option<(String, u64)>,
    pub more: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ReadProgress {
    Reset { after: Option<OutPointDto> },
    Base(BaseProgress),
    Tail(TailProgress),
}
impl ReadProgress {
    pub fn validate(&self) -> Result<(), AddressOutputsError> {
        match self {
            Self::Reset { .. } => Ok(()),
            Self::Base(base) => base.validate(),
            Self::Tail(tail) => {
                if tail.target < tail.after
                    || tail
                        .previous
                        .is_some_and(|key| key.height <= tail.after || key.height > tail.target)
                {
                    return Err(AddressOutputsError::Order);
                }
                if !tail.more && tail.cursor.is_some()
                    || tail.more && tail.cursor.is_none() && tail.previous.is_some()
                    || tail.cursor.is_some() && tail.previous.is_none()
                {
                    return Err(AddressOutputsError::Order);
                }
                if let Some(base) = &tail.base {
                    base.validate()?;
                    if base.watermark != tail.after {
                        return Err(AddressOutputsError::Order);
                    }
                }
                if let Some((atoms, count)) = &tail.expected {
                    let value = atoms
                        .parse::<u128>()
                        .map_err(|_| AddressOutputsError::Order)?;
                    if value.to_string() != *atoms
                        || (value == 0) != (*count == 0)
                        || value < u128::from(*count)
                    {
                        return Err(AddressOutputsError::Order);
                    }
                }
                Ok(())
            }
        }
    }
    pub fn upper_height(&self) -> u64 {
        match self {
            Self::Reset { .. } => 0,
            Self::Base(base) => base.anchor.height.max(base.watermark),
            Self::Tail(tail) => tail.target,
        }
    }
    pub fn base(&self) -> Option<BaseProgress> {
        match self {
            Self::Base(base) => Some(base.clone()),
            Self::Tail(tail) => tail.base.clone(),
            _ => None,
        }
    }
}
impl BaseProgress {
    fn validate(&self) -> Result<(), AddressOutputsError> {
        if self.more && self.last.is_none() {
            return Err(AddressOutputsError::Order);
        }
        if self.anchor.cut_id.hash() == tenrai_primitives::Hash384::ZERO
            || self.anchor.state_root.hash() == tenrai_primitives::Hash384::ZERO
        {
            return Err(AddressOutputsError::Order);
        }
        Ok(())
    }
}
