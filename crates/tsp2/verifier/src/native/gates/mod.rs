mod air;
mod claims;
pub(crate) mod encoding;
mod proving;
pub(crate) mod release;
mod statement;

use stwo::core::fields::m31::M31;

pub(crate) const NO_WIRE: u32 = u32::MAX;

pub(crate) const fn zero() -> M31 {
    M31(0)
}

pub(crate) const fn one() -> M31 {
    M31(1)
}

/// `scale * wire + offset`; a constant has no wire and scale zero. The form of a public output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Affine {
    pub(crate) wire: u32,
    pub(crate) scale: M31,
    pub(crate) offset: M31,
}

impl Affine {
    pub(crate) fn is_constant(&self) -> bool {
        self.wire == NO_WIRE
    }

    pub(crate) fn is_wire(&self) -> bool {
        self.wire != NO_WIRE && self.scale == one() && self.offset == zero()
    }
}
