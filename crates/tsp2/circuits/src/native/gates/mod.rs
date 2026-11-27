mod air;
pub(crate) mod claims;
mod classify;
mod digits;
pub(crate) mod encoding;
mod layout;
mod lower;
mod number;
mod proving;
pub(crate) mod release;
mod simplify;
mod statement;
mod trace;

#[cfg(test)]
mod audit;
#[cfg(test)]
mod check;
#[cfg(test)]
mod lookup_audit;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_fri_mask;
#[cfg(test)]
mod tests_proof;
#[cfg(test)]
mod tests_release;
#[cfg(test)]
mod tests_simulator;
#[cfg(test)]
mod tests_tables;
#[cfg(test)]
mod tests_zk;

use std::collections::HashMap;

use stwo::core::fields::{m31::M31, qm31::QM31};

use crate::{native::keccak::KeccakCallTopology, native::sha512::Sha512CallTopology};

#[cfg(test)]
pub(crate) use audit::audit;
#[cfg(test)]
pub(crate) use check::component_violations;
#[cfg(test)]
pub(crate) use classify::{row_shapes, wide_shapes, wire_occurrences};
pub(crate) use layout::lay_out_with;
#[cfg(test)]
pub(crate) use lookup_audit::lookup_violations;
pub(crate) use lower::lower;
pub(crate) use proving::q1_profile;
#[cfg(test)]
pub(crate) use proving::{
    GateProfile, GateProof, GateProverInputs, fresh_blinding_seed, production_fri_config,
    prove_gates, verify_gates,
};
pub(crate) use statement::GateStatement;

pub(crate) const NO_WIRE: u32 = u32::MAX;

pub(crate) const fn zero() -> M31 {
    M31(0)
}

pub(crate) const fn one() -> M31 {
    M31(1)
}

/// `scale * wire + offset`; a constant has no wire and scale zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Affine {
    pub(crate) wire: u32,
    pub(crate) scale: M31,
    pub(crate) offset: M31,
}

impl Affine {
    pub(crate) const fn constant(value: M31) -> Self {
        Self {
            wire: NO_WIRE,
            scale: zero(),
            offset: value,
        }
    }

    pub(crate) const fn of(wire: u32) -> Self {
        Self {
            wire,
            scale: one(),
            offset: zero(),
        }
    }

    pub(crate) fn is_constant(&self) -> bool {
        self.wire == NO_WIRE
    }

    pub(crate) fn is_wire(&self) -> bool {
        self.wire != NO_WIRE && self.scale == one() && self.offset == zero()
    }

    pub(crate) fn times(&self, factor: M31) -> Self {
        if factor == zero() {
            return Self::constant(zero());
        }
        Self {
            wire: self.wire,
            scale: self.scale * factor,
            offset: self.offset * factor,
        }
    }

    /// The sum when it is still affine in one wire.
    pub(crate) fn plus(&self, other: &Self) -> Option<Self> {
        let offset = self.offset + other.offset;
        if self.is_constant() {
            return Some(Self { offset, ..*other });
        }
        if other.is_constant() {
            return Some(Self { offset, ..*self });
        }
        if self.wire != other.wire {
            return None;
        }
        let scale = self.scale + other.scale;
        if scale == zero() {
            return Some(Self::constant(offset));
        }
        Some(Self {
            wire: self.wire,
            scale,
            offset,
        })
    }

    pub(crate) fn eval(&self, wire_value: impl Fn(u32) -> M31) -> M31 {
        if self.is_constant() {
            self.offset
        } else {
            self.scale * wire_value(self.wire) + self.offset
        }
    }
}

/// The equation `m*a*b + l*a + r*b + o*c + k = 0` over three wires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) m: M31,
    pub(crate) l: M31,
    pub(crate) r: M31,
    pub(crate) o: M31,
    pub(crate) k: M31,
    pub(crate) wires: [u32; 3],
}

impl Row {
    pub(crate) fn satisfied(&self, wire_value: impl Fn(u32) -> M31) -> bool {
        let cell = |slot: usize| {
            if self.wires[slot] == NO_WIRE {
                zero()
            } else {
                wire_value(self.wires[slot])
            }
        };
        let (a, b, c) = (cell(0), cell(1), cell(2));
        self.m * a * b + self.l * a + self.r * b + self.o * c + self.k == zero()
    }
}

/// A wire value read from the assignment: `scale * coordinate of var + offset`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Origin {
    pub(crate) var: u32,
    pub(crate) coordinate: u8,
    pub(crate) scale: M31,
    pub(crate) offset: M31,
}

impl Origin {
    pub(crate) const fn of(var: u32, coordinate: u8) -> Self {
        Self {
            var,
            coordinate,
            scale: one(),
            offset: zero(),
        }
    }

    /// The origin of `form`, whose wire has this origin.
    pub(crate) fn through(&self, form: &Affine) -> Self {
        Self {
            scale: form.scale * self.scale,
            offset: form.scale * self.offset + form.offset,
            ..*self
        }
    }

    pub(crate) const fn constant(value: M31) -> Self {
        Self {
            var: NO_WIRE,
            coordinate: 0,
            scale: zero(),
            offset: value,
        }
    }

    fn read(&self, values: &[QM31]) -> M31 {
        if self.var == NO_WIRE {
            return self.offset;
        }
        let coordinate = values[self.var as usize].to_m31_array()[self.coordinate as usize];
        self.scale * coordinate + self.offset
    }
}

/// `a ^ b ^ c = out` on 16-bit wires; a missing input is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct XorRow {
    pub(crate) inputs: [u32; 3],
    pub(crate) out: u32,
}

/// The input and output wires of one permutation gate are equal as multisets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MultisetRow {
    pub(crate) inputs: Vec<u32>,
    pub(crate) outputs: Vec<u32>,
}

/// The scalar relation that replaces the generic QM31 gates of one circuit.
pub(crate) struct GateProgram {
    pub(crate) rows: Vec<Row>,
    pub(crate) ranges: Vec<u32>,
    pub(crate) xors: Vec<XorRow>,
    pub(crate) multisets: Vec<MultisetRow>,
    pub(crate) sha: Vec<Sha512CallTopology>,
    pub(crate) keccak: Vec<KeccakCallTopology>,
    pub(crate) public: Vec<[Affine; 4]>,
    pub(crate) n_addresses: u32,
    /// Addresses from here on occur in no row and no component.
    pub(crate) n_live: u32,
    pub(crate) origins: Vec<Origin>,
    pub(crate) forms: Vec<Affine>,
    pub(crate) wide: HashMap<u32, [Affine; 3]>,
    /// Rows that only defined a wire nothing else reads, in removal order.
    pub(crate) definitions: Vec<(u32, Row)>,
    pub(crate) digits: digits::DigitCertificate,
    /// Wires without a variable of their own, in the order they can be computed.
    pub(crate) composites: Vec<digits::Composite>,
}

impl GateProgram {
    /// The four coordinates of a circuit variable over the addresses of this program.
    pub(crate) fn form(&self, var: u32) -> [Affine; 4] {
        let first = self.forms[var as usize];
        match self.wide.get(&var) {
            Some(rest) => [first, rest[0], rest[1], rest[2]],
            None => {
                let none = Affine::constant(zero());
                [first, none, none, none]
            }
        }
    }

    pub(crate) fn wire_values(&self, values: &[QM31]) -> Vec<M31> {
        let mut wires: Vec<M31> = self
            .origins
            .iter()
            .map(|origin| origin.read(values))
            .collect();
        for composite in &self.composites {
            let value = composite.terms.iter().fold(zero(), |sum, &(wire, factor)| {
                sum + factor * wires[wire as usize]
            });
            wires[composite.target as usize] = value;
        }
        wires
    }

    /// The first row that an honest assignment does not satisfy.
    pub(crate) fn first_violation(&self, wires: &[M31]) -> Option<usize> {
        self.rows
            .iter()
            .position(|row| !row.satisfied(|wire| wires[wire as usize]))
    }

    /// Every variable coordinate must be what its form says; a wide honest value
    /// behind a scalar form makes the assignment unprovable, never unsound.
    pub(crate) fn first_mismatch(&self, wires: &[M31], values: &[QM31]) -> Option<(usize, usize)> {
        (0..self.forms.len()).find_map(|var| {
            let coordinates = values[var].to_m31_array();
            self.form(var as u32)
                .iter()
                .enumerate()
                .find_map(|(index, form)| {
                    let value = form.eval(|wire| wires[wire as usize]);
                    (value != coordinates[index]).then_some((var, index))
                })
        })
    }
}
