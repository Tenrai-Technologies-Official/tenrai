use stwo::core::fields::m31::M31;

use super::{Affine, NO_WIRE, Origin, Row, one, zero};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Pin {
    Free,
    /// The wire is read at its own address, so it cannot become a scaled alias.
    Pure,
    /// A component fixes the address, and no other fixed wire can share it.
    Fixed,
}

/// The wires of a lowering with their affine links, a weighted union-find.
pub(super) struct Wires {
    parent: Vec<u32>,
    scale: Vec<M31>,
    offset: Vec<M31>,
    pub(super) pins: Vec<Pin>,
    pub(super) origins: Vec<Origin>,
}

pub(super) enum Simplified {
    Trivial,
    Contradiction,
    Solved {
        wire: u32,
        value: M31,
    },
    Alias {
        left: u32,
        scale: M31,
        offset: M31,
        right: u32,
    },
    Kept(Row),
}

impl Wires {
    pub(super) fn new() -> Self {
        Self {
            parent: Vec::new(),
            scale: Vec::new(),
            offset: Vec::new(),
            pins: Vec::new(),
            origins: Vec::new(),
        }
    }

    pub(super) fn fresh(&mut self, origin: Origin, pin: Pin) -> u32 {
        let wire = u32::try_from(self.parent.len()).expect("wire count fits u32");
        assert!(wire != NO_WIRE, "wire count fits u32");
        self.parent.push(wire);
        self.scale.push(one());
        self.offset.push(zero());
        self.pins.push(pin);
        self.origins.push(origin);
        wire
    }

    pub(super) fn count(&self) -> usize {
        self.parent.len()
    }

    /// The wire over its current root, or the constant it was solved to.
    pub(super) fn find(&mut self, wire: u32) -> Affine {
        let mut path = Vec::new();
        let mut node = wire;
        while self.parent[node as usize] != node && self.parent[node as usize] != NO_WIRE {
            path.push(node);
            node = self.parent[node as usize];
        }
        let root = self.parent[node as usize];
        let (mut scale, mut offset) = (one(), zero());
        if root == NO_WIRE {
            (scale, offset) = (zero(), self.offset[node as usize]);
        }
        for &step in path.iter().rev() {
            let index = step as usize;
            offset = self.scale[index] * offset + self.offset[index];
            scale = self.scale[index] * scale;
            self.parent[index] = root;
            self.scale[index] = scale;
            self.offset[index] = offset;
        }
        if root == NO_WIRE {
            return Affine::constant(offset);
        }
        Affine {
            wire: node,
            scale,
            offset,
        }
    }

    pub(super) fn resolve(&mut self, form: Affine) -> Affine {
        if form.is_constant() {
            return form;
        }
        let root = self.find(form.wire);
        Affine {
            wire: root.wire,
            scale: form.scale * root.scale,
            offset: form.scale * root.offset + form.offset,
        }
    }

    /// Records a solved wire; a pinned wire keeps its row instead.
    pub(super) fn solve(&mut self, wire: u32, value: M31) -> bool {
        if self.pins[wire as usize] != Pin::Free {
            return false;
        }
        self.parent[wire as usize] = NO_WIRE;
        self.scale[wire as usize] = zero();
        self.offset[wire as usize] = value;
        true
    }

    /// Links two roots by `left = scale * right + offset` unless a pin forbids it.
    pub(super) fn link(&mut self, left: u32, scale: M31, offset: M31, right: u32) -> bool {
        let (l, r) = (left as usize, right as usize);
        let identity = scale == one() && offset == zero();
        let (pin_left, pin_right) = (self.pins[l], self.pins[r]);
        let strongest = pin_left.max(pin_right);
        if pin_left == Pin::Free || (identity && pin_left == Pin::Pure) {
            self.parent[l] = right;
            self.scale[l] = scale;
            self.offset[l] = offset;
            if identity {
                self.pins[r] = strongest;
            }
            return true;
        }
        if pin_right == Pin::Free || (identity && pin_right == Pin::Pure) {
            let inverse = scale.inverse();
            self.parent[r] = left;
            self.scale[r] = inverse;
            self.offset[r] = zero() - offset * inverse;
            if identity {
                self.pins[l] = strongest;
            }
            return true;
        }
        false
    }

    /// Rewrites a row over the current roots and reduces it to its normal form.
    pub(super) fn simplify(&mut self, row: &Row) -> Simplified {
        let form = |wires: &mut Self, slot: usize| {
            if row.wires[slot] == NO_WIRE {
                Affine::constant(zero())
            } else {
                wires.find(row.wires[slot])
            }
        };
        let (a, b, c) = (form(self, 0), form(self, 1), form(self, 2));
        let mut terms = Terms {
            constant: row.k + row.l * a.offset + row.r * b.offset + row.o * c.offset,
            ..Terms::default()
        };
        terms.constant += row.m * a.offset * b.offset;
        terms.add(a.wire, row.l * a.scale + row.m * a.scale * b.offset);
        terms.add(b.wire, row.r * b.scale + row.m * a.offset * b.scale);
        terms.add(c.wire, row.o * c.scale);
        let product = row.m * a.scale * b.scale;
        if product != zero() {
            return Simplified::Kept(terms.bilinear(product, a.wire, b.wire));
        }
        terms.linear()
    }
}

#[derive(Default)]
struct Terms {
    wires: [u32; 3],
    coefficients: [M31; 3],
    count: usize,
    constant: M31,
}

impl Terms {
    fn add(&mut self, wire: u32, coefficient: M31) {
        if wire == NO_WIRE || coefficient == zero() {
            return;
        }
        for index in 0..self.count {
            if self.wires[index] == wire {
                self.coefficients[index] += coefficient;
                if self.coefficients[index] == zero() {
                    self.count -= 1;
                    self.wires[index] = self.wires[self.count];
                    self.coefficients[index] = self.coefficients[self.count];
                }
                return;
            }
        }
        self.wires[self.count] = wire;
        self.coefficients[self.count] = coefficient;
        self.count += 1;
    }

    fn coefficient(&self, wire: u32) -> M31 {
        (0..self.count)
            .find(|&i| self.wires[i] == wire)
            .map_or(zero(), |i| self.coefficients[i])
    }

    fn bilinear(&self, m: M31, a: u32, b: u32) -> Row {
        let third = (0..self.count)
            .map(|i| self.wires[i])
            .find(|&wire| wire != a && wire != b);
        let l = self.coefficient(a);
        let r = if a == b { zero() } else { self.coefficient(b) };
        let (o, c) = third.map_or((zero(), NO_WIRE), |wire| (self.coefficient(wire), wire));
        Row {
            m,
            l,
            r,
            o,
            k: self.constant,
            wires: [a, b, c],
        }
    }

    fn linear(&self) -> Simplified {
        let c = self.constant;
        match self.count {
            0 if c == zero() => Simplified::Trivial,
            0 => Simplified::Contradiction,
            1 => Simplified::Solved {
                wire: self.wires[0],
                value: zero() - c * self.coefficients[0].inverse(),
            },
            2 => {
                let inverse = self.coefficients[0].inverse();
                Simplified::Alias {
                    left: self.wires[0],
                    scale: zero() - self.coefficients[1] * inverse,
                    offset: zero() - c * inverse,
                    right: self.wires[1],
                }
            }
            _ => Simplified::Kept(Row {
                m: zero(),
                l: self.coefficients[0],
                r: self.coefficients[1],
                o: self.coefficients[2],
                k: c,
                wires: self.wires,
            }),
        }
    }
}
