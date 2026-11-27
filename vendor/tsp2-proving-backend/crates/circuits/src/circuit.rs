use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use itertools::chain;
use stwo::core::fields::qm31::QM31;

use crate::blake::blake2s_g;
use crate::context::ValuesView;
use crate::ivalue::IValue;

#[cfg(test)]
#[path = "circuit_test.rs"]
pub mod test;

fn check_eq(a: QM31, b: QM31) -> Result<(), String> {
    if a != b {
        return Err(format!("{a} != {b}"));
    }
    Ok(())
}

pub trait Gate: std::fmt::Debug {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String>;

    /// Returns the variables that are "used" by the gate (in the context of lookup terms).
    fn uses(&self) -> Vec<usize>;

    /// Returns the variables that are "yielded" by the gate (in the context of lookup terms).
    fn yields(&self) -> Vec<usize>;
}

/// Binary representation used only by the optional, local topology-builder
/// spill store. It preserves the typed gate sequence exactly and never enters
/// a proof, verifier, or wire format.
pub trait GateSpillCodec: Sized {
    const GATES_PER_CHUNK: usize;
    const SPILL_FILE_NAME: &'static str;

    fn write_spill(&self, writer: &mut impl Write) -> io::Result<()>;
    fn read_spill(reader: &mut impl Read) -> io::Result<Self>;
}

// Bounded sequential replay buffer for spilled gate streams.
const GATE_SPILL_READ_BUFFER_BYTES: usize = 1 << 20;
// Gate chunks are serialized sequentially. Match the bounded write buffer to
// the replay buffer so small typed writes do not become filesystem writes.
const GATE_SPILL_WRITE_BUFFER_BYTES: usize = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
struct GateSpill {
    path: PathBuf,
    len: usize,
}

impl Drop for GateSpill {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Append-only typed gates. Normal circuits keep their chunks in memory. A
/// caller can explicitly spill completed chunks while building a topology;
/// rereading is deterministic and preserves insertion order.
#[derive(Debug, PartialEq, Eq)]
pub struct ChunkedGates<T> {
    chunks: Vec<Vec<T>>,
    len: usize,
    spill: Option<GateSpill>,
}

impl<T> Default for ChunkedGates<T> {
    fn default() -> Self {
        Self { chunks: Vec::new(), len: 0, spill: None }
    }
}

impl<T: GateSpillCodec> ChunkedGates<T> {
    /// Enables bounded in-memory construction for this gate kind. The caller
    /// owns the directory; the temporary file is removed when the gates are
    /// consumed or dropped.
    pub fn enable_spill_in(&mut self, directory: &Path) -> io::Result<()> {
        if self.spill.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "gate spill storage is already enabled",
            ));
        }
        fs::create_dir_all(directory)?;
        let path = directory.join(T::SPILL_FILE_NAME);
        OpenOptions::new().write(true).create_new(true).open(&path)?;
        self.spill = Some(GateSpill { path, len: 0 });
        self.flush_chunks()
    }

    pub fn push(&mut self, gate: T) {
        let len = self.len.checked_add(1).expect("too many circuit gates");
        if self.chunks.last().is_none_or(|chunk| chunk.len() == T::GATES_PER_CHUNK) {
            self.chunks.push(Vec::with_capacity(T::GATES_PER_CHUNK));
        }
        self.chunks.last_mut().expect("a chunk was just created").push(gate);
        self.len = len;
        if self.spill.is_some()
            && self.chunks.last().is_some_and(|chunk| chunk.len() == T::GATES_PER_CHUNK)
        {
            self.flush_chunks().expect("write spilled circuit gate chunk");
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_spilled(&self) -> bool {
        self.spill.is_some()
    }

    /// Visits gates in their original insertion order. Unlike [`Self::iter`],
    /// this works for a spilled circuit.
    pub fn visit(&self, mut visit: impl FnMut(&T)) {
        if let Some(spill) = &self.spill {
            let file = File::open(&spill.path).expect("open spilled circuit gates");
            let mut reader = BufReader::with_capacity(GATE_SPILL_READ_BUFFER_BYTES, file);
            for _ in 0..spill.len {
                let gate = T::read_spill(&mut reader).expect("read spilled circuit gate");
                visit(&gate);
            }
        }
        for chunk in &self.chunks {
            for gate in chunk {
                visit(gate);
            }
        }
    }

    /// Consumes every gate in insertion order and releases its backing chunks
    /// as they are processed.
    pub fn drain(&mut self, mut visit: impl FnMut(T)) {
        if let Some(spill) = self.spill.take() {
            let file = File::open(&spill.path).expect("open spilled circuit gates");
            let mut reader = BufReader::with_capacity(GATE_SPILL_READ_BUFFER_BYTES, file);
            for _ in 0..spill.len {
                visit(T::read_spill(&mut reader).expect("read spilled circuit gate"));
            }
            drop(spill);
        }
        for chunk in std::mem::take(&mut self.chunks) {
            for gate in chunk {
                visit(gate);
            }
        }
        self.len = 0;
    }

    fn flush_chunks(&mut self) -> io::Result<()> {
        let Some(spill) = &mut self.spill else {
            return Ok(());
        };
        if self.chunks.is_empty() {
            return Ok(());
        }
        let file = OpenOptions::new().append(true).open(&spill.path)?;
        let mut writer = io::BufWriter::with_capacity(GATE_SPILL_WRITE_BUFFER_BYTES, file);
        for chunk in std::mem::take(&mut self.chunks) {
            for gate in chunk {
                gate.write_spill(&mut writer)?;
                spill.len = spill.len.checked_add(1).expect("too many spilled circuit gates");
            }
        }
        writer.flush()
    }

    /// Iterates in-memory gates. Spilled gate stores must use [`Self::visit`]
    /// or [`Self::drain`] so that no prefix is silently skipped.
    pub fn iter(&self) -> std::iter::Flatten<std::slice::Iter<'_, Vec<T>>> {
        assert!(
            self.spill.is_none(),
            "cannot borrow-iterate a spilled gate store; use visit or drain"
        );
        self.chunks.iter().flatten()
    }
}

impl<'a, T: GateSpillCodec> IntoIterator for &'a ChunkedGates<T> {
    type Item = &'a T;
    type IntoIter = std::iter::Flatten<std::slice::Iter<'a, Vec<T>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T: GateSpillCodec> IntoIterator for ChunkedGates<T> {
    type Item = T;
    type IntoIter = std::iter::Flatten<std::vec::IntoIter<Vec<T>>>;

    fn into_iter(self) -> Self::IntoIter {
        assert!(self.spill.is_none(), "cannot consume-iterate a spilled gate store; use drain");
        self.chunks.into_iter().flatten()
    }
}

fn write_u32(writer: &mut impl Write, value: u32) -> io::Result<()> {
    writer.write_all(&value.to_le_bytes())
}

fn read_u32(reader: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0_u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

/// Represents an addition gate in the circuit: `[in0] + [in1] = [out]`.
#[derive(PartialEq, Eq)]
pub struct Add {
    pub in0: u32,
    pub in1: u32,
    pub out: u32,
}

impl GateSpillCodec for Add {
    const GATES_PER_CHUNK: usize = ADD_GATES_PER_CHUNK;
    const SPILL_FILE_NAME: &'static str = "add.gates";

    fn write_spill(&self, writer: &mut impl Write) -> io::Result<()> {
        write_u32(writer, self.in0)?;
        write_u32(writer, self.in1)?;
        write_u32(writer, self.out)
    }

    fn read_spill(reader: &mut impl Read) -> io::Result<Self> {
        Ok(Self { in0: read_u32(reader)?, in1: read_u32(reader)?, out: read_u32(reader)? })
    }
}
impl Add {
    /// Compactly stores wire addresses without truncation.
    ///
    /// Proving has a stricter M31 address bound; reject unrepresentable
    /// addresses here instead of silently changing the circuit.
    pub fn new(in0: usize, in1: usize, out: usize) -> Self {
        Self {
            in0: u32::try_from(in0).expect("addition input address exceeds u32::MAX"),
            in1: u32::try_from(in1).expect("addition input address exceeds u32::MAX"),
            out: u32::try_from(out).expect("addition output address exceeds u32::MAX"),
        }
    }

    /// Returns the wire addresses in the representation used by the gate API.
    pub fn addresses(&self) -> [usize; 3] {
        [self.in0, self.in1, self.out].map(|address| {
            usize::try_from(address).expect("addition address does not fit in usize")
        })
    }
}
impl Gate for Add {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        let [in0, in1, out] = self.addresses();
        check_eq(values[in0] + values[in1], values[out])
    }

    fn uses(&self) -> Vec<usize> {
        let [in0, in1, _] = self.addresses();
        vec![in0, in1]
    }

    fn yields(&self) -> Vec<usize> {
        let [_, _, out] = self.addresses();
        vec![out]
    }
}

impl std::fmt::Debug for Add {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] = [{}] + [{}]", self.out, self.in0, self.in1)
    }
}

/// Maximum number of addition gates in one allocation.
pub const ADD_GATES_PER_CHUNK: usize = 1 << 14;

pub type AddGates = ChunkedGates<Add>;

/// Represents a subtraction gate in the circuit: `[in0] - [in1] = [out]`.
#[derive(PartialEq, Eq)]
pub struct Sub {
    pub in0: u32,
    pub in1: u32,
    pub out: u32,
}

impl GateSpillCodec for Sub {
    const GATES_PER_CHUNK: usize = SUB_GATES_PER_CHUNK;
    const SPILL_FILE_NAME: &'static str = "sub.gates";

    fn write_spill(&self, writer: &mut impl Write) -> io::Result<()> {
        write_u32(writer, self.in0)?;
        write_u32(writer, self.in1)?;
        write_u32(writer, self.out)
    }

    fn read_spill(reader: &mut impl Read) -> io::Result<Self> {
        Ok(Self { in0: read_u32(reader)?, in1: read_u32(reader)?, out: read_u32(reader)? })
    }
}
impl Sub {
    /// Compactly stores wire addresses without truncation.
    /// The prover applies its stricter M31 address bound separately.
    pub fn new(in0: usize, in1: usize, out: usize) -> Self {
        Self {
            in0: u32::try_from(in0).expect("subtraction input address exceeds u32::MAX"),
            in1: u32::try_from(in1).expect("subtraction input address exceeds u32::MAX"),
            out: u32::try_from(out).expect("subtraction output address exceeds u32::MAX"),
        }
    }

    /// Returns the wire addresses in the representation used by the gate API.
    pub fn addresses(&self) -> [usize; 3] {
        [self.in0, self.in1, self.out].map(|address| {
            usize::try_from(address).expect("subtraction address does not fit in usize")
        })
    }
}
impl Gate for Sub {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        let [in0, in1, out] = self.addresses();
        check_eq(values[in0] - values[in1], values[out])
    }

    fn uses(&self) -> Vec<usize> {
        let [in0, in1, _] = self.addresses();
        vec![in0, in1]
    }

    fn yields(&self) -> Vec<usize> {
        let [_, _, out] = self.addresses();
        vec![out]
    }
}

impl std::fmt::Debug for Sub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] = [{}] - [{}]", self.out, self.in0, self.in1)
    }
}

/// Maximum number of subtraction gates in one allocation.
pub const SUB_GATES_PER_CHUNK: usize = 1 << 14;

pub type SubGates = ChunkedGates<Sub>;

/// Represents a multiplication gate in the circuit: `[in0] * [in1] = [out]`.
#[derive(PartialEq, Eq)]
pub struct Mul {
    pub in0: u32,
    pub in1: u32,
    pub out: u32,
}

impl GateSpillCodec for Mul {
    const GATES_PER_CHUNK: usize = MUL_GATES_PER_CHUNK;
    const SPILL_FILE_NAME: &'static str = "mul.gates";

    fn write_spill(&self, writer: &mut impl Write) -> io::Result<()> {
        write_u32(writer, self.in0)?;
        write_u32(writer, self.in1)?;
        write_u32(writer, self.out)
    }

    fn read_spill(reader: &mut impl Read) -> io::Result<Self> {
        Ok(Self { in0: read_u32(reader)?, in1: read_u32(reader)?, out: read_u32(reader)? })
    }
}
impl Mul {
    /// Compactly stores the wire addresses without truncation.
    ///
    /// Circuits used for proving already have a stricter M31 address bound.
    /// Rejecting an unrepresentable address here avoids silently changing a
    /// constraint if an oversized circuit is constructed.
    pub fn new(in0: usize, in1: usize, out: usize) -> Self {
        Self {
            in0: u32::try_from(in0).expect("multiplication input address exceeds u32::MAX"),
            in1: u32::try_from(in1).expect("multiplication input address exceeds u32::MAX"),
            out: u32::try_from(out).expect("multiplication output address exceeds u32::MAX"),
        }
    }

    /// Returns the wire addresses in the representation used by the gate API.
    pub fn addresses(&self) -> [usize; 3] {
        [self.in0, self.in1, self.out].map(|address| {
            usize::try_from(address).expect("multiplication address does not fit in usize")
        })
    }
}
impl Gate for Mul {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        let [in0, in1, out] = self.addresses();
        check_eq(values[in0] * values[in1], values[out])
    }

    fn uses(&self) -> Vec<usize> {
        let [in0, in1, _] = self.addresses();
        vec![in0, in1]
    }

    fn yields(&self) -> Vec<usize> {
        let [_, _, out] = self.addresses();
        vec![out]
    }
}

impl std::fmt::Debug for Mul {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] = [{}] * [{}]", self.out, self.in0, self.in1)
    }
}

/// Maximum number of multiplication gates in one allocation.
pub const MUL_GATES_PER_CHUNK: usize = 1 << 14;

pub type MulGates = ChunkedGates<Mul>;

/// Represents a pointwise multiplication gate in the circuit.
/// See [IValue::pointwise_mul] for more details.
#[derive(PartialEq, Eq)]
pub struct PointwiseMul {
    pub in0: usize,
    pub in1: usize,
    pub out: usize,
}
impl Gate for PointwiseMul {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        check_eq(QM31::pointwise_mul(values[self.in0], values[self.in1]), values[self.out])
    }

    fn uses(&self) -> Vec<usize> {
        vec![self.in0, self.in1]
    }

    fn yields(&self) -> Vec<usize> {
        vec![self.out]
    }
}

impl std::fmt::Debug for PointwiseMul {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] = [{}] x [{}]", self.out, self.in0, self.in1)
    }
}

/// Represents an equality gate in the circuit: `[in0] = [in1]`.
#[derive(PartialEq, Eq)]
pub struct Eq {
    pub in0: u32,
    pub in1: u32,
}

impl GateSpillCodec for Eq {
    const GATES_PER_CHUNK: usize = EQ_GATES_PER_CHUNK;
    const SPILL_FILE_NAME: &'static str = "eq.gates";

    fn write_spill(&self, writer: &mut impl Write) -> io::Result<()> {
        write_u32(writer, self.in0)?;
        write_u32(writer, self.in1)
    }

    fn read_spill(reader: &mut impl Read) -> io::Result<Self> {
        Ok(Self { in0: read_u32(reader)?, in1: read_u32(reader)? })
    }
}
impl Eq {
    pub fn new(in0: usize, in1: usize) -> Self {
        Self {
            in0: u32::try_from(in0).expect("equality input address exceeds u32::MAX"),
            in1: u32::try_from(in1).expect("equality input address exceeds u32::MAX"),
        }
    }

    pub fn addresses(&self) -> [usize; 2] {
        [self.in0, self.in1].map(|address| {
            usize::try_from(address).expect("equality address does not fit in usize")
        })
    }
}
impl Gate for Eq {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        let [in0, in1] = self.addresses();
        check_eq(values[in0], values[in1])
    }

    fn uses(&self) -> Vec<usize> {
        self.addresses().to_vec()
    }

    fn yields(&self) -> Vec<usize> {
        vec![]
    }
}

impl std::fmt::Debug for Eq {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] = [{}]", self.in0, self.in1)
    }
}

pub const EQ_GATES_PER_CHUNK: usize = 1 << 14;

pub type EqGates = ChunkedGates<Eq>;

/// Represents a triple XOR gate: `out = a ^ b ^ c` (u32 XOR).
/// Inputs must be encoded as `(u16, u16, 0, 0)` in QM31.
#[derive(PartialEq, Eq)]
pub struct TripleXor {
    pub input_a: usize,
    pub input_b: usize,
    pub input_c: usize,
    pub out: usize,
}
impl Gate for TripleXor {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        for (i, &input) in [self.input_a, self.input_b, self.input_c].iter().enumerate() {
            let [a, b, c, d] = values[input].to_m31_array().map(|m| m.0);
            if a > 0xffff || b > 0xffff || c != 0 || d != 0 {
                return Err(format!(
                    "TripleXor: input {i} is not of the form (u16, u16, 0, 0), got {}",
                    values[input]
                ));
            }
        }
        let a = values[self.input_a].unpack_u32();
        let b = values[self.input_b].unpack_u32();
        let c = values[self.input_c].unpack_u32();
        check_eq(values[self.out], *QM31::pack_u32(a ^ b ^ c).raw())
    }

    fn uses(&self) -> Vec<usize> {
        vec![self.input_a, self.input_b, self.input_c]
    }

    fn yields(&self) -> Vec<usize> {
        vec![self.out]
    }
}

impl std::fmt::Debug for TripleXor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] = TripleXor([{}], [{}], [{}])",
            self.out, self.input_a, self.input_b, self.input_c
        )
    }
}

/// Represents an M31ToU32 gate in the circuit: `(x & 0xFFFF, x >> 16, 0, 0) = M31ToU32(x, 0, 0,
/// 0)`.
#[derive(PartialEq, Eq)]
pub struct M31ToU32 {
    pub input: usize,
    pub out: usize,
}
impl Gate for M31ToU32 {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        let input = values[self.input];

        // Assert that the input is M31.
        let [_, b, c, d] = input.to_m31_array().map(|m| m.0);
        if b != 0 || c != 0 || d != 0 {
            return Err(format!("M31ToU32: input is not M31, got {input}"));
        }
        let expected_output = input.m31_to_u32();
        check_eq(values[self.out], expected_output)
    }

    fn uses(&self) -> Vec<usize> {
        vec![self.input]
    }

    fn yields(&self) -> Vec<usize> {
        vec![self.out]
    }
}

impl std::fmt::Debug for M31ToU32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] = m31_to_u32([{}])", self.out, self.input)
    }
}

/// Represents a permutation gate in the circuit.
/// The gate enforces that the input values as a multi-set are equal to the output values
/// as a multi-set.
#[derive(PartialEq, Eq)]
pub struct Permutation {
    pub inputs: Vec<usize>,
    pub outputs: Vec<usize>,
}
impl Gate for Permutation {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        let mut multi_set = HashMap::new();

        for input in &self.inputs {
            *multi_set.entry(values[*input]).or_insert(0) += 1;
        }

        for output in &self.outputs {
            *multi_set.entry(values[*output]).or_insert(0) -= 1;
        }

        for count in multi_set.values() {
            if *count != 0 {
                return Err("Permutation is not valid".to_string());
            }
        }

        Ok(())
    }

    fn uses(&self) -> Vec<usize> {
        self.inputs.to_vec()
    }

    fn yields(&self) -> Vec<usize> {
        self.outputs.to_vec()
    }
}

impl std::fmt::Debug for Permutation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "({:?}) = ({:?})", self.outputs, self.inputs)
    }
}

/// Represents a gate that receives an input wire and "marks" it as output.
#[derive(PartialEq, Eq)]
pub struct Output {
    pub in0: usize,
}
impl Gate for Output {
    fn check(&self, _values: ValuesView<'_>) -> Result<(), String> {
        Ok(())
    }

    fn uses(&self) -> Vec<usize> {
        vec![self.in0]
    }

    fn yields(&self) -> Vec<usize> {
        vec![]
    }
}

impl std::fmt::Debug for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "output [{}]", self.in0)
    }
}

/// Represents a Blake2s G function gate in the circuit: G(a, b, c, d, f0, f1) = (a', b', c', d').
/// Inputs must be encoded as `(u16, u16, 0, 0)` in QM31.
#[derive(PartialEq, Eq)]
pub struct BlakeGGate {
    pub input_a: usize,
    pub input_b: usize,
    pub input_c: usize,
    pub input_d: usize,
    pub input_f0: usize,
    pub input_f1: usize,
    pub out_a: usize,
    pub out_b: usize,
    pub out_c: usize,
    pub out_d: usize,
}
impl Gate for BlakeGGate {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        for (i, &input) in
            [self.input_a, self.input_b, self.input_c, self.input_d, self.input_f0, self.input_f1]
                .iter()
                .enumerate()
        {
            let [a, b, c, d] = values[input].to_m31_array().map(|m| m.0);
            if a > 0xffff || b > 0xffff || c != 0 || d != 0 {
                return Err(format!(
                    "BlakeGGate: input {i} is not of the form (u16, u16, 0, 0), got {}",
                    values[input]
                ));
            }
        }

        let a = values[self.input_a].unpack_u32();
        let b = values[self.input_b].unpack_u32();
        let c = values[self.input_c].unpack_u32();
        let d = values[self.input_d].unpack_u32();
        let f0 = values[self.input_f0].unpack_u32();
        let f1 = values[self.input_f1].unpack_u32();

        let (a, b, c, d) = blake2s_g(a, b, c, d, f0, f1);

        check_eq(values[self.out_a], *QM31::pack_u32(a).raw())?;
        check_eq(values[self.out_b], *QM31::pack_u32(b).raw())?;
        check_eq(values[self.out_c], *QM31::pack_u32(c).raw())?;
        check_eq(values[self.out_d], *QM31::pack_u32(d).raw())
    }

    fn uses(&self) -> Vec<usize> {
        vec![self.input_a, self.input_b, self.input_c, self.input_d, self.input_f0, self.input_f1]
    }

    fn yields(&self) -> Vec<usize> {
        vec![self.out_a, self.out_b, self.out_c, self.out_d]
    }
}

impl std::fmt::Debug for BlakeGGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "([{}],[{}],[{}],[{}]) = BlakeGGate([{}],[{}],[{}],[{}],[{}],[{}])",
            self.out_a,
            self.out_b,
            self.out_c,
            self.out_d,
            self.input_a,
            self.input_b,
            self.input_c,
            self.input_d,
            self.input_f0,
            self.input_f1,
        )
    }
}

/// Variables read by a component outside the generic circuit. That component
/// proves `check` for these values; the circuit only counts the uses so that
/// every variable keeps exactly one yield.
pub struct NativeUse {
    pub kind: u32,
    pub vars: Vec<usize>,
    pub check: fn(&[QM31]) -> Result<(), String>,
}

impl PartialEq for NativeUse {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.vars == other.vars
    }
}

impl std::cmp::Eq for NativeUse {}

impl Gate for NativeUse {
    fn check(&self, values: ValuesView<'_>) -> Result<(), String> {
        let inputs: Vec<QM31> = self.vars.iter().map(|&var| values[var]).collect();
        (self.check)(&inputs).map_err(|error| format!("native use {}: {error}", self.kind))
    }

    fn uses(&self) -> Vec<usize> {
        self.vars.clone()
    }

    fn yields(&self) -> Vec<usize> {
        vec![]
    }
}

impl std::fmt::Debug for NativeUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "native {} uses {:?}", self.kind, self.vars)
    }
}

/// Public, non-secret shape metadata for a circuit.
///
/// A values-only witness assignment uses this layout to bind itself to an
/// independently verified static circuit cache.  It deliberately contains no
/// gate addresses, values, or other witness material.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CircuitLayout {
    pub n_vars: usize,
    pub add_rows: usize,
    pub sub_rows: usize,
    pub mul_rows: usize,
    pub pointwise_mul_rows: usize,
    pub eq_rows: usize,
    pub triple_xor_rows: usize,
    pub m31_to_u32_rows: usize,
    pub blake_g_gate_rows: usize,
    pub permutation_gates: usize,
    pub permutation_rows: usize,
    pub output_rows: usize,
}

impl CircuitLayout {
    /// Number of non-permutation QM31 operation rows.
    pub fn first_permutation_row(&self) -> usize {
        self.add_rows
            .checked_add(self.sub_rows)
            .and_then(|rows| rows.checked_add(self.mul_rows))
            .and_then(|rows| rows.checked_add(self.pointwise_mul_rows))
            .expect("QM31 operation row count overflows usize")
    }

    /// Number of QM31 operation rows, including permutation input/output rows.
    pub fn qm31_ops_rows(&self) -> usize {
        self.first_permutation_row()
            .checked_add(self.permutation_rows)
            .expect("QM31 operation row count overflows usize")
    }

    /// Number of public outputs, excluding the fixed `u` output.
    pub fn n_outputs(&self) -> usize {
        self.output_rows.checked_sub(1).expect("circuit layout is missing the fixed u output")
    }
}

/// Represents a circuit.
#[derive(Default, PartialEq, Eq)]
pub struct Circuit {
    pub n_vars: usize,
    pub add: AddGates,
    pub sub: SubGates,
    pub mul: MulGates,
    pub pointwise_mul: Vec<PointwiseMul>,
    pub eq: EqGates,
    pub triple_xor: Vec<TripleXor>,
    pub m31_to_u32: Vec<M31ToU32>,
    pub blake_g_gate: Vec<BlakeGGate>,
    pub permutation: Vec<Permutation>,
    pub output: Vec<Output>,
    pub native: Vec<NativeUse>,
    /// Set only for a values-only assignment context. Such a context retains
    /// values and public layout counters, but intentionally has no topology
    /// that could be checked or preprocessed as a circuit.
    pub topology_discarded: bool,
}

impl Circuit {
    /// Creates the empty circuit marker used while assigning a witness against
    /// a separately verified persistent topology. Gate-emission helpers record
    /// layout counters instead of retaining gate objects in this mode.
    pub fn discarded_topology() -> Self {
        Self { topology_discarded: true, ..Self::default() }
    }

    pub fn topology_is_discarded(&self) -> bool {
        self.topology_discarded
    }

    /// Rejects an operation that would treat a values-only assignment as a
    /// complete circuit. An empty discarded circuit is never a valid topology.
    pub fn assert_topology_retained(&self) {
        assert!(
            !self.topology_discarded,
            "circuit topology was discarded; topology validation and preprocessing are unavailable"
        );
    }

    /// Returns the static layout of a retained circuit.
    pub fn layout(&self) -> CircuitLayout {
        self.assert_topology_retained();
        CircuitLayout {
            n_vars: self.n_vars,
            add_rows: self.add.len(),
            sub_rows: self.sub.len(),
            mul_rows: self.mul.len(),
            pointwise_mul_rows: self.pointwise_mul.len(),
            eq_rows: self.eq.len(),
            triple_xor_rows: self.triple_xor.len(),
            m31_to_u32_rows: self.m31_to_u32.len(),
            blake_g_gate_rows: self.blake_g_gate.len(),
            permutation_gates: self.permutation.len(),
            permutation_rows: self
                .permutation
                .iter()
                .try_fold(0_usize, |rows, gate| {
                    let gate_rows = gate
                        .inputs
                        .len()
                        .checked_add(gate.outputs.len())
                        .expect("permutation row count overflows usize");
                    rows.checked_add(gate_rows)
                })
                .expect("permutation row count overflows usize"),
            output_rows: self.output.len(),
        }
    }

    /// Keeps completed Add/Sub/Mul/Eq chunks outside RAM while a caller builds
    /// an unusually large topology. This is explicit opt-in; ordinary circuit
    /// construction and every proof format remain in-memory and unchanged.
    pub fn enable_gate_spill(&mut self, directory: impl AsRef<Path>) -> io::Result<()> {
        if self.topology_discarded {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot spill a discarded circuit topology",
            ));
        }
        let directory = directory.as_ref();
        fs::create_dir_all(directory)?;
        self.add.enable_spill_in(directory)?;
        self.sub.enable_spill_in(directory)?;
        self.mul.enable_spill_in(directory)?;
        self.eq.enable_spill_in(directory)
    }

    /// Visits every gate in the same order as [`Self::all_gates`], including
    /// gate chunks currently held in the optional spill store.
    pub fn visit_all_gates(&self, mut visit: impl FnMut(&dyn Gate)) {
        self.assert_topology_retained();
        self.add.visit(|gate| visit(gate));
        self.sub.visit(|gate| visit(gate));
        self.mul.visit(|gate| visit(gate));
        for gate in &self.pointwise_mul {
            visit(gate);
        }
        self.eq.visit(|gate| visit(gate));
        for gate in &self.blake_g_gate {
            visit(gate);
        }
        for gate in &self.triple_xor {
            visit(gate);
        }
        for gate in &self.m31_to_u32 {
            visit(gate);
        }
        for gate in &self.permutation {
            visit(gate);
        }
        for gate in &self.output {
            visit(gate);
        }
        for gate in &self.native {
            visit(gate);
        }
    }

    /// Visits every lookup-use address in the exact gate and operand order
    /// defined by [`Self::visit_all_gates`], without constructing a temporary
    /// `Vec` for each gate. The preprocessing path needs only these public
    /// addresses, including gates stored in the optional spill files.
    pub fn visit_all_uses(&self, mut visit: impl FnMut(usize)) {
        self.assert_topology_retained();
        self.add.visit(|gate| {
            let [in0, in1, _] = gate.addresses();
            visit(in0);
            visit(in1);
        });
        self.sub.visit(|gate| {
            let [in0, in1, _] = gate.addresses();
            visit(in0);
            visit(in1);
        });
        self.mul.visit(|gate| {
            let [in0, in1, _] = gate.addresses();
            visit(in0);
            visit(in1);
        });
        for gate in &self.pointwise_mul {
            visit(gate.in0);
            visit(gate.in1);
        }
        self.eq.visit(|gate| {
            let [in0, in1] = gate.addresses();
            visit(in0);
            visit(in1);
        });
        for gate in &self.blake_g_gate {
            for address in [
                gate.input_a,
                gate.input_b,
                gate.input_c,
                gate.input_d,
                gate.input_f0,
                gate.input_f1,
            ] {
                visit(address);
            }
        }
        for gate in &self.triple_xor {
            for address in [gate.input_a, gate.input_b, gate.input_c] {
                visit(address);
            }
        }
        for gate in &self.m31_to_u32 {
            visit(gate.input);
        }
        for gate in &self.permutation {
            for &address in &gate.inputs {
                visit(address);
            }
        }
        for gate in &self.output {
            visit(gate.in0);
        }
        for gate in &self.native {
            for &address in &gate.vars {
                visit(address);
            }
        }
    }

    /// Returns an iterator over all the gates in the circuit.
    pub fn all_gates(&self) -> impl Iterator<Item = &dyn Gate> {
        self.assert_topology_retained();
        let Circuit {
            n_vars: _,
            add,
            sub,
            mul,
            pointwise_mul,
            eq,
            triple_xor,
            m31_to_u32,
            blake_g_gate,
            permutation,
            output,
            native,
            topology_discarded: _,
        } = self;
        chain!(
            add.iter().map(|g| g as &dyn Gate),
            sub.iter().map(|g| g as &dyn Gate),
            mul.iter().map(|g| g as &dyn Gate),
            pointwise_mul.iter().map(|g| g as &dyn Gate),
            eq.iter().map(|g| g as &dyn Gate),
            blake_g_gate.iter().map(|g| g as &dyn Gate),
            triple_xor.iter().map(|g| g as &dyn Gate),
            m31_to_u32.iter().map(|g| g as &dyn Gate),
            permutation.iter().map(|g| g as &dyn Gate),
            output.iter().map(|g| g as &dyn Gate),
            native.iter().map(|g| g as &dyn Gate),
        )
    }

    /// Number of rows in the QM31Ops AIR component for this circuit.
    ///
    /// NOTE: This assumes a specific arithmetization of the circuit, in which the arithmetic
    /// gates (add/sub/mul/pointwise_mul) and the permutation gates are all packed into a single
    /// QM31Ops component — one row per arithmetic gate plus one row per permutation input/output.
    /// The `Circuit` itself is otherwise independent of the arithmetization.
    pub fn n_qm31_ops_rows(&self) -> usize {
        self.layout().qm31_ops_rows()
    }

    /// Checks if the circuit is satisfied by the given values.
    pub fn check<'a>(&self, values: impl Into<ValuesView<'a>>) -> Result<(), String> {
        if self.topology_discarded {
            return Err(
                "circuit topology was discarded; values-only assignments cannot be validated as circuits"
                    .to_owned(),
            );
        }
        let values = values.into();
        let mut result = Ok(());
        self.visit_all_gates(|gate| {
            if result.is_ok() {
                result = gate.check(values);
            }
        });
        result
    }

    /// Returns the number of uses for each variable (in the context of lookup terms).
    ///
    /// Preprocessed-circuit construction consumes only these counters. Keeping this path
    /// separate avoids allocating and walking yield counters when they are not needed.
    pub fn compute_use_multiplicities(&self) -> Vec<u32> {
        self.compute_multiplicities_inner(false).0
    }

    /// Returns the number of uses and number of yields for each variable (in the context of lookup
    /// terms).
    pub fn compute_multiplicities(&self) -> (Vec<u32>, Vec<u32>) {
        let (n_uses, n_yields) = self.compute_multiplicities_inner(true);
        (n_uses, n_yields.expect("yield counters requested"))
    }

    fn compute_multiplicities_inner(&self, count_yields: bool) -> (Vec<u32>, Option<Vec<u32>>) {
        self.assert_topology_retained();
        let mut n_uses = vec![0; self.n_vars];
        if !count_yields {
            self.visit_all_uses(|variable| {
                increment_multiplicity(&mut n_uses, variable, "use");
            });
            return (n_uses, None);
        }
        let mut n_yields = count_yields.then(|| vec![0; self.n_vars]);

        self.visit_all_gates(|gate| {
            for use_var in gate.uses() {
                increment_multiplicity(&mut n_uses, use_var, "use");
            }
            if let Some(n_yields) = &mut n_yields {
                for yield_var in gate.yields() {
                    increment_multiplicity(n_yields, yield_var, "yield");
                }
            }
        });

        (n_uses, n_yields)
    }

    /// Verifies that each variable appears exactly once as a yield.
    pub fn check_yields(&self) {
        self.assert_topology_retained();
        for (idx, n_yields) in self.compute_multiplicities().1.iter().enumerate() {
            assert!(*n_yields == 1, "Variable {idx} appears {n_yields} times as a yield");
        }
    }
}

fn increment_multiplicity(multiplicities: &mut [u32], variable: usize, kind: &str) {
    multiplicities[variable] = multiplicities[variable].checked_add(1).unwrap_or_else(|| {
        panic!("Circuit {kind} multiplicity for variable {variable} exceeds u32::MAX")
    });
}

impl std::fmt::Debug for Circuit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for gate in self.all_gates() {
            writeln!(f, "{gate:?}")?;
        }
        Ok(())
    }
}
