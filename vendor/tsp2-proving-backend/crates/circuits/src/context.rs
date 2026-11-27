use std::io;
use std::ops::{Index, IndexMut};
use std::path::Path;

use hashbrown::{HashMap, HashSet};
use indexmap::IndexMap;
use itertools::zip_eq;
use num_traits::{One, Zero};
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;

use crate::blake::m31_to_u32_into;
use crate::circuit::{
    Add, BlakeGGate, Circuit, CircuitLayout, Eq, M31ToU32, Mul, NativeUse, Output, Permutation,
    PointwiseMul, Sub, TripleXor,
};
use crate::finalize_constants::finalize_constants;
use crate::ivalue::IValue;
use crate::ops::{add_into, eq, mul, output, pointwise_mul_into, sub};
use crate::stats::Stats;

#[cfg(test)]
#[path = "context_test.rs"]
pub mod test;

/// The address of the `u` variable.
pub const U_VAR_IDX: usize = 2;
/// The value of `u`.
pub const U_VALUE: QM31 = QM31::from_m31(M31(0), M31(0), M31(1), M31(0));

/// Maximum number of witness values in one allocation.
pub const VALUES_PER_CHUNK: usize = 1 << 14;

/// Append-only, randomly addressable witness values.
///
/// Chunks keep insertion order and avoid relocating a large contiguous witness
/// when a circuit allocates another variable. Existing reserved values can be
/// assigned through the mutable index implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkedValues<T> {
    chunks: Vec<Vec<T>>,
    len: usize,
}

impl<T> Default for ChunkedValues<T> {
    fn default() -> Self {
        Self { chunks: Vec::new(), len: 0 }
    }
}

impl<T> ChunkedValues<T> {
    pub fn push(&mut self, value: T) {
        let len = self.len.checked_add(1).expect("too many witness values");
        if self.chunks.last().is_none_or(|chunk| chunk.len() == VALUES_PER_CHUNK) {
            self.chunks.push(Vec::new());
        }
        self.chunks.last_mut().expect("a chunk was just created").push(value);
        self.len = len;
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of values that fit without allocating another chunk or growing it.
    pub fn capacity(&self) -> usize {
        match self.chunks.last() {
            None => 0,
            Some(last) => {
                (self.chunks.len() - 1) * VALUES_PER_CHUNK + last.capacity().min(VALUES_PER_CHUNK)
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.chunks.iter().flatten()
    }
}

impl<T> Index<usize> for ChunkedValues<T> {
    type Output = T;

    fn index(&self, index: usize) -> &Self::Output {
        &self.chunks[index / VALUES_PER_CHUNK][index % VALUES_PER_CHUNK]
    }
}

impl<T> IndexMut<usize> for ChunkedValues<T> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.chunks[index / VALUES_PER_CHUNK][index % VALUES_PER_CHUNK]
    }
}

/// A borrowed witness, used identically by gate validation and proof generation.
#[derive(Clone, Copy, Debug)]
pub enum ValuesView<'a> {
    Slice(&'a [QM31]),
    Chunked(&'a ChunkedValues<QM31>),
}

impl ValuesView<'_> {
    pub fn len(&self) -> usize {
        match self {
            Self::Slice(values) => values.len(),
            Self::Chunked(values) => values.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Index<usize> for ValuesView<'_> {
    type Output = QM31;

    fn index(&self, index: usize) -> &Self::Output {
        match self {
            Self::Slice(values) => &values[index],
            Self::Chunked(values) => &values[index],
        }
    }
}

impl<'a> From<&'a [QM31]> for ValuesView<'a> {
    fn from(values: &'a [QM31]) -> Self {
        Self::Slice(values)
    }
}

impl<'a> From<&'a Vec<QM31>> for ValuesView<'a> {
    fn from(values: &'a Vec<QM31>) -> Self {
        Self::Slice(values.as_slice())
    }
}

impl<'a, const N: usize> From<&'a [QM31; N]> for ValuesView<'a> {
    fn from(values: &'a [QM31; N]) -> Self {
        Self::Slice(values)
    }
}

impl<'a> From<&'a ChunkedValues<QM31>> for ValuesView<'a> {
    fn from(values: &'a ChunkedValues<QM31>) -> Self {
        Self::Chunked(values)
    }
}

/// Represents a variable in a [Circuit].
///
/// A [Var] represents a `QM31` value.
/// In some cases, it may be restricted to an `M31` or a boolean value by adding constraints to the
/// circuit. For example, `x = x * x` will enforce that `x` is either `0` or `1`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Var {
    pub idx: usize,
}
impl std::fmt::Debug for Var {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}]", self.idx)
    }
}

/// Represents a variable that is guessed.
#[derive(PartialEq, Eq)]
pub enum GuessVar {
    // The guessed value is in the base field `M31`.
    M31(Var),
    // The guessed value is in the field `QM31`.
    QM31(Var),
    // The guessed value is a 16-bit unsigned integer.
    U16(Var),
}

/// Maximum number of compact guessed variables kept in one allocation.
const GUESSED_VARS_PER_CHUNK: usize = 1 << 14;

// The circuit's M31 address check is stricter than the representable range here.
// Keep the variant tag: each kind is finalized with a different constraint.
#[repr(u8)]
#[derive(PartialEq, Eq)]
enum CompactGuessVar {
    M31(u32),
    QM31(u32),
    U16(u32),
}

impl CompactGuessVar {
    fn from_guess(guess: GuessVar) -> Self {
        let compact =
            |var: Var| u32::try_from(var.idx).expect("guessed variable address exceeds u32::MAX");
        match guess {
            GuessVar::M31(var) => Self::M31(compact(var)),
            GuessVar::QM31(var) => Self::QM31(compact(var)),
            GuessVar::U16(var) => Self::U16(compact(var)),
        }
    }

    fn into_guess(self) -> GuessVar {
        let expand = |idx| Var {
            idx: usize::try_from(idx).expect("guessed variable address does not fit in usize"),
        };
        match self {
            Self::M31(idx) => GuessVar::M31(expand(idx)),
            Self::QM31(idx) => GuessVar::QM31(expand(idx)),
            Self::U16(idx) => GuessVar::U16(expand(idx)),
        }
    }
}

/// Append-only guessed variables, in the order in which their gates are finalized.
///
/// Chunks avoid large contiguous reallocations and are released as finalization
/// consumes them. Compact addresses never truncate an input variable index.
#[derive(Default, PartialEq, Eq)]
pub struct GuessVars {
    chunks: Vec<Vec<CompactGuessVar>>,
}

impl GuessVars {
    pub fn push(&mut self, guess: GuessVar) {
        let guess = CompactGuessVar::from_guess(guess);
        if self.chunks.last().is_none_or(|chunk| chunk.len() == GUESSED_VARS_PER_CHUNK) {
            self.chunks.push(Vec::new());
        }
        self.chunks.last_mut().expect("a chunk was just created").push(guess);
    }
}

pub struct GuessVarsIntoIter {
    chunks: std::iter::Flatten<std::vec::IntoIter<Vec<CompactGuessVar>>>,
}

impl Iterator for GuessVarsIntoIter {
    type Item = GuessVar;

    fn next(&mut self) -> Option<Self::Item> {
        self.chunks.next().map(CompactGuessVar::into_guess)
    }
}

impl IntoIterator for GuessVars {
    type Item = GuessVar;
    type IntoIter = GuessVarsIntoIter;

    fn into_iter(self) -> Self::IntoIter {
        GuessVarsIntoIter { chunks: self.chunks.into_iter().flatten() }
    }
}

/// Represents the information required to build a [Circuit].
///
/// Context can be used in two ways:
/// 1. To build just the [Circuit] with no concrete values for the variables.
/// 2. To build the [Circuit] with concrete `QM31` values for the variables.
///
/// In the first case the type `Value` is set to `NoValue`, and in the second case it is set to
/// `QM31`.
pub struct Context<Value: IValue> {
    pub circuit: Circuit,
    /// Present only while assigning values against a separately verified
    /// persistent topology. In that mode every gate-emission helper records
    /// public shape metadata here and drops the gate itself immediately.
    discarded_layout: Option<CircuitLayout>,
    constants: IndexMap<QM31, Var>,
    values: ChunkedValues<Value>,
    /// SSA wires whose scalar Boolean constraint was emitted by this context.
    proven_scalar_booleans: Vec<u64>,
    /// Counters tracking how many of each gate/operation were emitted while building the circuit.
    ///
    /// NOTE: These stats are independent of the arithmetization of the circuit — they count
    /// circuit-level operations, not AIR component rows, and do NOT account for all the extra
    /// gates that finalization appends (e.g. the padding gates added by `finalize_context`).
    /// Do not rely on them to size AIR components.
    // TODO(Ilya): Consider removing `stats` entirely.
    pub stats: Stats,
    /// Set of variables that were marked by the code as "unused".
    /// [Self::check_vars_used] checks that these are indeed unused.
    unused_vars: HashSet<usize>,
    /// Set of variables that were marked by the code as "maybe unused". These skip
    /// the checks in [Self::check_vars_used] entirely.
    maybe_unused_vars: HashSet<usize>,
    /// Set of variables that are not the result of a gate, but instead are provided by the prover.
    ///
    /// `None` if the set of guessed variables has already been finalized.
    ///
    /// See [crate::ops::guess].
    pub guessed_vars: Option<GuessVars>,
    /// Variables allocated by [Self::reserve] whose values have not been supplied yet. Assignment
    /// happens through method [Self::set_outputs]. Reading a reserved variable via
    /// [Self::get] triggers a debug assertion.
    reserved_vars: Vec<usize>,
    /// Debug only. If true, equality is asserted when adding the `eq` gate; if false, no
    /// assertion is made during construction and equality can be checked later at validation.
    pub assert_eq_on_eval: bool,
    /// Debug only. A map from variable name to the corresponding [Var].
    pub debug_info: HashMap<String, Var>,
}

impl<Value: IValue> Context<Value> {
    /// Creates a new context with `n_reserved` wires at addresses `3 + i`, for `i ∈ [0,
    /// n_reserved)`.
    pub fn new(n_reserved: usize) -> Self {
        let mut context = Self::default_with_topology_mode(false);
        for _ in 0..n_reserved {
            context.reserve();
        }
        context
    }

    fn new_values_only(n_reserved: usize) -> Self {
        let mut context = Self::default_with_topology_mode(true);
        for _ in 0..n_reserved {
            context.reserve();
        }
        context
    }

    /// Creates a context whose completed arithmetic/equality gate chunks are
    /// stored in the caller-supplied directory during topology construction.
    /// This is intended for bounded-memory topology preprocessing only.
    pub fn new_with_gate_spill(n_reserved: usize, directory: impl AsRef<Path>) -> io::Result<Self> {
        let mut context = Self::new(n_reserved);
        context.circuit.enable_gate_spill(directory)?;
        Ok(context)
    }

    /// Returns retained-circuit layout, or the matching ledger kept by a
    /// values-only assignment context.
    pub fn layout(&self) -> CircuitLayout {
        self.discarded_layout.unwrap_or_else(|| self.circuit.layout())
    }

    pub fn topology_is_discarded(&self) -> bool {
        self.discarded_layout.is_some()
    }

    fn increment_layout_counter(counter: &mut usize, kind: &str) {
        *counter = counter
            .checked_add(1)
            .unwrap_or_else(|| panic!("too many {kind} gates in values-only layout"));
    }

    /// Emits an Add gate, or records just its public row count for a
    /// values-only assignment. The latter never retains gate addresses.
    pub fn record_add_gate(&mut self, gate: Add) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.add_rows, "add");
        } else {
            self.circuit.add.push(gate);
        }
    }

    pub fn record_sub_gate(&mut self, gate: Sub) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.sub_rows, "sub");
        } else {
            self.circuit.sub.push(gate);
        }
    }

    pub fn record_mul_gate(&mut self, gate: Mul) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.mul_rows, "mul");
        } else {
            self.circuit.mul.push(gate);
        }
    }

    pub fn record_pointwise_mul_gate(&mut self, gate: PointwiseMul) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(
                &mut layout.pointwise_mul_rows,
                "pointwise multiplication",
            );
        } else {
            self.circuit.pointwise_mul.push(gate);
        }
    }

    pub fn record_eq_gate(&mut self, gate: Eq) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.eq_rows, "equality");
        } else {
            self.circuit.eq.push(gate);
        }
    }

    pub fn record_triple_xor_gate(&mut self, gate: TripleXor) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.triple_xor_rows, "triple-xor");
        } else {
            self.circuit.triple_xor.push(gate);
        }
    }

    pub fn record_m31_to_u32_gate(&mut self, gate: M31ToU32) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.m31_to_u32_rows, "m31-to-u32");
        } else {
            self.circuit.m31_to_u32.push(gate);
        }
    }

    /// Counts the uses of a component outside the generic circuit. A values-only
    /// assignment keeps no topology, so it records nothing.
    pub fn record_native_use(&mut self, gate: NativeUse) {
        if self.discarded_layout.is_none() {
            self.circuit.native.push(gate);
        }
    }

    pub fn record_blake_g_gate(&mut self, gate: BlakeGGate) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.blake_g_gate_rows, "blake-g");
        } else {
            self.circuit.blake_g_gate.push(gate);
        }
    }

    pub fn record_permutation_gate(&mut self, gate: Permutation) {
        if let Some(layout) = &mut self.discarded_layout {
            let rows = gate
                .inputs
                .len()
                .checked_add(gate.outputs.len())
                .expect("permutation row count overflows usize");
            Self::increment_layout_counter(&mut layout.permutation_gates, "permutation");
            layout.permutation_rows = layout
                .permutation_rows
                .checked_add(rows)
                .expect("permutation row count overflows usize");
        } else {
            self.circuit.permutation.push(gate);
        }
    }

    pub fn record_output_gate(&mut self, gate: Output) {
        if let Some(layout) = &mut self.discarded_layout {
            Self::increment_layout_counter(&mut layout.output_rows, "output");
        } else {
            self.circuit.output.push(gate);
        }
    }

    pub fn values(&self) -> &ChunkedValues<Value> {
        &self.values
    }

    pub fn constants(&self) -> &IndexMap<QM31, Var> {
        &self.constants
    }

    pub fn zero(&self) -> Var {
        Var { idx: 0 }
    }

    pub fn one(&self) -> Var {
        Var { idx: 1 }
    }

    pub fn u(&self) -> Var {
        Var { idx: U_VAR_IDX }
    }

    /// Emits `var * (var - 1) = 0` once for this scalar QM31 wire.
    /// Packed coordinate-wise Boolean values satisfy a different predicate.
    pub fn require_boolean_once(&mut self, var: Var) {
        assert!(var.idx < self.values.len(), "Boolean variable index is out of bounds");
        if var == self.zero() || var == self.one() {
            return;
        }
        let word = var.idx / u64::BITS as usize;
        let mask = 1u64 << (var.idx % u64::BITS as usize);
        if self.proven_scalar_booleans.get(word).is_some_and(|bits| bits & mask != 0) {
            return;
        }
        let difference = sub(self, var, self.one());
        let polynomial = mul(self, var, difference);
        eq(self, polynomial, self.zero());
        // A failed emission must never authorize skipping a later constraint.
        if self.proven_scalar_booleans.len() <= word {
            self.proven_scalar_booleans.resize(word + 1, 0);
        }
        self.proven_scalar_booleans[word] |= mask;
    }

    /// Creates a new variable.
    pub fn new_var(&mut self, value: Value) -> Var {
        let idx = self.circuit.n_vars;
        self.circuit.n_vars =
            self.circuit.n_vars.checked_add(1).expect("too many circuit variables");
        if let Some(layout) = &mut self.discarded_layout {
            layout.n_vars = layout.n_vars.checked_add(1).expect("too many circuit variables");
        }
        self.values.push(value);
        Var { idx }
    }

    /// Returns the value of a variable.
    pub fn get(&self, var: Var) -> Value {
        assert!(!self.reserved_vars.contains(&var.idx), "read of reserved variable",);
        self.values[var.idx]
    }

    /// Allocates a fresh variable with no concrete value yet.
    ///
    /// Reading the value before assignment triggers a debug assertion in [`Self::get`].
    pub fn reserve(&mut self) -> Var {
        let reserved = self.new_var(Value::placeholder());
        self.reserved_vars.push(reserved.idx);
        reserved
    }

    /// Given a vector of variables, it copies their values into the reserved variables and marks
    /// the reserved variables as outputs. It also adds an `Add` gate to yield and constrain the
    /// reserved vars.
    ///
    /// Panics if `vars` has a different length than the number of the currently reserved variables.
    pub fn set_outputs(&mut self, vars: &[Var]) {
        for (reserved, var) in zip_eq(std::mem::take(&mut self.reserved_vars), vars) {
            let value = self.get(*var);
            self.values[reserved] = value;
            self.record_add_gate(Add::new(var.idx, self.zero().idx, reserved));
            output(self, Var { idx: reserved });
        }
    }

    pub fn constant(&mut self, value: QM31) -> Var {
        if let Some(var) = self.constants.get(&value) {
            *var
        } else {
            let var = self.new_var(Value::from_qm31(value));
            self.constants.insert(value, var);
            var
        }
    }

    /// Marks a variable as unused.
    ///
    /// See [Self::check_vars_used].
    pub fn mark_as_unused(&mut self, var: Var) {
        assert!(self.unused_vars.insert(var.idx));
    }

    /// Marks a variable as "maybe unused".
    ///
    /// See [Self::check_vars_used].
    pub fn mark_as_maybe_unused(&mut self, var: &Var) {
        assert!(self.maybe_unused_vars.insert(var.idx));
    }

    /// Checks that all the variables that were defined are used in the circuit by some gate.
    ///
    /// This is a sanity check for the correction of the circuit.
    ///
    /// Variables that were marked as unused by the code are excluded.
    pub fn check_vars_used(&self) {
        assert!(
            !self.topology_is_discarded(),
            "circuit topology was discarded; variable-use validation is unavailable"
        );
        let var_uses = self.circuit.compute_multiplicities().0;
        for (idx, uses) in var_uses.iter().enumerate() {
            let unused = *uses == 0;
            let marked_as_unused = self.unused_vars.contains(&idx);
            if !unused && marked_as_unused {
                panic!("Variable {idx} is used but marked as unused");
            }
            if unused && !(marked_as_unused || self.maybe_unused_vars.contains(&idx)) {
                panic!("Variable {idx} is unused but not marked as unused");
            }
        }
    }

    /// Finalizes the set of guessed variables by adding a trivial constraint for each guessed
    /// variable.
    ///
    /// Each gate in the circuit has lookups for its inputs (use lookups) and outputs (yield
    /// lookups).
    /// For the lookup constraints to hold and be sound, we need to make sure that each variable
    /// appears exactly once as a yield lookup.
    /// For guessed value, add a trivial constraint so that the new variable appears once as
    /// a yield.
    ///
    /// This is `pub(crate)` and only called internally by [`Self::finalize`]. Tests that need to
    /// run this step in isolation go through [`crate::test_utils::finalize_guessed_vars`].
    pub(crate) fn finalize_guessed_vars(&mut self) {
        for guessed_var in self.guessed_vars.take().unwrap() {
            match guessed_var {
                // An M31 guess must be constrained to the base field. Pointwise-multiplying by
                // `one = (1, 0, 0, 0)` forces the upper three M31 limbs to zero, and yields `var`.
                GuessVar::M31(var) => {
                    pointwise_mul_into(self, var, self.one(), var);
                }
                // A QM31 guess is unrestricted; the trivial `var + 0 = var` gate only yields `var`.
                GuessVar::QM31(var) => {
                    add_into(self, var, self.zero(), var);
                }
                GuessVar::U16(var) => {
                    // A U16 guess must be constrained to a 16-bit unsigned integer.
                    // Asserting `(x, 0, 0, 0) == (x & 0xFFFF, x >> 16, 0, 0)` forces `x >> 16`
                    // to be zero, i.e. `x` to be a 16-bit unsigned integer.
                    m31_to_u32_into(self, var, var);
                }
            }
        }
    }

    pub fn finalize(mut self, check_vars_used: bool) -> FinalizedContext<Value> {
        assert!(
            !self.topology_is_discarded(),
            "circuit topology was discarded; use ValuesOnlyContext::finalize_for_cached_topology"
        );
        assert!(
            self.reserved_vars.is_empty(),
            "Some reserved variables were never assigned (idxs: {:?})",
            self.reserved_vars,
        );
        finalize_constants(&mut self);
        if check_vars_used {
            self.check_vars_used();
        }
        self.finalize_guessed_vars();
        self.proven_scalar_booleans = Vec::new();
        FinalizedContext { context: self }
    }
}

impl<Value: IValue> Context<Value> {
    fn default_with_topology_mode(discard_topology: bool) -> Self {
        let mut res = Self {
            circuit: if discard_topology {
                Circuit::discarded_topology()
            } else {
                Circuit::default()
            },
            discarded_layout: discard_topology.then(CircuitLayout::default),
            constants: IndexMap::new(),
            values: ChunkedValues::default(),
            proven_scalar_booleans: Vec::new(),
            stats: Stats::default(),
            unused_vars: HashSet::new(),
            maybe_unused_vars: HashSet::new(),
            guessed_vars: Some(GuessVars::default()),
            reserved_vars: vec![],
            assert_eq_on_eval: false,
            debug_info: HashMap::new(),
        };
        // Register zero, one, and u as the first constants.
        res.constant(QM31::zero());
        res.constant(QM31::one());
        let u_var = res.constant(U_VALUE); // u at idx 2
        assert_eq!(u_var.idx, U_VAR_IDX);
        // Add `u` to the outputs.
        output(&mut res, u_var);
        res
    }
}

impl<Value: IValue> Default for Context<Value> {
    fn default() -> Self {
        Self::default_with_topology_mode(false)
    }
}

/// Error returned when code tries to treat a values-only assignment as a
/// retained circuit. The static topology must instead come from the verified
/// persistent preprocessing cache bound to [`CircuitLayout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscardedTopologyError;

impl std::fmt::Display for DiscardedTopologyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "circuit topology was discarded; values-only assignments require an independently \
             verified static circuit cache",
        )
    }
}

impl std::error::Error for DiscardedTopologyError {}

/// Witness-assignment context for a fixed, independently verified circuit
/// topology. Existing constraint builders still receive a normal
/// `&mut Context<QM31>` through [`Self::build`], so their arithmetic and
/// variable allocation are unchanged. Gate objects are never retained or
/// spilled; only non-secret layout counters are kept.
pub struct ValuesOnlyContext {
    context: Context<QM31>,
}

impl ValuesOnlyContext {
    pub fn new(n_reserved: usize) -> Self {
        Self { context: Context::new_values_only(n_reserved) }
    }

    /// Invokes an existing constraint builder without exposing a dereference
    /// from this values-only wrapper. Builders continue to calculate exactly
    /// the same witness values and call the same gate-emission APIs.
    pub fn build<R>(&mut self, build: impl for<'a> FnOnce(&'a mut Context<QM31>) -> R) -> R {
        build(&mut self.context)
    }

    pub fn values(&self) -> &ChunkedValues<QM31> {
        self.context.values()
    }

    pub fn layout(&self) -> CircuitLayout {
        self.context.layout()
    }

    /// Finalizes constants and guessed variables using the normal constraint
    /// code, but deliberately does not perform a topology-use audit. That
    /// audit is meaningful only for the separately constructed static circuit
    /// and its verified cache.
    pub fn finalize_for_cached_topology(mut self) -> ValuesOnlyFinalizingContext {
        assert!(
            self.context.reserved_vars.is_empty(),
            "Some reserved variables were never assigned (idxs: {:?})",
            self.context.reserved_vars,
        );
        finalize_constants(&mut self.context);
        self.context.finalize_guessed_vars();
        self.context.proven_scalar_booleans = Vec::new();
        ValuesOnlyFinalizingContext { context: self.context }
    }
}

/// Values-only assignment after constants and guessed variables have been
/// finalized, but before the existing shared ZK blinding and padding helpers
/// append their rows. This phase prevents callers from accidentally returning
/// an unpadded or unblinded assignment as a complete witness.
pub struct ValuesOnlyFinalizingContext {
    context: Context<QM31>,
}

impl ValuesOnlyFinalizingContext {
    /// Gives the shared finalization helpers controlled access to the same
    /// context used by the existing retained-topology path.
    pub fn with_context_mut<R>(
        &mut self,
        apply: impl for<'a> FnOnce(&'a mut Context<QM31>) -> R,
    ) -> R {
        apply(&mut self.context)
    }

    pub fn layout(&self) -> CircuitLayout {
        self.context.layout()
    }

    pub fn values(&self) -> &ChunkedValues<QM31> {
        self.context.values()
    }

    /// Drops all builder-only state and returns secret witness values together
    /// with only public layout metadata. The returned type intentionally does
    /// not expose a circuit or any preprocessing API.
    pub fn finish(self) -> FinalizedValuesOnlyContext {
        assert!(
            self.context.reserved_vars.is_empty(),
            "Some reserved variables were never assigned (idxs: {:?})",
            self.context.reserved_vars,
        );
        assert!(
            self.context.guessed_vars.is_none(),
            "values-only finalization must constrain guessed variables before finishing"
        );
        let layout =
            self.context.discarded_layout.expect("values-only finalization lost its layout ledger");
        assert!(
            self.context.circuit.topology_is_discarded(),
            "values-only finalization unexpectedly retained a circuit topology"
        );
        assert_eq!(
            layout.n_vars,
            self.context.values.len(),
            "values-only layout and witness value count diverged"
        );
        FinalizedValuesOnlyContext {
            values: self.context.values,
            layout,
            stats: self.context.stats,
        }
    }
}

/// A private witness assignment ready for a cache-backed prover. It contains
/// no static gate topology, no preprocessing columns, and no blinding seed.
pub struct FinalizedValuesOnlyContext {
    values: ChunkedValues<QM31>,
    layout: CircuitLayout,
    stats: Stats,
}

impl FinalizedValuesOnlyContext {
    pub fn values(&self) -> &ChunkedValues<QM31> {
        &self.values
    }

    pub fn layout(&self) -> &CircuitLayout {
        &self.layout
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn get(&self, var: Var) -> QM31 {
        self.values[var.idx]
    }

    /// A values-only result is never a circuit validation result. Callers must
    /// compare [`Self::layout`] to trusted cache metadata and use the normal
    /// prover/verifier path for validation.
    pub fn validate_circuit(&self) -> Result<(), DiscardedTopologyError> {
        Err(DiscardedTopologyError)
    }

    pub fn check_vars_used(&self) -> Result<(), DiscardedTopologyError> {
        Err(DiscardedTopologyError)
    }
}

/// A context with real QM31 values.
pub type TraceContext = Context<QM31>;

impl TraceContext {
    /// Returns `true` if the values satisfy the circuit.
    pub fn is_circuit_valid(&self) -> bool {
        assert!(
            !self.topology_is_discarded(),
            "circuit topology was discarded; values-only assignments cannot be validated as \
             circuits"
        );
        self.circuit.check(self.values()).is_ok()
    }

    /// Validates that the values satisfy the circuit.
    pub fn validate_circuit(&self) {
        assert!(
            !self.topology_is_discarded(),
            "circuit topology was discarded; values-only assignments cannot be validated as \
             circuits"
        );
        self.circuit.check(self.values()).unwrap();
    }

    pub fn enable_assert_eq_on_eval(&mut self) {
        self.assert_eq_on_eval = true;
    }
}

pub struct FinalizedContext<Value: IValue> {
    pub context: Context<Value>,
}

impl<Value: IValue> FinalizedContext<Value> {
    pub fn circuit(&self) -> &Circuit {
        &self.context.circuit
    }

    pub fn stats(&self) -> &Stats {
        &self.context.stats
    }

    pub fn values(&self) -> &ChunkedValues<Value> {
        self.context.values()
    }

    pub fn check_vars_used(&self) {
        self.context.check_vars_used();
    }

    pub fn get(&self, var: Var) -> Value {
        self.context.get(var)
    }
}

impl FinalizedContext<QM31> {
    pub fn is_circuit_valid(&self) -> bool {
        self.context.is_circuit_valid()
    }

    pub fn validate_circuit(&self) {
        self.context.validate_circuit();
    }
}
