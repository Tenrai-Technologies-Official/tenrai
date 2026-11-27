use circuits::blake::{blake_g_gate, m31_to_u32, triple_xor};
use circuits::circuit::{Circuit, CircuitLayout};
use circuits::context::{Context, FinalizedContext, ValuesOnlyFinalizingContext, Var};
use circuits::eval;
use circuits::ivalue::{IValue, qm31_from_u32s};
use circuits::ops::{add_into, eq};
use circuits::wrappers::{M31Wrapper, U32Wrapper};
use rand_chacha::rand_core::{RngCore, SeedableRng};

use crate::N_LANES;

fn pad_qm31_ops(context: &mut Context<impl IValue>, target: usize) {
    let qm31_ops_n_rows = context.layout().qm31_ops_rows();
    assert!(qm31_ops_n_rows <= target);
    let one = context.one();
    for _ in qm31_ops_n_rows..target {
        // Use 1 + 1 to work around + zero optimization.
        eval!(context, (one) + (one));
    }
}

fn pad_eq(context: &mut Context<impl IValue>, target: usize) {
    let eq_n_rows = context.layout().eq_rows;
    assert!(eq_n_rows <= target);
    let zero = context.zero();
    for _ in eq_n_rows..target {
        circuits::ops::eq(context, zero, zero);
    }
}

fn pad_triple_xor(context: &mut Context<impl IValue>, target: usize) {
    let n_rows = context.layout().triple_xor_rows;
    assert!(n_rows <= target);
    let zero = U32Wrapper::const_u32(context, 0);
    for _ in n_rows..target {
        circuits::blake::triple_xor(context, zero, zero, zero);
    }
}

fn pad_m31_to_u32(context: &mut Context<impl IValue>, target: usize) {
    let n_rows = context.layout().m31_to_u32_rows;
    assert!(n_rows <= target);
    let zero = M31Wrapper::const_m31(context, 0.into());
    for _ in n_rows..target {
        circuits::blake::m31_to_u32(context, zero);
    }
}

fn pad_blake_g_gate(context: &mut Context<impl IValue>, target: usize) {
    let n_rows = context.layout().blake_g_gate_rows;
    assert!(n_rows <= target);
    let zero = U32Wrapper::const_u32(context, 0);
    for _ in n_rows..target {
        blake_g_gate(context, zero, zero, zero, zero, zero, zero);
    }
}

/// Pads the components to the next power of two of each component.
/// Appends gates to the context so that the resulting AIR components have length equal to a power
/// of two.
// TODO(Gali): Have it under a trait.
// TODO(Ilya): Make it pub(crate).
pub fn pad_context(context: &mut FinalizedContext<impl IValue>) {
    // Padding the components to a power of two.
    let padded_sizes = compute_padded_sizes(context);
    pad_to_targets(context, &padded_sizes);
}

/// Applies the same deterministic padding rows to a values-only assignment.
/// The caller must later bind the returned layout to an independently
/// verified static circuit cache; this function never recreates topology.
pub fn pad_values_only_context(context: &mut ValuesOnlyFinalizingContext) {
    let padded_sizes = compute_padded_sizes_values_only(context);
    pad_values_only_to_targets(context, &padded_sizes);
}

/// Pads each component to its target size by appending trivial gates. The target sizes are passed
/// in parameter `targets`.
pub fn pad_to_targets(context: &mut FinalizedContext<impl IValue>, targets: &ComponentSizes) {
    pad_inner_context(&mut context.context, targets);
}

/// Applies explicit component targets to a values-only assignment using the
/// same gate-emission operations as [`pad_to_targets`].
pub fn pad_values_only_to_targets(
    context: &mut ValuesOnlyFinalizingContext,
    targets: &ComponentSizes,
) {
    context.with_context_mut(|inner_context| pad_inner_context(inner_context, targets));
}

fn pad_inner_context(context: &mut Context<impl IValue>, targets: &ComponentSizes) {
    pad_eq(context, targets.eq);
    pad_qm31_ops(context, targets.qm31_ops);
    pad_triple_xor(context, targets.triple_xor);
    pad_m31_to_u32(context, targets.m31_to_u32);
    pad_blake_g_gate(context, targets.blake_g_gate);
}

/// Adds random values to the qm31_ops component via trivial.
/// the padding is
/// x + 0 = x
/// 0 + y = y
/// 0 + z = z
fn qm31_zk_blinding(context: &mut Context<impl IValue>, rng: &mut impl RngCore) {
    let zero = context.zero();
    let value_x = qm31_from_u32s(rng.next_u32(), rng.next_u32(), rng.next_u32(), rng.next_u32());
    let x = context.new_var(IValue::from_qm31(value_x));
    add_into(context, x, zero, x);
    let value_y = qm31_from_u32s(rng.next_u32(), rng.next_u32(), rng.next_u32(), rng.next_u32());
    let y = context.new_var(IValue::from_qm31(value_y));
    add_into(context, zero, y, y);
    let value_z = qm31_from_u32s(rng.next_u32(), rng.next_u32(), rng.next_u32(), rng.next_u32());
    let z = context.new_var(IValue::from_qm31(value_z));
    add_into(context, z, zero, z);
}

/// Adds a random value to the eq component via a trivial `x == x` equality, blinding the eq trace.
///
/// Note that we don't use the guess function here because we want to be able to run this after
/// finalize_guessed_vars.
fn eq_zk_blinding(context: &mut Context<impl IValue>, rng: &mut impl RngCore) {
    let zero = context.zero();
    let value = qm31_from_u32s(rng.next_u32(), rng.next_u32(), rng.next_u32(), rng.next_u32());
    let x = context.new_var(IValue::from_qm31(value));
    // yield x.
    add_into(context, x, zero, x);
    eq(context, x, x);
}

/// Creates a fresh variable holding a random `u32` value, encoded as `(low_u16, high_u16, 0, 0)`,
/// and yields it via a trivial `x + 0 = x` add gate so it can be used as a gate input.
///
/// Note that we don't use the guess function here because we want to be able to run this after
/// finalize_guessed_vars.
fn random_u32_var(context: &mut Context<impl IValue>, rng: &mut impl RngCore) -> U32Wrapper<Var> {
    let zero = context.zero();
    let x = context.new_var(*IValue::pack_u32(rng.next_u32()).raw());
    add_into(context, x, zero, x);
    U32Wrapper::new_unsafe(x)
}

/// Creates a fresh variable holding a random `M31` value, encoded as `(x, 0, 0, 0)`, and yields it
/// via a trivial `x + 0 = x` add gate so it can be used as a gate input.
///
/// Note that we don't use the guess function here because we want to be able to run this after
/// finalize_guessed_vars.
fn random_m31_var(context: &mut Context<impl IValue>, rng: &mut impl RngCore) -> M31Wrapper<Var> {
    let zero = context.zero();
    let x = context.new_var(IValue::from_qm31(qm31_from_u32s(rng.next_u32(), 0, 0, 0)));
    add_into(context, x, zero, x);
    M31Wrapper::new_unsafe(x)
}

/// Adds a random row to the triple_xor component, blinding its trace.
fn triple_xor_zk_blinding(context: &mut Context<impl IValue>, rng: &mut impl RngCore) {
    let a = random_u32_var(context, rng);
    let b = random_u32_var(context, rng);
    let c = random_u32_var(context, rng);
    triple_xor(context, a, b, c);
}

/// Adds a random row to the m31_to_u32 component, blinding its trace.
fn m31_to_u32_zk_blinding(context: &mut Context<impl IValue>, rng: &mut impl RngCore) {
    let input = random_m31_var(context, rng);
    m31_to_u32(context, input);
}

/// Adds a random row to the blake_g_gate component, blinding its trace.
fn blake_g_gate_zk_blinding(context: &mut Context<impl IValue>, rng: &mut impl RngCore) {
    let a = random_u32_var(context, rng);
    let b = random_u32_var(context, rng);
    let c = random_u32_var(context, rng);
    let d = random_u32_var(context, rng);
    let f0 = random_u32_var(context, rng);
    let f1 = random_u32_var(context, rng);
    blake_g_gate(context, a, b, c, d, f0, f1);
}

/// Adds ZK blinding to the circuit by adding random rows to all the witness components: qm31_ops,
/// eq, triple_xor, m31_to_u32, and blake_g_gate. The fresh input variables are yielded through
/// trivial `x + 0 = x` add gates in the qm31_ops component.
pub fn add_zk_blinding(
    context: &mut FinalizedContext<impl IValue>,
    seed_bytes: [u8; 32],
    n_padding: usize,
) {
    add_zk_blinding_inner(&mut context.context, seed_bytes, n_padding);
}

/// Applies the existing ZK blinding construction to a values-only assignment.
/// The seed remains caller-owned and transient; it is never placed in the
/// resulting values-only object or a shared preprocessing cache.
pub fn add_zk_blinding_values_only(
    context: &mut ValuesOnlyFinalizingContext,
    seed_bytes: [u8; 32],
    n_padding: usize,
) {
    context.with_context_mut(|inner_context| {
        add_zk_blinding_inner(inner_context, seed_bytes, n_padding)
    });
}

fn add_zk_blinding_inner(
    context: &mut Context<impl IValue>,
    seed_bytes: [u8; 32],
    n_padding: usize,
) {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed(seed_bytes);
    for _ in 0..n_padding {
        qm31_zk_blinding(context, &mut rng);
        eq_zk_blinding(context, &mut rng);
        triple_xor_zk_blinding(context, &mut rng);
        m31_to_u32_zk_blinding(context, &mut rng);
        blake_g_gate_zk_blinding(context, &mut rng);
    }
}

/// Helper struct containing the sizes of the AIR components of a circuit.
#[derive(Debug, Clone, PartialEq)]
pub struct ComponentSizes {
    pub eq: usize,
    pub qm31_ops: usize,
    pub m31_to_u32: usize,
    pub triple_xor: usize,
    pub blake_g_gate: usize,
}

impl ComponentSizes {
    /// Applies `f` to every component's size.
    pub fn map(&self, f: impl Fn(usize) -> usize) -> ComponentSizes {
        ComponentSizes {
            eq: f(self.eq),
            qm31_ops: f(self.qm31_ops),
            m31_to_u32: f(self.m31_to_u32),
            triple_xor: f(self.triple_xor),
            blake_g_gate: f(self.blake_g_gate),
        }
    }

    /// Combines two sets of sizes componentwise with `f`.
    pub fn zip(&self, other: &ComponentSizes, f: impl Fn(usize, usize) -> usize) -> ComponentSizes {
        ComponentSizes {
            eq: f(self.eq, other.eq),
            qm31_ops: f(self.qm31_ops, other.qm31_ops),
            m31_to_u32: f(self.m31_to_u32, other.m31_to_u32),
            triple_xor: f(self.triple_xor, other.triple_xor),
            blake_g_gate: f(self.blake_g_gate, other.blake_g_gate),
        }
    }

    /// The component-wise maximum of two sets of sizes. Padding several circuits to this shared
    /// target is what lets a single AIR verify executions of any of them.
    pub fn elementwise_max(&self, other: &ComponentSizes) -> ComponentSizes {
        self.zip(other, std::cmp::max)
    }
}

// Prints the sizes and the log base 2 rounded up.
impl std::fmt::Display for ComponentSizes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format!(
            "eq={:>2} (log: {}),  qm31_ops={:>2} (log: {}), m31_to_u32={:>2} (log: {}), \
             triple_xor={:>2} (log: {}), blake_g_gate={:>2} (log: {})",
            self.eq,
            self.eq.next_power_of_two().ilog2(),
            self.qm31_ops,
            self.qm31_ops.next_power_of_two().ilog2(),
            self.m31_to_u32,
            self.m31_to_u32.next_power_of_two().ilog2(),
            self.triple_xor,
            self.triple_xor.next_power_of_two().ilog2(),
            self.blake_g_gate,
            self.blake_g_gate.next_power_of_two().ilog2(),
        ))
    }
}

/// The raw (non-padded) row count of each AIR component, i.e. [`compute_padded_sizes`] before its
/// power-of-two rounding.
pub fn raw_component_sizes(context: &FinalizedContext<impl IValue>) -> ComponentSizes {
    component_sizes_for_layout(context.context.layout())
}

/// Raw component sizes recorded by a values-only assignment. These public
/// counters are what a cache-backed prover must compare against its trusted
/// static-cache metadata before consuming the private witness values.
pub fn raw_component_sizes_values_only(context: &ValuesOnlyFinalizingContext) -> ComponentSizes {
    component_sizes_for_layout(context.layout())
}

fn component_sizes_for_layout(layout: CircuitLayout) -> ComponentSizes {
    ComponentSizes {
        eq: layout.eq_rows,
        qm31_ops: layout.qm31_ops_rows(),
        m31_to_u32: layout.m31_to_u32_rows,
        triple_xor: layout.triple_xor_rows,
        blake_g_gate: layout.blake_g_gate_rows,
    }
}

pub fn compute_padded_sizes(context: &FinalizedContext<impl IValue>) -> ComponentSizes {
    raw_component_sizes(context).map(padded_size)
}

/// Padded component sizes for a values-only assignment, computed by the same
/// sizing rule used by retained circuit construction.
pub fn compute_padded_sizes_values_only(context: &ValuesOnlyFinalizingContext) -> ComponentSizes {
    raw_component_sizes_values_only(context).map(padded_size)
}

/// Computes the number of rows in the qm31_ops AIR component.
pub fn qm31_ops_n_rows(circuit: &Circuit) -> usize {
    circuit.n_qm31_ops_rows()
}

pub fn padded_size(n_rows: usize) -> usize {
    std::cmp::max(n_rows.next_power_of_two(), N_LANES)
}

#[cfg(test)]
mod test {
    use circuits::context::{Context, ValuesOnlyContext};
    use circuits::ivalue::qm31_from_u32s;
    use circuits::ops::{add, eq, mul};
    use stwo::core::fields::qm31::QM31;

    use super::{
        add_zk_blinding, add_zk_blinding_values_only, pad_context, pad_values_only_context,
        raw_component_sizes, raw_component_sizes_values_only,
    };

    fn build(context: &mut Context<QM31>) {
        let left = context.new_var(qm31_from_u32s(7, 0, 0, 0));
        let right = context.new_var(qm31_from_u32s(11, 0, 0, 0));
        let sum = add(context, left, right);
        let product = mul(context, sum, context.one());
        eq(context, product, sum);
    }

    #[test]
    fn values_only_padding_and_blinding_match_retained_context() {
        const SEED: [u8; 32] = [0x5a; 32];
        const BLINDING_ROWS: usize = 2;

        let mut retained = Context::<QM31>::new(0);
        build(&mut retained);
        let mut retained = retained.finalize(false);
        add_zk_blinding(&mut retained, SEED, BLINDING_ROWS);
        pad_context(&mut retained);

        let mut values_only = ValuesOnlyContext::new(0);
        values_only.build(build);
        let mut values_only = values_only.finalize_for_cached_topology();
        add_zk_blinding_values_only(&mut values_only, SEED, BLINDING_ROWS);
        pad_values_only_context(&mut values_only);

        assert_eq!(raw_component_sizes_values_only(&values_only), raw_component_sizes(&retained));
        assert_eq!(values_only.layout(), retained.circuit().layout());
        let values_only = values_only.finish();
        assert_eq!(
            values_only.values().iter().copied().collect::<Vec<_>>(),
            retained.values().iter().copied().collect::<Vec<_>>()
        );
        assert_eq!(*values_only.layout(), retained.circuit().layout());
    }
}
