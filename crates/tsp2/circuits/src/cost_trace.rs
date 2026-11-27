//! Counts what the generic circuit builder emits, for the cost tests.

use circuit_common::finalize::{compute_padded_sizes, raw_component_sizes};
use circuits::{
    context::{Context, FinalizedContext},
    ivalue::IValue,
};
use serde::Serialize;
#[cfg(test)]
use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

// Number SHA-512 compressions for diagnostic reports.
// The ordinal labels builder output only.
// Circuit constraints and witness values do not depend on it.
static SHA512_COMPRESSION_ORDINAL: AtomicUsize = AtomicUsize::new(0);

// These test-only counts describe parts of one compression.
// They overlap the schedule, round and feed-forward totals.
// Use them as breakdowns of those totals.
#[cfg(test)]
thread_local! {
    static SHA512_OPERATION_TALLY: RefCell<Option<Sha512OperationTally>> = const { RefCell::new(None) };
}

#[cfg(test)]
#[derive(Default)]
struct Sha512OperationTally {
    ordinal: usize,
    word_add: GateCounts,
    word_sum: GateCounts,
    word_xor: GateCounts,
    word_choose: GateCounts,
    word_majority: GateCounts,
}

/// Existing SHA-512 word-level gadget families. A tally is active only for a requested
/// one-compression diagnostic.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum Sha512Operation {
    Add,
    /// One modular sum of two or more SHA-512 words. This is distinct from
    /// `Add`: the optimized gadget binds one shared carry trace for all
    /// addends instead of materialising a cascade of binary ripple adders.
    Sum,
    Xor,
    Choose,
    Majority,
}

pub(crate) fn next_sha512_compression_ordinal() -> usize {
    SHA512_COMPRESSION_ORDINAL.fetch_add(1, Ordering::Relaxed) + 1
}

/// Pre-finalization gate and variable counters from one existing builder context. `guessed` is
/// diagnostic metadata, not a gate count.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct GateCounts {
    pub(crate) n_vars: usize,
    pub(crate) gate_total: usize,
    pub(crate) guessed: usize,
    pub(crate) add: usize,
    pub(crate) sub: usize,
    pub(crate) mul: usize,
    pub(crate) pointwise_mul: usize,
    pub(crate) eq: usize,
    pub(crate) triple_xor: usize,
    pub(crate) m31_to_u32: usize,
    pub(crate) blake_g_gate: usize,
    pub(crate) permutation_gates: usize,
    pub(crate) permutation_terms: usize,
    pub(crate) output: usize,
    pub(crate) qm31_ops_rows: usize,
    pub(crate) inversions: usize,
    pub(crate) divisions: usize,
    pub(crate) blake_updates: usize,
}

/// Logical gate counts independent of the backend's storage layout.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct GateStorageInventory {
    pub(crate) n_vars: usize,
    pub(crate) pointwise_mul_len: usize,
    pub(crate) eq_len: usize,
    pub(crate) eq_element_bytes: usize,
    pub(crate) triple_xor_len: usize,
    pub(crate) m31_to_u32_len: usize,
    pub(crate) blake_g_gate_len: usize,
    pub(crate) permutation_len: usize,
    pub(crate) output_len: usize,
}

impl GateStorageInventory {
    pub(crate) fn capture<Value: IValue>(context: &Context<Value>) -> Self {
        let circuit = &context.circuit;
        let eq_element_bytes = std::mem::size_of::<circuits::circuit::Eq>();
        Self {
            n_vars: circuit.n_vars,
            pointwise_mul_len: circuit.pointwise_mul.len(),
            eq_len: circuit.eq.len(),
            eq_element_bytes,
            triple_xor_len: circuit.triple_xor.len(),
            m31_to_u32_len: circuit.m31_to_u32.len(),
            blake_g_gate_len: circuit.blake_g_gate.len(),
            permutation_len: circuit.permutation.len(),
            output_len: circuit.output.len(),
        }
    }
}

/// Emits a storage-independent gate snapshot only for a requested test diagnostic. It reads
/// existing allocation metadata and never creates a circuit gate.
pub(crate) fn report_contiguous_gate_storage<Value: IValue>(scope: &str, context: &Context<Value>) {
    if !enabled() {
        return;
    }
    let storage = GateStorageInventory::capture(context);
    let payload = serde_json::json!({
        "schema": "tsp2-gate-storage-inventory-v2",
        "scope": scope,
        "storage": storage,
    });
    eprintln!("TSP2_GATE_STORAGE_JSON {payload}");
}

impl GateCounts {
    pub(crate) fn capture<Value: IValue>(context: &Context<Value>) -> Self {
        // Count constraints independently of whether their gate vectors are retained.
        let layout = context.layout();
        Self {
            n_vars: layout.n_vars,
            // Sum the counts for the gate classes in `Circuit::all_gates()`.
            // Layout counts give constant-time snapshots
            // even after discarding the topology.
            gate_total: [
                layout.add_rows,
                layout.sub_rows,
                layout.mul_rows,
                layout.pointwise_mul_rows,
                layout.eq_rows,
                layout.triple_xor_rows,
                layout.m31_to_u32_rows,
                layout.blake_g_gate_rows,
                layout.permutation_gates,
                layout.output_rows,
            ]
            .into_iter()
            .try_fold(0_usize, |total, count| total.checked_add(count))
            .expect("a circuit gate count must fit usize"),
            guessed: context.stats.guess,
            add: layout.add_rows,
            sub: layout.sub_rows,
            mul: layout.mul_rows,
            pointwise_mul: layout.pointwise_mul_rows,
            eq: layout.eq_rows,
            triple_xor: layout.triple_xor_rows,
            m31_to_u32: layout.m31_to_u32_rows,
            blake_g_gate: layout.blake_g_gate_rows,
            permutation_gates: layout.permutation_gates,
            permutation_terms: layout.permutation_rows,
            output: layout.output_rows,
            qm31_ops_rows: layout.qm31_ops_rows(),
            inversions: context.stats.inv,
            divisions: context.stats.div,
            blake_updates: context.stats.blake_updates,
        }
    }

    pub(crate) fn checked_delta_from(self, previous: Self) -> Self {
        macro_rules! delta {
            ($field:ident) => {
                self.$field.checked_sub(previous.$field).expect(
                    "a cost-trace counter must be monotonic within one circuit-builder context",
                )
            };
        }
        Self {
            n_vars: delta!(n_vars),
            gate_total: delta!(gate_total),
            guessed: delta!(guessed),
            add: delta!(add),
            sub: delta!(sub),
            mul: delta!(mul),
            pointwise_mul: delta!(pointwise_mul),
            eq: delta!(eq),
            triple_xor: delta!(triple_xor),
            m31_to_u32: delta!(m31_to_u32),
            blake_g_gate: delta!(blake_g_gate),
            permutation_gates: delta!(permutation_gates),
            permutation_terms: delta!(permutation_terms),
            output: delta!(output),
            qm31_ops_rows: delta!(qm31_ops_rows),
            inversions: delta!(inversions),
            divisions: delta!(divisions),
            blake_updates: delta!(blake_updates),
        }
    }

    #[cfg(test)]
    fn checked_add_assign(&mut self, other: Self) {
        macro_rules! add {
            ($field:ident) => {
                self.$field = self
                    .$field
                    .checked_add(other.$field)
                    .expect("a SHA-512 diagnostic counter must not overflow during one compression")
            };
        }
        add!(n_vars);
        add!(gate_total);
        add!(guessed);
        add!(add);
        add!(sub);
        add!(mul);
        add!(pointwise_mul);
        add!(eq);
        add!(triple_xor);
        add!(m31_to_u32);
        add!(blake_g_gate);
        add!(permutation_gates);
        add!(permutation_terms);
        add!(output);
        add!(qm31_ops_rows);
        add!(inversions);
        add!(divisions);
        add!(blake_updates);
    }
}

/// The five backend AIR component row counts. These are separated from source
/// gates because the backend packs arithmetic and permutation terms into
/// `qm31_ops` and pads components independently.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct ComponentRows {
    pub(crate) qm31_ops: usize,
    pub(crate) eq: usize,
    pub(crate) m31_to_u32: usize,
    pub(crate) triple_xor: usize,
    pub(crate) blake_g_gate: usize,
}

impl ComponentRows {
    fn from_sizes(sizes: circuit_common::finalize::ComponentSizes) -> Self {
        Self {
            qm31_ops: sizes.qm31_ops,
            eq: sizes.eq,
            m31_to_u32: sizes.m31_to_u32,
            triple_xor: sizes.triple_xor,
            blake_g_gate: sizes.blake_g_gate,
        }
    }

    fn saturating_sub(self, previous: Self) -> Self {
        Self {
            qm31_ops: self.qm31_ops.saturating_sub(previous.qm31_ops),
            eq: self.eq.saturating_sub(previous.eq),
            m31_to_u32: self.m31_to_u32.saturating_sub(previous.m31_to_u32),
            triple_xor: self.triple_xor.saturating_sub(previous.triple_xor),
            blake_g_gate: self.blake_g_gate.saturating_sub(previous.blake_g_gate),
        }
    }

    fn max_log2(self) -> u32 {
        [
            self.qm31_ops,
            self.eq,
            self.m31_to_u32,
            self.triple_xor,
            self.blake_g_gate,
        ]
        .into_iter()
        .map(|rows| rows.ilog2())
        .max()
        .expect("the fixed set of AIR components is non-empty")
    }
}

/// Environment gate for a requested diagnostic run. Normal unit tests remain quiet.
pub(crate) fn enabled() -> bool {
    std::env::var_os("TSP2_TEST_GATE_COST_MODEL").is_some()
}

/// Starts a word-gadget tally for one existing SHA-512 compression. This
/// changes neither the relation nor its witness values.
#[cfg(test)]
pub(crate) fn begin_sha512_operation_tally(ordinal: usize) {
    if !enabled() {
        return;
    }
    SHA512_OPERATION_TALLY.with(|slot| {
        let replaced = slot.replace(Some(Sha512OperationTally {
            ordinal,
            ..Sha512OperationTally::default()
        }));
        assert!(
            replaced.is_none(),
            "SHA-512 diagnostic compression tallies must not nest"
        );
    });
}

/// Accumulates one word-gadget delta while a compression tally is
/// active. It is a nested view, so it must not be added to a phase total.
#[cfg(test)]
pub(crate) fn record_sha512_operation<Value: IValue>(
    operation: Sha512Operation,
    before: GateCounts,
    context: &Context<Value>,
) {
    if !enabled() {
        return;
    }
    let delta = GateCounts::capture(context).checked_delta_from(before);
    SHA512_OPERATION_TALLY.with(|slot| {
        let mut borrowed = slot.borrow_mut();
        let tally = borrowed
            .as_mut()
            .expect("SHA-512 word-gadget diagnostic requires an active compression tally");
        match operation {
            Sha512Operation::Add => tally.word_add.checked_add_assign(delta),
            Sha512Operation::Sum => tally.word_sum.checked_add_assign(delta),
            Sha512Operation::Xor => tally.word_xor.checked_add_assign(delta),
            Sha512Operation::Choose => tally.word_choose.checked_add_assign(delta),
            Sha512Operation::Majority => tally.word_majority.checked_add_assign(delta),
        }
    });
}

/// Emits and clears the aggregate word-gadget views for one compression. The values overlap the
/// broad phase records and are marked as such.
#[cfg(test)]
pub(crate) fn finish_sha512_operation_tally() {
    if !enabled() {
        return;
    }
    let tally = SHA512_OPERATION_TALLY.with(|slot| {
        slot.replace(None)
            .expect("SHA-512 diagnostic compression tally must be active at finish")
    });
    for (operation, delta) in [
        ("word-add", tally.word_add),
        ("word-sum", tally.word_sum),
        ("word-xor", tally.word_xor),
        ("word-choose", tally.word_choose),
        ("word-majority", tally.word_majority),
    ] {
        emit_json_line(&GateRecord {
            schema: "tsp2-gate-cost-v1",
            scope: &format!(
                "sha512-compression/{:04}/operations/{operation}",
                tally.ordinal
            ),
            phase: "pre_finalize_nested_operation_view",
            exclusive: false,
            total: delta,
            delta,
        });
    }
}

/// Incremental counter reporter. Every record is an exclusive interval when
/// callers invoke `mark` immediately after an existing builder call.
pub(crate) struct Reporter {
    previous: GateCounts,
}

impl Reporter {
    pub(crate) fn new<Value: IValue>(context: &Context<Value>) -> Self {
        Self {
            previous: GateCounts::capture(context),
        }
    }

    pub(crate) fn mark<Value: IValue>(&mut self, scope: &str, context: &Context<Value>) {
        if !enabled() {
            return;
        }
        let after = GateCounts::capture(context);
        let delta = after.checked_delta_from(self.previous);
        emit_json_line(&GateRecord {
            schema: "tsp2-gate-cost-v1",
            scope,
            phase: "pre_finalize",
            exclusive: true,
            total: after,
            delta,
        });
        self.previous = after;
    }

    /// Advances an outer reporter past work that has been emitted by a more
    /// granular nested reporter. This preserves disjoint diagnostic intervals
    /// instead of double-counting child work in a later parent record.
    pub(crate) fn reset<Value: IValue>(&mut self, context: &Context<Value>) {
        self.previous = GateCounts::capture(context);
    }
}

/// Emits one inclusive parent interval. It is useful for a whole existing
/// path whose child stages were already emitted separately. Consumers must not
/// add an inclusive record to its child records.
pub(crate) fn report_inclusive_total<Value: IValue>(
    scope: &str,
    before: GateCounts,
    context: &Context<Value>,
) {
    if !enabled() {
        return;
    }
    let after = GateCounts::capture(context);
    emit_json_line(&GateRecord {
        schema: "tsp2-gate-cost-v1",
        scope,
        phase: "pre_finalize",
        exclusive: false,
        total: after,
        delta: after.checked_delta_from(before),
    });
}

/// Emits raw backend rows and their independently padded targets after an existing builder has been
/// finalized. This function *does not* call `pad_context`, so it cannot create a huge padding
/// allocation to measure it.
pub(crate) fn report_padding<Value: IValue>(scope: &str, context: &FinalizedContext<Value>) {
    if !enabled() {
        return;
    }
    let raw = ComponentRows::from_sizes(raw_component_sizes(context));
    let padded = ComponentRows::from_sizes(compute_padded_sizes(context));
    let padding = padded.saturating_sub(raw);
    emit_json_line(&PaddingRecord {
        schema: "tsp2-gate-cost-v1",
        scope,
        phase: "post_finalize_predicted_padding",
        raw,
        padded,
        padding,
        padded_trace_log_max: padded.max_log2(),
    });
}

#[derive(Serialize)]
struct GateRecord<'a> {
    schema: &'static str,
    scope: &'a str,
    phase: &'static str,
    exclusive: bool,
    total: GateCounts,
    delta: GateCounts,
}

#[derive(Serialize)]
struct PaddingRecord<'a> {
    schema: &'static str,
    scope: &'a str,
    phase: &'static str,
    raw: ComponentRows,
    padded: ComponentRows,
    padding: ComponentRows,
    padded_trace_log_max: u32,
}

fn emit_json_line(record: &impl Serialize) {
    eprintln!(
        "TSP2_GATE_COST_JSON {}",
        serde_json::to_string(record).expect("fixed test cost record serializes")
    );
}

#[cfg(test)]
mod tests;
