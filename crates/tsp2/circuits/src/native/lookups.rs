use circuit_verifier::relations::CommonLookupElements;
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::{EvalAtRow, RelationEntry};

/// The LogUp instances a component adds its fractions to: the main one, and in a hardened
/// profile a second one with independent challenges and its own claimed sum.
#[derive(Clone)]
pub(crate) struct Lookups {
    pub(crate) main: CommonLookupElements,
    pub(crate) second: Option<(CommonLookupElements, SecureField)>,
}

impl Lookups {
    pub(crate) fn single(main: CommonLookupElements) -> Self {
        Self { main, second: None }
    }
}

/// Adds `fractions` to every instance of `lookups`, `batch` fractions per interaction column.
pub(crate) fn add_fractions<E: EvalAtRow>(
    eval: &mut E,
    lookups: &Lookups,
    fractions: &[(E::EF, [E::F; 6])],
    batch: usize,
) {
    for (numerator, entry) in fractions {
        eval.add_to_relation(RelationEntry::new(&lookups.main, numerator.clone(), entry));
    }
    eval.finalize_logup_batched(batch);
    if let Some((elements, claimed_sum)) = &lookups.second {
        eval.begin_logup(*claimed_sum);
        for (numerator, entry) in fractions {
            eval.add_to_relation(RelationEntry::new(elements, numerator.clone(), entry));
        }
        eval.finalize_logup_batched(batch);
    }
}
