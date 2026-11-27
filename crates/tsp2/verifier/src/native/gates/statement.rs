use serde::{Deserialize, Serialize};
use stwo::core::{
    air::Component,
    channel::Channel,
    fields::{
        FieldExpOps,
        m31::M31,
        qm31::{QM31, SecureField},
    },
    fri::FriConfig,
    pcs::PcsConfig,
};
use stwo_constraint_framework::{
    FrameworkComponent, Relation, TraceLocationAllocator,
    preprocessed_columns::PreProcessedColumnId,
};

use super::{
    Affine,
    air::{
        GATE_BASE_COLUMNS, GATE_INTERACTION_COLUMNS, GATE_PREPROCESSED, GateEval,
        RANGE_BASE_COLUMNS, RANGE_INTERACTION_COLUMNS, RANGE_PREPROCESSED, RangeEval,
        TABLE_BASE_COLUMNS, TABLE_INTERACTION_COLUMNS, TABLE_PREPROCESSED, TableEval,
        XOR_BASE_COLUMNS, XOR_INTERACTION_COLUMNS, XOR_PREPROCESSED, XOR_RUNNING_SIGN, XorEval,
    },
    claims::{SINK_BASE_COLUMNS, SINK_INTERACTION_COLUMNS, SINK_PREPROCESSED, SinkEval},
    zero,
};
use crate::{
    native::blinding::Blinding,
    native::keccak::{self, KeccakEval},
    native::lookups::{CommonLookupElements, Lookups},
    native::sha512::{self, GATE_RELATION_ID, Sha512CompressEval, column_id},
};

pub(crate) const N_COMPONENTS: usize = 7;
const STATEMENT_LABEL: [u32; 4] = [0x5453_5032, 0x4e47_4154, 0x4553_0001, 2];

/// All a verifier needs of a circuit besides the preprocessed root: the sizes of its components,
/// the rows that blind them and the forms of the public outputs. A node can hold this as a pinned
/// constant instead of the circuit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GateShape {
    log_sizes: [u32; N_COMPONENTS],
    pub(crate) blinding: Blinding,
    public: Vec<[Affine; 4]>,
}

pub(crate) struct Components {
    gate: FrameworkComponent<GateEval>,
    range: FrameworkComponent<RangeEval>,
    xor: FrameworkComponent<XorEval>,
    table: FrameworkComponent<TableEval>,
    sha: FrameworkComponent<Sha512CompressEval>,
    keccak: FrameworkComponent<KeccakEval>,
    sink: FrameworkComponent<SinkEval>,
}

impl Components {
    pub(crate) fn verifiers(&self) -> [&dyn Component; N_COMPONENTS] {
        [
            &self.gate,
            &self.range,
            &self.xor,
            &self.table,
            &self.sha,
            &self.keccak,
            &self.sink,
        ]
    }
}

/// Column log sizes of the preprocessed, base and interaction trees.
pub(crate) struct TreeSizes {
    pub(crate) preprocessed: Vec<u32>,
    pub(crate) base: Vec<u32>,
    pub(crate) interaction: Vec<u32>,
}

impl GateShape {
    pub(crate) fn logs(&self) -> [u32; N_COMPONENTS] {
        self.log_sizes
    }

    pub(crate) fn pcs_config(&self, fri: FriConfig) -> PcsConfig {
        let largest = self.logs().into_iter().max().expect("there are components");
        PcsConfig::from_fri_and_trace_size(fri, largest)
    }

    /// A second LogUp instance doubles the interaction columns of every component.
    pub(crate) fn tree_sizes(&self, second_lookup: bool) -> TreeSizes {
        let [gate, range, xor, table, sha, keccak, sink] = self.logs();
        let instances = 1 + usize::from(second_lookup);
        let sizes = |counts: [usize; N_COMPONENTS]| -> Vec<u32> {
            [gate, range, xor, table, sha, keccak, sink]
                .into_iter()
                .zip(counts)
                .flat_map(|(log, count)| vec![log; count])
                .collect()
        };
        TreeSizes {
            preprocessed: sizes([
                GATE_PREPROCESSED.len(),
                RANGE_PREPROCESSED.len(),
                XOR_PREPROCESSED.len() + usize::from(self.masks_xor_running_sum()),
                TABLE_PREPROCESSED.len(),
                sha512::preprocessed_column_ids().len(),
                keccak::preprocessed_column_ids().len(),
                SINK_PREPROCESSED.len(),
            ]),
            base: sizes([
                GATE_BASE_COLUMNS,
                RANGE_BASE_COLUMNS,
                XOR_BASE_COLUMNS,
                TABLE_BASE_COLUMNS,
                sha512::N_BASE_COLUMNS,
                keccak::N_BASE_COLUMNS,
                SINK_BASE_COLUMNS,
            ]),
            interaction: sizes(
                [
                    GATE_INTERACTION_COLUMNS,
                    RANGE_INTERACTION_COLUMNS,
                    XOR_INTERACTION_COLUMNS,
                    TABLE_INTERACTION_COLUMNS,
                    sha512::N_INTERACTION_COLUMNS,
                    keccak::N_INTERACTION_COLUMNS,
                    SINK_INTERACTION_COLUMNS,
                ]
                .map(|count| count * instances),
            ),
        }
    }

    fn masks_xor_running_sum(&self) -> bool {
        self.blinding.xor_running_pairs > 0
    }

    fn preprocessed_ids(&self) -> Vec<PreProcessedColumnId> {
        let running = self.masks_xor_running_sum().then_some(&XOR_RUNNING_SIGN);
        let own = GATE_PREPROCESSED
            .iter()
            .chain(&RANGE_PREPROCESSED)
            .chain(&XOR_PREPROCESSED)
            .chain(running)
            .chain(&TABLE_PREPROCESSED)
            .map(|name| column_id(name));
        own.chain(sha512::preprocessed_column_ids())
            .chain(keccak::preprocessed_column_ids())
            .chain(SINK_PREPROCESSED.iter().map(|name| column_id(name)))
            .collect()
    }

    /// `profile` binds a hardened profile; it is empty for the production one.
    pub(crate) fn mix_into(
        &self,
        channel: &mut impl Channel,
        config: PcsConfig,
        public: &[QM31],
        profile: &[u32],
    ) {
        channel.mix_u32s(&STATEMENT_LABEL);
        config.fri_config.mix_into(channel);
        if !profile.is_empty() {
            channel.mix_u32s(profile);
        }
        channel.mix_u32s(&self.logs());
        channel.mix_felts(public);
    }

    pub(crate) fn public_sum(
        &self,
        public: &[QM31],
        lookup_elements: &CommonLookupElements,
    ) -> Result<SecureField, String> {
        if public.len() != self.public.len() {
            return Err("the statement has another number of public outputs".to_owned());
        }
        let mut sum = SecureField::from(zero());
        for (form, value) in self.public.iter().zip(public) {
            for (coordinate, value) in form.iter().zip(value.to_m31_array()) {
                if coordinate.is_constant() {
                    if coordinate.offset != value {
                        return Err("a public output breaks a fixed coordinate".to_owned());
                    }
                    continue;
                }
                if !coordinate.is_wire() {
                    return Err("a public output must be a plain wire".to_owned());
                }
                let address = M31::from(coordinate.wire);
                let entry = [
                    M31::from(GATE_RELATION_ID),
                    address,
                    value,
                    zero(),
                    zero(),
                    zero(),
                ];
                let denominator: SecureField =
                    Relation::<M31, SecureField>::combine(lookup_elements, &entry);
                // Zero only for challenges drawn to cancel this entry, probability 2^-124.
                if denominator == SecureField::from(zero()) {
                    return Err("the lookup challenges are degenerate".to_owned());
                }
                sum += denominator.inverse();
            }
        }
        Ok(sum)
    }

    /// The components with the main LogUp instance and, in a hardened profile, the second one.
    pub(crate) fn components_with(
        &self,
        lookup_elements: &CommonLookupElements,
        sums: [SecureField; N_COMPONENTS],
        second: Option<(&CommonLookupElements, [SecureField; N_COMPONENTS])>,
    ) -> Components {
        let ids = self.preprocessed_ids();
        let allocator = &mut TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        let [gate, range, xor, table, sha, keccak, sink] = self.logs();
        let lookups = |index: usize| Lookups {
            main: lookup_elements.clone(),
            second: second.map(|(elements, second_sums)| (elements.clone(), second_sums[index])),
        };
        Components {
            gate: FrameworkComponent::new(
                allocator,
                GateEval {
                    log_size: gate,
                    lookups: lookups(0),
                },
                sums[0],
            ),
            range: FrameworkComponent::new(
                allocator,
                RangeEval {
                    log_size: range,
                    lookups: lookups(1),
                },
                sums[1],
            ),
            xor: FrameworkComponent::new(
                allocator,
                XorEval {
                    log_size: xor,
                    lookups: lookups(2),
                    masks_running_sum: self.masks_xor_running_sum(),
                },
                sums[2],
            ),
            table: FrameworkComponent::new(
                allocator,
                TableEval {
                    log_size: table,
                    lookups: lookups(3),
                },
                sums[3],
            ),
            sha: FrameworkComponent::new(
                allocator,
                Sha512CompressEval {
                    log_size: sha,
                    lookups: lookups(4),
                },
                sums[4],
            ),
            keccak: FrameworkComponent::new(
                allocator,
                KeccakEval {
                    log_size: keccak,
                    lookups: lookups(5),
                },
                sums[5],
            ),
            sink: FrameworkComponent::new(
                allocator,
                SinkEval {
                    log_size: sink,
                    lookups: lookups(6),
                },
                sums[6],
            ),
        }
    }
}
