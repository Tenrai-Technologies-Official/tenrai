use circuit_verifier::relations::CommonLookupElements;
use serde::{Deserialize, Serialize};
use stwo::{
    core::{
        air::Component,
        channel::Channel,
        fields::{
            FieldExpOps,
            m31::{BaseField, M31},
            qm31::{QM31, SecureField},
        },
        fri::FriConfig,
        pcs::PcsConfig,
        poly::circle::CanonicCoset,
    },
    prover::{
        CommitmentSchemeProver, ComponentProver,
        backend::simd::SimdBackend,
        poly::{
            BitReversedOrder,
            circle::{CircleEvaluation, PolyOps},
        },
    },
};
use stwo_constraint_framework::{
    FrameworkComponent, Relation, TraceLocationAllocator,
    preprocessed_columns::PreProcessedColumnId,
};

use super::{
    Affine, GateProgram,
    air::{
        GATE_BASE_COLUMNS, GATE_INTERACTION_COLUMNS, GATE_PREPROCESSED, GateEval,
        RANGE_BASE_COLUMNS, RANGE_INTERACTION_COLUMNS, RANGE_PREPROCESSED, RangeEval,
        TABLE_BASE_COLUMNS, TABLE_INTERACTION_COLUMNS, TABLE_PREPROCESSED, TableEval,
        XOR_BASE_COLUMNS, XOR_INTERACTION_COLUMNS, XOR_PREPROCESSED, XOR_RUNNING_SIGN, XorEval,
    },
    claims::{
        KECCAK_CLAIM_ADDRESS, SHA_CLAIM_ADDRESS, SINK_BASE_COLUMNS, SINK_INTERACTION_COLUMNS,
        SINK_PREPROCESSED, SinkEval, sink_log_size, sink_preprocessed,
    },
    layout::{Layout, lay_out, lay_out_with},
    trace, zero,
};
use crate::{
    hash::shake256::{Shake256384Channel, Shake256384Hash, Shake256384MerkleChannel},
    native::blinding::Blinding,
    native::keccak::{self, KeccakEval, LANES},
    native::lookups::Lookups,
    native::sha512::{
        self, GATE_RELATION_ID, Sha512CallValues, Sha512CompressEval, column_id, to_evaluations,
    },
};

pub(crate) type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

pub(crate) const N_COMPONENTS: usize = 7;
pub(crate) const MERKLE_OMITTED_LEVELS: u32 = 6;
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

/// One lowered circuit.
pub(crate) struct GateStatement<'a> {
    pub(crate) program: &'a GateProgram,
    pub(crate) layout: Layout,
    shape: GateShape,
}

impl std::ops::Deref for GateStatement<'_> {
    type Target = GateShape;

    fn deref(&self) -> &GateShape {
        &self.shape
    }
}

/// All base columns in storage order, before they are committed.
pub(crate) struct BaseColumns {
    pub(crate) gate: Vec<Vec<u32>>,
    pub(crate) range: Vec<Vec<u32>>,
    pub(crate) xor: Vec<Vec<u32>>,
    pub(crate) table: Vec<Vec<u32>>,
    pub(crate) sha: Vec<Vec<u32>>,
    pub(crate) keccak: Vec<Vec<u32>>,
    pub(crate) sink: Vec<Vec<u32>>,
}

pub(crate) struct Preprocessed {
    pub(crate) gate: Vec<Evaluation>,
    pub(crate) range: Vec<Evaluation>,
    pub(crate) xor: Vec<Evaluation>,
    pub(crate) table: Vec<Evaluation>,
    pub(crate) sha: Vec<(PreProcessedColumnId, Evaluation)>,
    pub(crate) keccak: Vec<(PreProcessedColumnId, Evaluation)>,
    pub(crate) sink: Vec<Evaluation>,
}

impl Preprocessed {
    pub(crate) fn all(&self) -> Vec<Evaluation> {
        let own = [&self.gate, &self.range, &self.xor, &self.table];
        let mut columns: Vec<Evaluation> = own.into_iter().flatten().cloned().collect();
        columns.extend(
            self.sha
                .iter()
                .chain(&self.keccak)
                .map(|(_, column)| column.clone()),
        );
        columns.extend(self.sink.iter().cloned());
        columns
    }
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
    pub(crate) fn provers(&self) -> [&dyn ComponentProver<SimdBackend>; N_COMPONENTS] {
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

    pub(crate) fn components(
        &self,
        lookup_elements: &CommonLookupElements,
        sums: [SecureField; N_COMPONENTS],
    ) -> Components {
        self.components_with(lookup_elements, sums, None)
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

impl<'a> GateStatement<'a> {
    pub(crate) fn new(program: &'a GateProgram) -> Result<Self, String> {
        Ok(Self::with_layout(program, lay_out(program)?))
    }

    /// A statement whose components carry the blinding rows of a hardened profile.
    pub(crate) fn with_blinding(
        program: &'a GateProgram,
        blinding: Blinding,
    ) -> Result<Self, String> {
        Ok(Self::with_layout(program, lay_out_with(program, blinding)?))
    }

    /// A statement over a program whose rows and forms were already released.
    pub(crate) fn with_layout(program: &'a GateProgram, layout: Layout) -> Self {
        let blinding = layout.blinding;
        let log_sizes = [
            layout.gate_log(),
            layout.range_log(),
            layout.xor_log(),
            layout.table_log(),
            sha512::trace_log_size_with(program.sha.len(), blinding.sha),
            keccak::trace_log_size_with(program.keccak.len(), blinding.keccak),
            sink_log_size(&blinding),
        ];
        Self {
            program,
            layout,
            shape: GateShape {
                log_sizes,
                blinding,
                public: program.public.clone(),
            },
        }
    }

    pub(crate) fn shape(&self) -> &GateShape {
        &self.shape
    }

    fn sha_log(&self) -> u32 {
        self.logs()[4]
    }

    fn keccak_log(&self) -> u32 {
        self.logs()[5]
    }

    pub(crate) fn preprocessed(&self) -> Preprocessed {
        let layout = &self.layout;
        let sha = sha512::sha512_preprocessed_columns_with(
            &self.program.sha,
            self.sha_log(),
            Some(SHA_CLAIM_ADDRESS),
            layout.blinding.sha,
        );
        let keccak = keccak::keccak_preprocessed_columns_with(
            &self.program.keccak,
            self.keccak_log(),
            Some(KECCAK_CLAIM_ADDRESS),
            layout.blinding.keccak,
        );
        Preprocessed {
            gate: to_evaluations(layout.gate_log(), &trace::gate_preprocessed(layout)),
            range: to_evaluations(layout.range_log(), &trace::range_preprocessed(layout)),
            xor: to_evaluations(layout.xor_log(), &trace::xor_preprocessed(layout)),
            table: to_evaluations(layout.table_log(), &trace::table_preprocessed(layout)),
            sha,
            keccak,
            sink: to_evaluations(
                sink_log_size(&layout.blinding),
                &sink_preprocessed(&layout.blinding),
            ),
        }
    }

    pub(crate) fn expected_preprocessed_root(&self, config: PcsConfig) -> Shake256384Hash {
        let twiddles = SimdBackend::precompute_twiddles(
            CanonicCoset::new(config.trace_lifting_log_size)
                .circle_domain()
                .half_coset,
        );
        let channel = &mut Shake256384Channel::default();
        let mut scheme =
            CommitmentSchemeProver::<SimdBackend, Shake256384MerkleChannel>::new(config, &twiddles);
        scheme.merkle_omitted_levels = MERKLE_OMITTED_LEVELS;
        let mut tree = scheme.tree_builder();
        tree.extend_evals(self.preprocessed().all());
        tree.commit(channel);
        scheme.roots()[0]
    }

    fn sha_calls(&self, wires: &[M31]) -> Vec<Sha512CallValues> {
        let word = |limbs: &[u32; 4]| {
            limbs.iter().fold(0_u64, |acc, &wire| {
                (acc << 16) | u64::from(wires[wire as usize].0)
            })
        };
        self.program
            .sha
            .iter()
            .map(|call| Sha512CallValues {
                state_in: call.state_in.map(|w| word(&w)),
                block: call.block.map(|w| word(&w)),
            })
            .collect()
    }

    fn keccak_calls(&self, wires: &[M31]) -> Vec<[u64; LANES]> {
        self.program
            .keccak
            .iter()
            .map(|call| {
                std::array::from_fn(|lane| {
                    (0..4).fold(0_u64, |acc, limb| {
                        let wire = call.input_base as usize + 4 * lane + limb;
                        (acc << 16) | u64::from(wires[wire].0)
                    })
                })
            })
            .collect()
    }

    /// All base columns; the sink copies the converted pairs of the others. Without `strict` an
    /// assignment that violates a range or xor row is written as it is, see `trace::range_base`.
    pub(crate) fn base_columns(
        &self,
        wires: &[M31],
        seed: &[u8; 32],
        strict: bool,
    ) -> Result<BaseColumns, String> {
        use super::claims::{ClaimSources, claim_fractions, sink_base};
        let layout = &self.layout;
        let blinding = &layout.blinding;
        let sha = sha512::sha512_base_trace_with(
            &self.sha_calls(wires),
            self.sha_log(),
            seed,
            blinding.sha,
        )
        .columns;
        let keccak = keccak::keccak_base_trace_with(
            &self.keccak_calls(wires),
            self.keccak_log(),
            seed,
            blinding.keccak,
        )
        .columns;
        let gate = trace::gate_base(layout, wires, seed);
        let range = trace::range_base(layout, wires, seed, strict)?;
        let xor = trace::xor_base(layout, wires, seed, strict)?;
        let table = trace::table_base(layout, wires, seed);
        let [
            gate_log,
            range_log,
            xor_log,
            table_log,
            sha_log,
            keccak_log,
            _,
        ] = self.logs();
        let sources = ClaimSources {
            gate: (&gate, gate_log),
            range: (&range, range_log),
            xor: (&xor, xor_log),
            table: (&table, table_log),
            sha: (&sha, sha_log),
            keccak: (&keccak, keccak_log),
        };
        let fractions = claim_fractions(&sources, blinding);
        let sink = sink_base(&fractions, seed, blinding);
        Ok(BaseColumns {
            gate,
            range,
            xor,
            table,
            sha,
            keccak,
            sink,
        })
    }
}
