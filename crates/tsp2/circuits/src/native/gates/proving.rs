use circuit_verifier::relations::CommonLookupElements;
use serde::{Deserialize, Serialize};
use stwo::{
    core::{
        channel::{Channel, MerkleChannel},
        fields::{
            FieldExpOps,
            m31::{BaseField, M31, P},
            qm31::{QM31, SecureField},
        },
        fri::FriConfig,
        pcs::{CommitmentSchemeVerifier, PcsHardening},
        poly::circle::CanonicCoset,
        proof::StarkProof,
        proof_of_work::GrindOps,
        verifier::{HardeningNonces, ProofHardening, verify_hiding_hardened},
    },
    prover::{
        CommitmentSchemeProver,
        backend::{BackendForChannel, simd::SimdBackend},
        poly::circle::PolyOps,
        prove_hiding_hardened,
    },
};
use stwo_constraint_framework::Relation;

use super::{
    claims::sink_interaction,
    layout::TABLE_BLINDING_RELATION_ID,
    statement::{
        BaseColumns, Evaluation, GateShape, GateStatement, MERKLE_OMITTED_LEVELS, N_COMPONENTS,
    },
    trace, zero,
};
use crate::{
    hash::shake_leaf_salt::ShakeTreeSalts,
    hash::shake256::{
        Shake256384Channel, Shake256384Hash, Shake256384MerkleChannel, Shake256384MerkleHasher,
    },
    native::blinding::Blinding,
    native::keccak,
    native::sha512::{
        self, GATE_RELATION_ID, blinding_values, proving::INTERACTION_POW_BITS, to_evaluations,
    },
};

/// Separates the transcript of a hardened profile from the production one.
const HARDENED_PROFILE_LABEL: u32 = 0x4841_5244;
/// The version of the hardened protocol; any change to its rounds or columns raises it.
pub(crate) const HARDENED_PROTOCOL_VERSION: u32 = 1;

/// The unhardened protocol reveals a function of the xor rows. It stays for comparison in tests and
/// has no way into a private transaction, see `release`.
pub(crate) fn production_fri_config() -> FriConfig {
    FriConfig::new(26, 0, 2, 51, 4)
}

/// The protocol of one proof: FRI parameters and the rounds a hardened profile adds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GateProfile {
    /// Zero for the unhardened protocol, whose transcript carries no version.
    pub(crate) protocol_version: u32,
    pub(crate) fri: FriConfig,
    pub(crate) hardening: ProofHardening,
    /// A second LogUp instance with independent challenges.
    pub(crate) second_lookup: bool,
    /// The blinding rows the statement must carry; they hide what `fri` and `hardening` open.
    pub(crate) blinding: Blinding,
}

impl From<FriConfig> for GateProfile {
    fn from(fri: FriConfig) -> Self {
        Self {
            protocol_version: 0,
            fri,
            hardening: ProofHardening::default(),
            second_lookup: false,
            blinding: Blinding::PRODUCTION,
        }
    }
}

impl GateProfile {
    fn is_hardened(&self) -> bool {
        self.second_lookup || self.hardening != ProofHardening::default()
    }

    /// Words that bind a hardened profile into the transcript; none for an unhardened one, whose
    /// transcript stays as it was.
    pub(crate) fn label(&self) -> Vec<u32> {
        if !self.is_hardened() {
            return Vec::new();
        }
        let hardening = self.hardening;
        let mut words = vec![
            HARDENED_PROFILE_LABEL,
            self.protocol_version,
            u32::from(self.second_lookup),
            hardening.composition_pow_bits,
            hardening.oods_points as u32,
            hardening.pcs.batching_pow_bits,
            u32::from(hardening.pcs.independent_batching),
        ];
        words.extend(hardening.pcs.fold_pow_bits);
        words.extend(self.blinding.words());
        words
    }

    /// Refuses a profile this implementation does not support, and a hardened profile whose
    /// blinding rows are too few for what its proofs open.
    pub(crate) fn validate(&self) -> Result<(), String> {
        let hardening = self.hardening;
        if !self.is_hardened() {
            if self.protocol_version != 0 || self.blinding != Blinding::PRODUCTION {
                return Err(
                    "an unhardened profile has no protocol version and production blinding".into(),
                );
            }
            return Ok(());
        }
        if self.protocol_version != HARDENED_PROTOCOL_VERSION {
            return Err(format!(
                "unsupported protocol version {}",
                self.protocol_version
            ));
        }
        if !self.second_lookup || hardening.oods_points != 2 || !hardening.pcs.independent_batching
        {
            return Err(
                "a hardened profile has two LogUp instances, two points and independent batching"
                    .into(),
            );
        }
        if hardening.pcs.mask_columns != 0
            || hardening.pcs.periodicity_points != PcsHardening::default().periodicity_points
        {
            return Err(
                "the masking columns and the periodicity points are set by the proof system".into(),
            );
        }
        let bits = [
            hardening.composition_pow_bits,
            hardening.pcs.batching_pow_bits,
            self.fri.pow_bits,
        ];
        if bits
            .into_iter()
            .chain(hardening.pcs.fold_pow_bits)
            .any(|bits| bits > MAX_ROUND_POW_BITS)
        {
            return Err("a round grinds more bits than a prover can".into());
        }
        let per_offset = 4 * hardening.oods_points + self.fri.n_queries;
        self.blinding
            .check_covers(per_offset, 1 + usize::from(self.second_lookup))
    }
}

/// The most proof of work one round of a hardened profile may ask for.
const MAX_ROUND_POW_BITS: u32 = 32;

/// Q1 of docs/tsp2/security-parameters.md: at least 128 bits in every round below the unique decoding
/// radius, with a second LogUp instance and a second out-of-domain point. The proof of work of
/// the batching and folding rounds follows the threshold `M n` of S-two, Remarks 27 and 30.
pub(crate) fn q1_profile() -> GateProfile {
    GateProfile {
        protocol_version: HARDENED_PROTOCOL_VERSION,
        fri: FriConfig::new(26, 0, 2, 151, 4),
        hardening: ProofHardening {
            composition_pow_bits: 13,
            oods_points: 2,
            pcs: PcsHardening {
                batching_pow_bits: 26,
                independent_batching: true,
                fold_pow_bits: [25, 21, 17, 13, 9, 0, 0, 0],
                ..PcsHardening::default()
            },
        },
        second_lookup: true,
        blinding: Blinding::Q1,
    }
}

pub(crate) const DEGENERATE_CHALLENGES: &str =
    "the lookup challenges are degenerate: prove again with a fresh seed";

/// The `y` of `combine(relation, address, 0, ...) = alpha (y + address)`.
fn lookup_parameter(lookup: &CommonLookupElements, relation: u32) -> SecureField {
    let entry = |address: u32| {
        let none = M31::from(0_u32);
        [
            M31::from(relation),
            M31::from(address),
            none,
            none,
            none,
            none,
        ]
    };
    let at_zero: SecureField = Relation::<M31, SecureField>::combine(lookup, &entry(0));
    let at_one: SecureField = Relation::<M31, SecureField>::combine(lookup, &entry(1));
    at_zero / (at_one - at_zero)
}

/// The condition of the rank theorem of docs/tsp2/zk-protocol-spec.md for two instances: both parameters have
/// degree 4 over M31, and they are not conjugates of each other.
pub(crate) fn parameters_span_blocks([first, second]: [SecureField; 2]) -> bool {
    let in_subfield = |value: SecureField| {
        let [_, _, c, d] = value.to_m31_array();
        c == M31::from(0_u32) && d == M31::from(0_u32)
    };
    if in_subfield(first) || in_subfield(second) {
        return false;
    }
    let mut conjugate = first;
    for _ in 0..4 {
        if conjugate == second {
            return false;
        }
        conjugate = conjugate.pow(u128::from(P));
    }
    true
}

/// False with a probability of about `2^-59`. A prover then draws a new blinding seed, so that its
/// proofs never come from such a challenge; a verifier has nothing to check.
fn lookups_span_blocks(first: &CommonLookupElements, second: &CommonLookupElements) -> bool {
    [GATE_RELATION_ID, TABLE_BLINDING_RELATION_ID]
        .into_iter()
        .all(|relation| {
            parameters_span_blocks([
                lookup_parameter(first, relation),
                lookup_parameter(second, relation),
            ])
        })
}

pub(crate) struct GateProverInputs<'a> {
    pub(crate) wires: &'a [M31],
    pub(crate) public: &'a [QM31],
    pub(crate) blinding_seed: [u8; 32],
    /// Plays a dishonest prover in tests.
    pub(crate) tamper: Option<&'a dyn Fn(&mut BaseColumns)>,
    pub(crate) unchecked: bool,
}

/// A one-time blinding seed from the operating system. There is no fallback: without entropy no
/// proof may be made.
pub(crate) fn fresh_blinding_seed() -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
    getrandom::getrandom(seed.as_mut()).map_err(|_| "the system has no entropy".to_owned())?;
    Ok(seed)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct GateProof {
    pub(crate) stark_proof: StarkProof<Shake256384MerkleHasher>,
    pub(crate) interaction_pow_nonce: u64,
    pub(crate) claimed_sums: [SecureField; N_COMPONENTS],
    /// The claimed sums of the second LogUp instance of a hardened profile.
    pub(crate) second_claimed_sums: Option<[SecureField; N_COMPONENTS]>,
    pub(crate) hardening_nonces: HardeningNonces,
}

impl GateProof {
    /// Bytes beside the STARK proof: nonces and the second claimed sums.
    pub(crate) fn extra_bytes(&self) -> usize {
        let nonces = 2 + self.hardening_nonces.pcs.folds.len();
        8 * nonces + self.second_claimed_sums.map_or(0, |sums| 16 * sums.len())
    }
}

pub(crate) fn prove_gates(
    statement: &GateStatement<'_>,
    inputs: GateProverInputs<'_>,
    profile: impl Into<GateProfile>,
) -> Result<GateProof, String> {
    let channel = &mut Shake256384Channel::default();
    prove_gates_on::<Shake256384MerkleChannel>(statement, inputs, profile.into(), channel)
}

/// The prover over any transcript with the same Merkle hash. The real one is the SHAKE256
/// channel; tests of the zero-knowledge argument fix the challenges in advance.
pub(super) fn prove_gates_on<MC>(
    statement: &GateStatement<'_>,
    inputs: GateProverInputs<'_>,
    profile: GateProfile,
    channel: &mut MC::C,
) -> Result<GateProof, String>
where
    MC: MerkleChannel<H = Shake256384MerkleHasher>,
    SimdBackend: BackendForChannel<MC>,
{
    profile.validate()?;
    let layout = &statement.layout;
    if layout.blinding != profile.blinding {
        return Err("the statement carries the blinding rows of another profile".into());
    }
    let logs = statement.logs();
    let config = statement.pcs_config(profile.fri);
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.trace_lifting_log_size)
            .circle_domain()
            .half_coset,
    );
    statement.mix_into(channel, config, inputs.public, &profile.label());
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);
    scheme.merkle_omitted_levels = MERKLE_OMITTED_LEVELS;
    scheme.tree_salts = Some(std::sync::Arc::new(ShakeTreeSalts::new(
        &inputs.blinding_seed,
    )));
    let preprocessed = {
        let _span = tracing::span!(
            tracing::Level::INFO,
            "Preprocessed columns",
            class = "GatePreprocessed"
        )
        .entered();
        statement.preprocessed()
    };
    let mut tree = scheme.tree_builder();
    tree.extend_evals(preprocessed.all());
    tree.commit(channel);

    let mut base = {
        let _span = tracing::span!(
            tracing::Level::INFO,
            "Base columns",
            class = "GateBaseColumns"
        )
        .entered();
        statement.base_columns(inputs.wires, &inputs.blinding_seed, !inputs.unchecked)?
    };
    if let Some(tamper) = inputs.tamper {
        tamper(&mut base);
    }
    let gate = to_evaluations(logs[0], &std::mem::take(&mut base.gate));
    let range = to_evaluations(logs[1], &std::mem::take(&mut base.range));
    let xor = to_evaluations(logs[2], &std::mem::take(&mut base.xor));
    let table = to_evaluations(logs[3], &std::mem::take(&mut base.table));
    let sink = to_evaluations(logs[6], &std::mem::take(&mut base.sink));
    let mut committed = Vec::new();
    for columns in [&gate, &range, &xor, &table] {
        committed.extend(columns.iter().cloned());
    }
    committed.extend(to_evaluations(logs[4], &base.sha));
    committed.extend(to_evaluations(logs[5], &base.keccak));
    committed.extend(sink.iter().cloned());
    let mut tree = scheme.tree_builder();
    tree.extend_evals(committed);
    tree.commit(channel);

    let interaction_pow_nonce = SimdBackend::grind(channel, INTERACTION_POW_BITS);
    channel.mix_u64(interaction_pow_nonce);
    let lookup_elements = CommonLookupElements::draw(channel);
    let second_elements = profile
        .second_lookup
        .then(|| CommonLookupElements::draw(channel));
    if let Some(second) = &second_elements
        && !lookups_span_blocks(&lookup_elements, second)
    {
        return Err(DEGENERATE_CHALLENGES.to_owned());
    }
    let sha_base = sha512::Sha512BaseTrace {
        log_size: logs[4],
        columns: base.sha,
        outputs: Vec::new(),
    };
    let keccak_base = keccak::KeccakBaseTrace {
        log_size: logs[5],
        columns: base.keccak,
        outputs: Vec::new(),
    };
    let interaction_for = |lookup: &CommonLookupElements| {
        let (gate_columns, gate_sum) =
            trace::gate_interaction(layout, &gate, &preprocessed.gate, lookup);
        let (range_columns, range_sum) =
            trace::range_interaction(layout, &range, &preprocessed.range, lookup);
        let (xor_columns, xor_sum) =
            trace::xor_interaction(layout, &xor, &preprocessed.xor, lookup);
        let (table_columns, table_sum) =
            trace::table_interaction(layout, &table, &preprocessed.table, lookup);
        let (sha_columns, sha_sum) =
            sha512::sha512_interaction_trace(&sha_base, &preprocessed.sha, lookup);
        let (keccak_columns, keccak_sum) =
            keccak::keccak_interaction_trace(&keccak_base, &preprocessed.keccak, lookup);
        let (sink_columns, sink_sum) = sink_interaction(logs[6], &sink, &preprocessed.sink, lookup);
        let columns: [Vec<Evaluation>; N_COMPONENTS] = [
            gate_columns,
            range_columns,
            xor_columns,
            table_columns,
            sha_columns,
            keccak_columns,
            sink_columns,
        ];
        (
            columns,
            [
                gate_sum, range_sum, xor_sum, table_sum, sha_sum, keccak_sum, sink_sum,
            ],
        )
    };
    let interaction_span = tracing::span!(
        tracing::Level::INFO,
        "LogUp columns",
        class = "GateLogUpColumns"
    )
    .entered();
    let (main_columns, claimed_sums) = interaction_for(&lookup_elements);
    let second = second_elements.as_ref().map(&interaction_for);
    interaction_span.exit();
    let second_claimed_sums = second.as_ref().map(|(_, sums)| *sums);
    let mut second_columns = second.map(|(columns, _)| columns);
    // Each component reads its main instance's columns, then its second instance's.
    let mut interaction = Vec::new();
    for (index, columns) in main_columns.into_iter().enumerate() {
        interaction.extend(columns);
        if let Some(second_columns) = second_columns.as_mut() {
            interaction.extend(std::mem::take(&mut second_columns[index]));
        }
    }
    channel.mix_felts(&claimed_sums);
    if let Some(sums) = &second_claimed_sums {
        channel.mix_felts(sums);
    }
    let mut tree = scheme.tree_builder();
    tree.extend_evals(interaction);
    tree.commit(channel);
    drop((
        gate,
        range,
        xor,
        table,
        sink,
        preprocessed,
        sha_base,
        keccak_base,
    ));

    let second = second_elements.as_ref().zip(second_claimed_sums);
    let components = statement.components_with(&lookup_elements, claimed_sums, second);
    let mut draws = 0_u64;
    let seed = inputs.blinding_seed;
    let mut randomness = |values: &mut [BaseField]| {
        let mut label = b"TSP2/NATIVE-GATE/MASK/".to_vec();
        label.extend_from_slice(&draws.to_le_bytes());
        draws += 1;
        let words = blinding_values(&label, &seed, values.len());
        for (value, word) in values.iter_mut().zip(words) {
            *value = BaseField::from_u32_unchecked(word);
        }
    };
    let (stark_proof, hardening_nonces) = prove_hiding_hardened::<SimdBackend, MC>(
        &components.provers(),
        channel,
        scheme,
        &mut randomness,
        !inputs.unchecked,
        profile.hardening,
    )
    .map_err(|error| format!("gate proving failed: {error}"))?;
    Ok(GateProof {
        stark_proof,
        interaction_pow_nonce,
        claimed_sums,
        second_claimed_sums,
        hardening_nonces,
    })
}

pub(crate) fn verify_gates(
    shape: &GateShape,
    proof: GateProof,
    public: &[QM31],
    profile: impl Into<GateProfile>,
    expected_root: Shake256384Hash,
) -> Result<(), String> {
    let channel = &mut Shake256384Channel::default();
    verify_gates_on::<Shake256384MerkleChannel>(
        shape,
        proof,
        public,
        profile.into(),
        expected_root,
        channel,
    )
}

/// The verifier over any transcript with the same Merkle hash, see [`prove_gates_on`].
pub(super) fn verify_gates_on<MC>(
    shape: &GateShape,
    proof: GateProof,
    public: &[QM31],
    profile: GateProfile,
    expected_root: Shake256384Hash,
    channel: &mut MC::C,
) -> Result<(), String>
where
    MC: MerkleChannel<H = Shake256384MerkleHasher>,
{
    profile.validate()?;
    if shape.blinding != profile.blinding {
        return Err("the statement carries the blinding rows of another profile".into());
    }
    let config = shape.pcs_config(profile.fri);
    if proof.stark_proof.config != config || proof.stark_proof.commitments.len() != 4 {
        return Err("proof has another configuration or layout".into());
    }
    if proof.second_claimed_sums.is_some() != profile.second_lookup {
        return Err("proof has another number of LogUp instances".into());
    }
    if proof.stark_proof.commitments[0] != expected_root {
        return Err("proof is not bound to the expected topology".into());
    }
    shape.mix_into(channel, config, public, &profile.label());
    let scheme = &mut CommitmentSchemeVerifier::<MC>::new(config);
    scheme.salted_from = Some(1);
    let sizes = shape.tree_sizes(profile.second_lookup);
    scheme.commit(
        proof.stark_proof.commitments[0],
        &sizes.preprocessed,
        channel,
    );
    scheme.commit(proof.stark_proof.commitments[1], &sizes.base, channel);
    if !channel.verify_pow_nonce(INTERACTION_POW_BITS, proof.interaction_pow_nonce) {
        return Err("invalid interaction proof-of-work nonce".into());
    }
    channel.mix_u64(proof.interaction_pow_nonce);
    let lookup_elements = CommonLookupElements::draw(channel);
    let second_elements = profile
        .second_lookup
        .then(|| CommonLookupElements::draw(channel));
    let total: SecureField = proof.claimed_sums.iter().copied().sum::<SecureField>()
        + shape.public_sum(public, &lookup_elements)?;
    if total != SecureField::from(zero()) {
        return Err("the lookup sum is not zero".into());
    }
    if let (Some(elements), Some(sums)) = (&second_elements, &proof.second_claimed_sums) {
        let total: SecureField =
            sums.iter().copied().sum::<SecureField>() + shape.public_sum(public, elements)?;
        if total != SecureField::from(zero()) {
            return Err("the second lookup sum is not zero".into());
        }
    }
    channel.mix_felts(&proof.claimed_sums);
    if let Some(sums) = &proof.second_claimed_sums {
        channel.mix_felts(sums);
    }
    scheme.commit(
        proof.stark_proof.commitments[2],
        &sizes.interaction,
        channel,
    );
    let second = second_elements.as_ref().zip(proof.second_claimed_sums);
    let components = shape.components_with(&lookup_elements, proof.claimed_sums, second);
    verify_hiding_hardened(
        &components.verifiers(),
        channel,
        scheme,
        proof.stark_proof,
        profile.hardening,
        &proof.hardening_nonces,
    )
    .map_err(|error| error.to_string())
}
