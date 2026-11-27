use circuit_verifier::relations::CommonLookupElements;
use stwo::{
    core::{
        air::Component,
        channel::Channel,
        fields::{
            FieldExpOps,
            m31::{BaseField, M31},
            qm31::SecureField,
        },
        fri::FriConfig,
        pcs::{CommitmentSchemeVerifier, PcsConfig},
        poly::circle::CanonicCoset,
        proof::StarkProof,
        proof_of_work::GrindOps,
        verifier::verify,
    },
    prover::{
        CommitmentSchemeProver, ComponentProver,
        backend::simd::SimdBackend,
        poly::{
            BitReversedOrder,
            circle::{CircleEvaluation, PolyOps},
        },
        prove, prove_unchecked,
    },
};
use stwo_constraint_framework::{
    FrameworkComponent, Relation, TraceLocationAllocator,
    preprocessed_columns::PreProcessedColumnId,
};

use super::{
    KeccakCallTopology, KeccakEval, LANES, N_BASE_COLUMNS, N_INTERACTION_COLUMNS,
    keccak_base_trace, keccak_interaction_trace, keccak_preprocessed_columns, trace_log_size,
};
use crate::{
    hash::shake256::{
        Shake256384Channel, Shake256384Hash, Shake256384MerkleChannel, Shake256384MerkleHasher,
    },
    native::lookups::Lookups,
    native::sha512::{
        GATE_RELATION_ID,
        provider::{
            GateProviderEval, ProvidedVar, provider_base, provider_interaction, provider_log_size,
            provider_preprocessed,
        },
        proving::INTERACTION_POW_BITS,
        to_evaluations,
    },
};

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

const STATEMENT_LABEL: [u32; 4] = [0x5453_5032, 0x4e4b_4543, 0x4346_3136, 1];

pub(crate) struct KeccakStatement {
    pub(crate) topologies: Vec<KeccakCallTopology>,
    pub(crate) provided: Vec<(u32, u32)>,
    pub(crate) public_outputs: Vec<(u32, u32)>,
}

pub(crate) struct KeccakWitness {
    pub(crate) inputs: Vec<[u64; LANES]>,
    pub(crate) provided_values: Vec<u32>,
}

#[derive(Clone)]
pub(crate) struct KeccakProof {
    pub(crate) stark_proof: StarkProof<Shake256384MerkleHasher>,
    pub(crate) interaction_pow_nonce: u64,
    pub(crate) claimed_sums: [SecureField; 2],
}

pub(crate) struct KeccakProverInputs<'a> {
    pub(crate) witness: &'a KeccakWitness,
    pub(crate) blinding_seed: [u8; 32],
    pub(crate) columns: Option<Vec<Vec<u32>>>,
    pub(crate) unchecked: bool,
}

impl KeccakStatement {
    pub(crate) fn log_size(&self) -> u32 {
        trace_log_size(self.topologies.len())
    }

    fn vars(&self, values: Option<&[u32]>) -> Vec<ProvidedVar> {
        self.provided
            .iter()
            .enumerate()
            .map(|(i, &(address, yields))| ProvidedVar {
                address,
                value: values.map_or(0, |values| values[i]),
                yields,
            })
            .collect()
    }

    pub(crate) fn provider_log_size(&self) -> u32 {
        provider_log_size(&self.vars(None))
    }

    pub(crate) fn pcs_config(&self, fri: FriConfig) -> PcsConfig {
        PcsConfig::from_fri_and_trace_size(fri, self.log_size().max(self.provider_log_size()))
    }

    fn preprocessed(&self) -> Vec<(PreProcessedColumnId, Evaluation)> {
        let mut columns = keccak_preprocessed_columns(&self.topologies, self.log_size());
        columns.extend(provider_preprocessed(
            &self.vars(None),
            self.provider_log_size(),
        ));
        columns
    }

    fn mix_into(&self, channel: &mut Shake256384Channel, config: PcsConfig) {
        channel.mix_u32s(&STATEMENT_LABEL);
        config.fri_config.mix_into(channel);
        channel.mix_u32s(&[self.log_size(), self.provider_log_size()]);
        let outputs: Vec<u32> = self
            .public_outputs
            .iter()
            .flat_map(|&(address, value)| [address, value])
            .collect();
        channel.mix_u32s(&outputs);
    }

    fn public_output_sum(&self, lookup_elements: &CommonLookupElements) -> SecureField {
        self.public_outputs
            .iter()
            .map(|&(address, value)| {
                let entry = [GATE_RELATION_ID, address, value, 0, 0, 0].map(M31::from);
                let denom: SecureField =
                    Relation::<M31, SecureField>::combine(lookup_elements, &entry);
                denom.inverse()
            })
            .sum()
    }

    fn components(
        &self,
        lookup_elements: &CommonLookupElements,
        claimed_sums: [SecureField; 2],
    ) -> (
        FrameworkComponent<KeccakEval>,
        FrameworkComponent<GateProviderEval>,
    ) {
        let ids: Vec<PreProcessedColumnId> =
            self.preprocessed().into_iter().map(|(id, _)| id).collect();
        let allocator = &mut TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        let keccak = FrameworkComponent::new(
            allocator,
            KeccakEval {
                log_size: self.log_size(),
                lookups: Lookups::single(lookup_elements.clone()),
            },
            claimed_sums[0],
        );
        let provider = FrameworkComponent::new(
            allocator,
            GateProviderEval {
                log_size: self.provider_log_size(),
                lookup_elements: lookup_elements.clone(),
            },
            claimed_sums[1],
        );
        (keccak, provider)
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
        let mut tree = scheme.tree_builder();
        tree.extend_evals(
            self.preprocessed()
                .into_iter()
                .map(|(_, column)| column)
                .collect(),
        );
        tree.commit(channel);
        scheme.roots()[0]
    }
}

pub(crate) fn prove_keccak(
    statement: &KeccakStatement,
    inputs: KeccakProverInputs<'_>,
    fri: FriConfig,
) -> Result<KeccakProof, String> {
    let config = statement.pcs_config(fri);
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(config.trace_lifting_log_size)
            .circle_domain()
            .half_coset,
    );
    let channel = &mut Shake256384Channel::default();
    statement.mix_into(channel, config);
    let mut scheme =
        CommitmentSchemeProver::<SimdBackend, Shake256384MerkleChannel>::new(config, &twiddles);
    let preprocessed = statement.preprocessed();
    let mut tree = scheme.tree_builder();
    tree.extend_evals(
        preprocessed
            .iter()
            .map(|(_, column)| column.clone())
            .collect(),
    );
    tree.commit(channel);

    let mut base = keccak_base_trace(
        &inputs.witness.inputs,
        statement.log_size(),
        &inputs.blinding_seed,
    );
    if let Some(columns) = inputs.columns {
        base.columns = columns;
    }
    let provider_log = statement.provider_log_size();
    let provider_values = provider_base(
        &statement.vars(Some(&inputs.witness.provided_values)),
        provider_log,
    );
    let mut tree = scheme.tree_builder();
    let mut base_columns = base.evaluations();
    base_columns.extend(to_evaluations(
        provider_log,
        std::slice::from_ref(&provider_values),
    ));
    tree.extend_evals(base_columns);
    tree.commit(channel);

    let interaction_pow_nonce = SimdBackend::grind(channel, INTERACTION_POW_BITS);
    channel.mix_u64(interaction_pow_nonce);
    let lookup_elements = CommonLookupElements::draw(channel);
    let split = preprocessed.len() - 2;
    let (mut interaction, keccak_sum) =
        keccak_interaction_trace(&base, &preprocessed[..split], &lookup_elements);
    let (provider_columns, provider_sum) = provider_interaction(
        &provider_values,
        &preprocessed[split..],
        provider_log,
        &lookup_elements,
    );
    interaction.extend(provider_columns);
    let claimed_sums = [keccak_sum, provider_sum];
    channel.mix_felts(&claimed_sums);
    let mut tree = scheme.tree_builder();
    tree.extend_evals(interaction);
    tree.commit(channel);

    let (keccak, provider) = statement.components(&lookup_elements, claimed_sums);
    let components: [&dyn ComponentProver<SimdBackend>; 2] = [&keccak, &provider];
    let stark_proof = if inputs.unchecked {
        prove_unchecked::<SimdBackend, Shake256384MerkleChannel>(
            &components,
            channel,
            scheme,
            false,
        )
    } else {
        prove::<SimdBackend, Shake256384MerkleChannel>(&components, channel, scheme)
    }
    .map_err(|error| format!("Keccak proving failed: {error}"))?;
    Ok(KeccakProof {
        stark_proof,
        interaction_pow_nonce,
        claimed_sums,
    })
}

pub(crate) fn verify_keccak(
    statement: &KeccakStatement,
    proof: KeccakProof,
    fri: FriConfig,
    expected_root: Shake256384Hash,
) -> Result<(), String> {
    let config = statement.pcs_config(fri);
    if proof.stark_proof.config != config || proof.stark_proof.commitments.len() != 4 {
        return Err("proof has another configuration or layout".into());
    }
    if proof.stark_proof.commitments[0] != expected_root {
        return Err("proof is not bound to the expected topology".into());
    }
    let channel = &mut Shake256384Channel::default();
    statement.mix_into(channel, config);
    let scheme = &mut CommitmentSchemeVerifier::<Shake256384MerkleChannel>::new(config);
    let log = statement.log_size();
    let provider_log = statement.provider_log_size();
    let mut sizes = vec![log; statement.preprocessed().len() - 2];
    sizes.extend([provider_log; 2]);
    scheme.commit(proof.stark_proof.commitments[0], &sizes, channel);
    let mut sizes = vec![log; N_BASE_COLUMNS];
    sizes.push(provider_log);
    scheme.commit(proof.stark_proof.commitments[1], &sizes, channel);
    if !channel.verify_pow_nonce(INTERACTION_POW_BITS, proof.interaction_pow_nonce) {
        return Err("invalid interaction proof-of-work nonce".into());
    }
    channel.mix_u64(proof.interaction_pow_nonce);
    let lookup_elements = CommonLookupElements::draw(channel);
    let total = proof.claimed_sums[0]
        + proof.claimed_sums[1]
        + statement.public_output_sum(&lookup_elements);
    if total != SecureField::from(M31::from(0_u32)) {
        return Err("the Gate lookup sum is not zero".into());
    }
    channel.mix_felts(&proof.claimed_sums);
    let mut sizes = vec![log; N_INTERACTION_COLUMNS];
    sizes.extend([provider_log; 4]);
    scheme.commit(proof.stark_proof.commitments[2], &sizes, channel);
    let (keccak, provider) = statement.components(&lookup_elements, proof.claimed_sums);
    let components: [&dyn Component; 2] = [&keccak, &provider];
    verify(&components, channel, scheme, proof.stark_proof).map_err(|error| error.to_string())
}
