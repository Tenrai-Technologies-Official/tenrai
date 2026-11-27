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
        poly::{BitReversedOrder, circle::PolyOps},
        prove, prove_unchecked,
    },
};
use stwo_constraint_framework::{
    FrameworkComponent, Relation, TraceLocationAllocator,
    preprocessed_columns::PreProcessedColumnId,
};

use super::{
    GATE_RELATION_ID, N_BASE_COLUMNS, N_INTERACTION_COLUMNS, Sha512CallTopology, Sha512CallValues,
    Sha512CompressEval,
    provider::{
        GateProviderEval, ProvidedVar, provider_base, provider_interaction, provider_log_size,
        provider_preprocessed,
    },
    sha512_base_trace, sha512_interaction_trace, sha512_preprocessed_columns, trace_log_size,
};
use crate::{
    hash::shake256::{Shake256384Channel, Shake256384MerkleChannel, Shake256384MerkleHasher},
    native::lookups::Lookups,
};

type Evaluation =
    stwo::prover::poly::circle::CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

pub(crate) const INTERACTION_POW_BITS: u32 = 20;
const STATEMENT_LABEL: [u32; 4] = [0x5453_5032, 0x4e53_4835, 0x3132_4331, 1];

/// Public part of a standalone SHA-512 proof: the call topology, the provided
/// variables and the outputs the verifier checks itself.
pub(crate) struct Sha512Statement {
    pub(crate) topologies: Vec<Sha512CallTopology>,
    pub(crate) provided: Vec<(u32, u32)>,
    pub(crate) public_outputs: Vec<(u32, u32)>,
}

pub(crate) struct Sha512Witness {
    pub(crate) calls: Vec<Sha512CallValues>,
    pub(crate) provided_values: Vec<u32>,
}

#[derive(Clone)]
pub(crate) struct Sha512Proof {
    pub(crate) stark_proof: StarkProof<Shake256384MerkleHasher>,
    pub(crate) interaction_pow_nonce: u64,
    pub(crate) claimed_sums: [SecureField; 2],
}

pub(crate) fn production_fri_config() -> FriConfig {
    FriConfig::new(26, 0, 2, 51, 4)
}

impl Sha512Statement {
    pub(crate) fn sha_log_size(&self) -> u32 {
        trace_log_size(self.topologies.len())
    }

    pub(crate) fn provider_vars(&self, values: Option<&[u32]>) -> Vec<ProvidedVar> {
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
        provider_log_size(&self.provider_vars(None))
    }

    pub(crate) fn pcs_config(&self, fri: FriConfig) -> PcsConfig {
        let max_log = self.sha_log_size().max(self.provider_log_size());
        PcsConfig::from_fri_and_trace_size(fri, max_log)
    }

    fn preprocessed(&self) -> Vec<(PreProcessedColumnId, Evaluation)> {
        let mut columns = sha512_preprocessed_columns(&self.topologies, self.sha_log_size());
        let vars = self.provider_vars(None);
        columns.extend(provider_preprocessed(&vars, self.provider_log_size()));
        columns
    }

    fn mix_into(&self, channel: &mut Shake256384Channel, config: PcsConfig) {
        channel.mix_u32s(&STATEMENT_LABEL);
        config.fri_config.mix_into(channel);
        channel.mix_u32s(&[self.sha_log_size(), self.provider_log_size()]);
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
        FrameworkComponent<Sha512CompressEval>,
        FrameworkComponent<GateProviderEval>,
    ) {
        let ids: Vec<PreProcessedColumnId> =
            self.preprocessed().into_iter().map(|(id, _)| id).collect();
        let allocator = &mut TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        let sha = FrameworkComponent::new(
            allocator,
            Sha512CompressEval {
                log_size: self.sha_log_size(),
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
        (sha, provider)
    }

    pub(crate) fn expected_preprocessed_root(
        &self,
        config: PcsConfig,
    ) -> crate::hash::shake256::Shake256384Hash {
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

/// Inputs that change a proof without changing its statement. `columns`
/// replaces the generated base trace and `unchecked` skips the prover's own
/// OODS check; tests use both to play a dishonest prover.
pub(crate) struct ProverInputs<'a> {
    pub(crate) witness: &'a Sha512Witness,
    pub(crate) blinding_seed: [u8; 32],
    pub(crate) columns: Option<Vec<Vec<u32>>>,
    pub(crate) unchecked: bool,
}

pub(crate) fn prove_sha512(
    statement: &Sha512Statement,
    inputs: ProverInputs<'_>,
    fri: FriConfig,
) -> Result<Sha512Proof, String> {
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

    let sha_log = statement.sha_log_size();
    let provider_log = statement.provider_log_size();
    let mut base = sha512_base_trace(&inputs.witness.calls, sha_log, &inputs.blinding_seed);
    if let Some(columns) = inputs.columns {
        base.columns = columns;
    }
    let vars = statement.provider_vars(Some(&inputs.witness.provided_values));
    let provider_values = provider_base(&vars, provider_log);

    let mut tree = scheme.tree_builder();
    let mut base_columns = base.evaluations();
    base_columns.extend(super::trace::to_evaluations(
        provider_log,
        std::slice::from_ref(&provider_values),
    ));
    tree.extend_evals(base_columns);
    tree.commit(channel);

    let interaction_pow_nonce = SimdBackend::grind(channel, INTERACTION_POW_BITS);
    channel.mix_u64(interaction_pow_nonce);
    let lookup_elements = CommonLookupElements::draw(channel);
    let sha_preprocessed = &preprocessed[..preprocessed.len() - 2];
    debug_assert_eq!(
        sha_preprocessed.len(),
        super::preprocessed_column_ids().len()
    );
    let (mut interaction, sha_sum) =
        sha512_interaction_trace(&base, sha_preprocessed, &lookup_elements);
    let (provider_columns, provider_sum) = provider_interaction(
        &provider_values,
        &preprocessed[preprocessed.len() - 2..],
        provider_log,
        &lookup_elements,
    );
    interaction.extend(provider_columns);
    let claimed_sums = [sha_sum, provider_sum];
    channel.mix_felts(&claimed_sums);
    let mut tree = scheme.tree_builder();
    tree.extend_evals(interaction);
    tree.commit(channel);

    let (sha, provider) = statement.components(&lookup_elements, claimed_sums);
    let components: [&dyn ComponentProver<SimdBackend>; 2] = [&sha, &provider];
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
    .map_err(|error| format!("SHA-512 proving failed: {error}"))?;
    Ok(Sha512Proof {
        stark_proof,
        interaction_pow_nonce,
        claimed_sums,
    })
}

pub(crate) fn verify_sha512(
    statement: &Sha512Statement,
    proof: Sha512Proof,
    fri: FriConfig,
) -> Result<(), String> {
    let root = statement.expected_preprocessed_root(statement.pcs_config(fri));
    verify_sha512_with_root(statement, proof, fri, root)
}

/// Verifies against a preprocessed root the verifier computed earlier from the same topology.
pub(crate) fn verify_sha512_with_root(
    statement: &Sha512Statement,
    proof: Sha512Proof,
    fri: FriConfig,
    expected_root: crate::hash::shake256::Shake256384Hash,
) -> Result<(), String> {
    let config = statement.pcs_config(fri);
    if proof.stark_proof.config != config {
        return Err("proof uses another PCS configuration".into());
    }
    if proof.stark_proof.commitments.len() != 4 {
        return Err("proof has an unexpected commitment layout".into());
    }
    if proof.stark_proof.commitments[0] != expected_root {
        return Err("proof is not bound to the expected topology".into());
    }
    let channel = &mut Shake256384Channel::default();
    statement.mix_into(channel, config);
    let scheme = &mut CommitmentSchemeVerifier::<Shake256384MerkleChannel>::new(config);
    let sha_log = statement.sha_log_size();
    let provider_log = statement.provider_log_size();
    let preprocessed_count = statement.preprocessed().len();
    let mut sizes = vec![sha_log; preprocessed_count - 2];
    sizes.extend([provider_log; 2]);
    scheme.commit(proof.stark_proof.commitments[0], &sizes, channel);
    let mut sizes = vec![sha_log; N_BASE_COLUMNS];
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
    let mut sizes = vec![sha_log; N_INTERACTION_COLUMNS];
    sizes.extend([provider_log; 4]);
    scheme.commit(proof.stark_proof.commitments[2], &sizes, channel);
    let (sha, provider) = statement.components(&lookup_elements, proof.claimed_sums);
    let components: [&dyn Component; 2] = [&sha, &provider];
    verify(&components, channel, scheme, proof.stark_proof).map_err(|error| error.to_string())
}
