use super::*;

impl BackendForChannel<Shake256384MerkleChannel> for SimdBackend {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectShakeEnvelope {
    pub(super) format_version: u8,
    pub(super) backend_profile: [u8; 16],
    pub(super) pcs_config: PcsConfig,
    pub(super) output_values: Vec<QM31>,
    pub(super) interaction_pow_nonce: u64,
    pub(super) interaction_claimed_sums: Vec<QM31>,
    pub(super) stark_proof: ExtendedStarkProof<Shake256384MerkleHasher>,
    pub(super) channel_salt: u32,
    pub(super) circuit_hash: Shake256384Hash,
}

impl DirectShakeEnvelope {
    pub(crate) fn from_proof(proof: CircuitProof<Shake256384MerkleHasher>) -> Self {
        Self {
            format_version: ENVELOPE_VERSION,
            backend_profile: BACKEND_PROFILE,
            pcs_config: proof.pcs_config,
            output_values: proof.claim.output_values,
            interaction_pow_nonce: proof.interaction_pow_nonce,
            interaction_claimed_sums: proof.interaction_claim.claimed_sums.into_array().to_vec(),
            stark_proof: proof.stark_proof,
            channel_salt: proof.channel_salt,
            circuit_hash: proof.circuit_hash,
        }
    }

    pub(crate) fn into_proof(self) -> Result<CircuitProof<Shake256384MerkleHasher>, String> {
        validate_direct_envelope_metadata(self.format_version, self.backend_profile)?;
        let claimed_sums: [SecureField; N_COMPONENTS] = self
            .interaction_claimed_sums
            .try_into()
            .map_err(|_| "SHAKE lab envelope has an invalid interaction-claim width".to_owned())?;
        let [
            eq,
            qm31_ops,
            triple_xor,
            m_31_to_u_32,
            blake_g_gate,
            verify_bitwise_xor_8,
            verify_bitwise_xor_12,
            verify_bitwise_xor_4,
            verify_bitwise_xor_7,
            verify_bitwise_xor_9,
            range_check_16,
        ] = claimed_sums;
        Ok(CircuitProof {
            pcs_config: self.pcs_config,
            claim: CircuitClaim {
                output_values: self.output_values,
            },
            interaction_pow_nonce: self.interaction_pow_nonce,
            interaction_claim: CircuitInteractionClaim {
                claimed_sums: PerComponent {
                    eq,
                    qm31_ops,
                    triple_xor,
                    m_31_to_u_32,
                    blake_g_gate,
                    verify_bitwise_xor_8,
                    verify_bitwise_xor_12,
                    verify_bitwise_xor_4,
                    verify_bitwise_xor_7,
                    verify_bitwise_xor_9,
                    range_check_16,
                },
            },
            stark_proof: self.stark_proof,
            channel_salt: self.channel_salt,
            circuit_hash: self.circuit_hash,
        })
    }
}

pub(super) fn validate_direct_envelope_metadata(
    format_version: u8,
    backend_profile: [u8; 16],
) -> Result<(), String> {
    if format_version != ENVELOPE_VERSION {
        return Err("SHAKE lab proof has an unsupported envelope version".to_owned());
    }
    if backend_profile != BACKEND_PROFILE {
        return Err("SHAKE lab proof has an unexpected backend profile".to_owned());
    }
    Ok(())
}

fn canonicalize_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let mut entries = object.into_iter().collect::<Vec<_>>();
            entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            let mut canonical = serde_json::Map::with_capacity(entries.len());
            for (key, value) in entries {
                canonical.insert(key, canonicalize_json(value));
            }
            serde_json::Value::Object(canonical)
        }
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(canonicalize_json).collect())
        }
        value => value,
    }
}

pub(super) fn encode_canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let value = serde_json::to_value(value)
        .map_err(|error| format!("SHAKE lab envelope conversion failed: {error}"))?;
    serde_json::to_vec(&canonicalize_json(value))
        .map_err(|error| format!("SHAKE lab envelope encoding failed: {error}"))
}

/// Object keys are sorted recursively so independently constructed but equal decommitment maps have
/// a single byte representation. Arrays retain their original order. This is not a Tenrai wire
/// format or a consensus parser.
pub(crate) fn encode_envelope(envelope: &DirectShakeEnvelope) -> Result<Vec<u8>, String> {
    encode_canonical_json(envelope)
}

pub(crate) fn decode_envelope(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<DirectShakeEnvelope, String> {
    if bytes.len() > max_bytes {
        return Err("SHAKE lab proof exceeds the caller-provided byte limit".to_owned());
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let envelope = DirectShakeEnvelope::deserialize(&mut deserializer)
        .map_err(|error| format!("SHAKE lab proof decoding failed: {error}"))?;
    deserializer
        .end()
        .map_err(|error| format!("SHAKE lab proof has trailing data: {error}"))?;
    validate_direct_envelope_metadata(envelope.format_version, envelope.backend_profile)?;
    Ok(envelope)
}

pub(super) fn expected_preprocessed_root(
    preprocessed_circuit: &PreprocessedCircuit,
    config: PcsConfig,
) -> Shake256384Hash {
    let twiddle_log_size = preprocessed_circuit.trace_log_size()
        + config
            .fri_config
            .log_blowup_factor
            .max(COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND);
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(twiddle_log_size)
            .circle_domain()
            .half_coset,
    );
    let trace = preprocessed_circuit
        .preprocessed_trace
        .get_trace::<SimdBackend>();
    let polynomials = SimdBackend::interpolate_columns(trace, &twiddles);
    CommitmentTreeProver::<SimdBackend, Shake256384MerkleChannel>::new(
        polynomials,
        config.fri_config.log_blowup_factor,
        &twiddles,
        true,
        config.preprocessed_lifting_log_size,
        &BaseColumnPool::<SimdBackend>::new(),
    )
    .commitment_root()
}

/// Locally selected verifier material for one circuit.
///
/// Construct this once from a locally built, trusted topology, not from a proof. It contains no
/// witness or full preprocessed trace, so verification can reuse it without rebuilding the LDE and
/// Merkle tree per transaction.
#[derive(Clone)]
pub(crate) struct DirectVerifierIdentity {
    pub(super) config: PcsConfig,
    pub(super) preprocessed_root: Shake256384Hash,
    pub(super) preprocessed_column_ids: Vec<PreProcessedColumnId>,
    pub(super) preprocessed_column_log_sizes: Vec<u32>,
    pub(super) component_log_sizes: PerComponent<u32>,
    pub(super) circuit_hash: Shake256384Hash,
}

impl DirectVerifierIdentity {
    /// Returns the locally recomputed circuit identifier as bytes for a higher-level fixed-role
    /// registry. It is derived from the selected preprocessed trace, component layout and PCS
    /// configuration, never parsed from a proof envelope.
    pub(crate) fn local_circuit_id(&self) -> [u8; SHAKE256_384_DIGEST_BYTES] {
        self.circuit_hash.0
    }

    pub(crate) fn from_local_preprocessed(preprocessed: &PreprocessedCircuit) -> Self {
        let config = nominal_fri_config(preprocessed.trace_log_size());
        let root = expected_preprocessed_root(preprocessed, config);
        Self::from_local_root(preprocessed, config, root)
    }

    /// Reuse a root computed in this process from the same locally selected
    /// topology. Never accept a root or identity supplied by a proof or peer.
    pub(crate) fn from_local_prover_root(
        preprocessed: &PreprocessedCircuit,
        local_root: &LocalPreprocessedRoot<Shake256384MerkleHasher>,
    ) -> Result<Self, String> {
        let config = nominal_fri_config(preprocessed.trace_log_size());
        let root = local_root.root_for(preprocessed, config).ok_or_else(|| {
            "local preprocessed root does not match verifier topology or config".to_owned()
        })?;
        Ok(Self::from_local_root(preprocessed, config, root))
    }

    /// Reuses locally admitted cache metadata and its verified PCS root without loading static columns.
    /// Neither this cache/tree pair nor the configuration may be selected by a proof envelope.
    pub(crate) fn from_verified_cache(
        cache: &circuit_common::preprocessed::PersistentPreprocessedCircuit,
        tree: &circuit_prover::persistent_preprocessed_tree::PersistentPreprocessedPcsTreeFor<
            Shake256384PersistentMerkleCodec,
        >,
        config: PcsConfig,
    ) -> Result<Self, String> {
        if !tree.is_bound_to_cache_and_config(cache.metadata(), config) {
            return Err(
                "verifier PCS tree does not match the selected cache and configuration".to_owned(),
            );
        }
        let metadata = cache.metadata();
        if metadata.columns.is_empty() {
            return Err("verifier cache has no preprocessed columns".to_owned());
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut raw_logs = Vec::with_capacity(metadata.columns.len());
        let mut committed_logs = Vec::with_capacity(metadata.columns.len());
        for column in &metadata.columns {
            if column.len < 2 || !column.len.is_power_of_two() || !ids.insert(column.id.id.as_str())
            {
                return Err("verifier cache has an invalid or duplicate static column".to_owned());
            }
            let raw_log = column.len.ilog2();
            let committed_log = raw_log
                .checked_add(config.fri_config.log_blowup_factor)
                .filter(|&log| {
                    log <= stwo::core::poly::circle::MAX_CIRCLE_DOMAIN_LOG_SIZE
                        && log <= config.preprocessed_lifting_log_size
                })
                .ok_or_else(|| {
                    "verifier static column exceeds its configured PCS domain".to_owned()
                })?;
            raw_logs.push((column.id.clone(), raw_log));
            committed_logs.push(committed_log);
        }
        if stwo::prover::CommitmentTreeStorage::column_log_sizes(tree) != committed_logs
            || stwo::prover::CommitmentTreeStorage::lifting_log_size(tree)
                != config.preprocessed_lifting_log_size
        {
            return Err("verifier static PCS layout differs from the selected cache".to_owned());
        }
        // Reject caches missing a dynamic-size selector required by the resolver.
        for required in [
            "eq_in0_address",
            "qm31_ops_in0_address",
            "triple_xor_input_addr_0",
            "m31_to_u32_input_addr",
            "blake_g_gate_input_addr_a",
        ] {
            if !ids.contains(required) {
                return Err("verifier cache is missing a circuit size selector".to_owned());
            }
        }
        // AIR locations follow manifest order, even among equal-sized columns.
        let column_log_sizes = raw_logs.into_iter().collect();
        let component_log_sizes =
            circuit_component_log_sizes(&all_circuit_components::<NoValue>(), &column_log_sizes);
        let size = |log| {
            1usize
                .checked_shl(log)
                .ok_or_else(|| "verifier component size is not representable".to_owned())
        };
        let expected_layout = circuit_common::preprocessed::layout_from_component_sizes(
            &circuit_common::finalize::ComponentSizes {
                eq: size(component_log_sizes.eq)?,
                qm31_ops: size(component_log_sizes.qm31_ops)?,
                triple_xor: size(component_log_sizes.triple_xor)?,
                m31_to_u32: size(component_log_sizes.m_31_to_u_32)?,
                blake_g_gate: size(component_log_sizes.blake_g_gate)?,
            },
        );
        if !expected_layout.eq_unordered(&column_log_sizes) {
            return Err(
                "verifier cache does not contain the complete circuit static-column layout"
                    .to_owned(),
            );
        }
        for log in component_log_sizes.into_array() {
            if log
                .checked_add(config.fri_config.log_blowup_factor)
                .is_none_or(|lde_log| {
                    lde_log > config.trace_lifting_log_size
                        || lde_log > stwo::core::poly::circle::MAX_CIRCLE_DOMAIN_LOG_SIZE
                })
            {
                return Err("verifier component exceeds its configured trace PCS domain".to_owned());
            }
        }
        let preprocessed_root = tree.root();
        let circuit_hash = compute_circuit_hash::<Shake256384MerkleHasher>(
            &component_log_sizes,
            config.fri_config.log_blowup_factor,
            preprocessed_root,
        );
        Ok(Self {
            config,
            preprocessed_root,
            preprocessed_column_ids: metadata
                .columns
                .iter()
                .map(|column| column.id.clone())
                .collect(),
            preprocessed_column_log_sizes: metadata
                .columns
                .iter()
                .map(|column| column.len.ilog2())
                .collect(),
            component_log_sizes,
            circuit_hash,
        })
    }

    pub(super) fn from_local_root(
        preprocessed: &PreprocessedCircuit,
        config: PcsConfig,
        preprocessed_root: Shake256384Hash,
    ) -> Self {
        let column_log_sizes = preprocessed.preprocessed_trace.log_sizes();
        let component_log_sizes =
            circuit_component_log_sizes(&all_circuit_components::<NoValue>(), &column_log_sizes);
        let circuit_hash = compute_circuit_hash::<Shake256384MerkleHasher>(
            &component_log_sizes,
            config.fri_config.log_blowup_factor,
            preprocessed_root,
        );
        Self {
            config,
            preprocessed_root,
            preprocessed_column_ids: column_log_sizes.keys().cloned().collect(),
            preprocessed_column_log_sizes: column_log_sizes.values().copied().collect(),
            component_log_sizes,
            circuit_hash,
        }
    }

    pub(super) fn validate_proof_fields(
        &self,
        fields: DirectProofIdentityFields<'_>,
        expected_claim: &CircuitClaim,
    ) -> Result<(), String> {
        if fields.config != self.config || fields.inner_config != self.config {
            return Err("SHAKE proof uses an unexpected FRI configuration".to_owned());
        }
        if fields.channel_salt != 0 {
            return Err("SHAKE proof uses a non-canonical channel salt".to_owned());
        }
        if fields.commitments.len() != 4 {
            return Err("SHAKE proof has an unexpected commitment layout".to_owned());
        }
        if fields.claim != expected_claim {
            return Err("SHAKE proof does not match the expected public binding".to_owned());
        }
        if fields.commitments[0] != self.preprocessed_root {
            return Err("SHAKE proof uses an unexpected preprocessed circuit".to_owned());
        }
        if fields.circuit_hash != self.circuit_hash {
            return Err("SHAKE proof uses an unexpected circuit identity".to_owned());
        }
        Ok(())
    }
}

pub(super) fn persistent_preprocessed_tree_binding(identity: &DirectVerifierIdentity) -> Vec<u8> {
    let mut binding = Vec::new();
    binding.extend_from_slice(b"TENRAI/TSP2/SHAKE256-384/PERSISTENT-PCS/V1");
    binding.extend_from_slice(PERSISTENT_MERKLE_CODEC_ID);
    binding.extend_from_slice(&BACKEND_PROFILE);
    binding.extend_from_slice(&identity.preprocessed_root.0);
    binding.extend_from_slice(&identity.circuit_hash.0);
    binding.extend_from_slice(&identity.config.fri_config.pow_bits.to_le_bytes());
    binding.extend_from_slice(&identity.config.fri_config.log_blowup_factor.to_le_bytes());
    binding.extend_from_slice(
        &identity
            .config
            .fri_config
            .log_last_layer_degree_bound
            .to_le_bytes(),
    );
    binding.extend_from_slice(
        &u64::try_from(identity.config.fri_config.n_queries)
            .expect("the local PCS configuration query count fits u64")
            .to_le_bytes(),
    );
    binding.extend_from_slice(&identity.config.fri_config.fold_step.to_le_bytes());
    binding.extend_from_slice(&identity.config.trace_lifting_log_size.to_le_bytes());
    binding.extend_from_slice(&identity.config.preprocessed_lifting_log_size.to_le_bytes());
    for (id, log_size) in identity
        .preprocessed_column_ids
        .iter()
        .zip(&identity.preprocessed_column_log_sizes)
    {
        binding.extend_from_slice(
            &u64::try_from(id.id.len())
                .expect("a local column identifier length fits u64")
                .to_le_bytes(),
        );
        binding.extend_from_slice(id.id.as_bytes());
        binding.extend_from_slice(&log_size.to_le_bytes());
    }
    binding
}

#[derive(Clone, Copy)]
pub(super) struct DirectProofIdentityFields<'a> {
    pub(super) config: PcsConfig,
    pub(super) inner_config: PcsConfig,
    pub(super) channel_salt: u32,
    pub(super) commitments: &'a [Shake256384Hash],
    pub(super) circuit_hash: Shake256384Hash,
    pub(super) claim: &'a CircuitClaim,
}

pub(super) fn expected_balance_claim(binding: BalanceBinding) -> CircuitClaim {
    CircuitClaim {
        output_values: binding
            .map(|word| *U32Wrapper::<QM31>::from(word).raw())
            .to_vec(),
    }
}

/// Verifies a direct SHAKE256-384 circuit proof against entirely local, verifier-selected circuit
/// material.
pub(crate) fn verify_direct_proof(
    circuit_proof: CircuitProof<Shake256384MerkleHasher>,
    identity: &DirectVerifierIdentity,
    expected_claim: CircuitClaim,
) -> Result<(), String> {
    identity.validate_proof_fields(
        DirectProofIdentityFields {
            config: circuit_proof.pcs_config,
            inner_config: circuit_proof.stark_proof.proof.config,
            channel_salt: circuit_proof.channel_salt,
            commitments: &circuit_proof.stark_proof.proof.commitments,
            circuit_hash: circuit_proof.circuit_hash,
            claim: &circuit_proof.claim,
        },
        &expected_claim,
    )?;

    let CircuitProof {
        claim: _,
        interaction_claim,
        pcs_config: _,
        stark_proof,
        interaction_pow_nonce,
        channel_salt: _,
        circuit_hash: _,
    } = circuit_proof;
    let channel = &mut Shake256384Channel::default();
    channel.mix_felts(&[0_u32.into()]);
    identity.config.fri_config.mix_into(channel);
    let mut commitment_scheme =
        CommitmentSchemeVerifier::<Shake256384MerkleChannel>::new(identity.config);
    let [trace_log_sizes, interaction_log_sizes] =
        column_log_sizes_per_tree(&identity.component_log_sizes);

    commitment_scheme.commit(
        identity.preprocessed_root,
        &identity.preprocessed_column_log_sizes,
        channel,
    );
    Shake256384MerkleChannel::mix_hash(channel, identity.circuit_hash);
    expected_claim.mix_into(channel);
    commitment_scheme.commit(stark_proof.proof.commitments[1], &trace_log_sizes, channel);
    if !channel.verify_pow_nonce(INTERACTION_POW_BITS, interaction_pow_nonce) {
        return Err("SHAKE proof uses an invalid interaction proof-of-work nonce".to_owned());
    }
    channel.mix_u64(interaction_pow_nonce);
    let interaction_elements = CircuitInteractionElements::draw(channel);
    interaction_claim.mix_into(channel);
    if lookup_sum(&expected_claim, &interaction_claim, &interaction_elements)
        != SecureField::from(0_u32)
    {
        return Err("SHAKE proof has a non-zero circuit lookup sum".to_owned());
    }
    commitment_scheme.commit(
        stark_proof.proof.commitments[2],
        &interaction_log_sizes,
        channel,
    );
    let components = CircuitComponents::new(
        &interaction_elements,
        &interaction_claim,
        &identity.component_log_sizes,
        &identity.preprocessed_column_ids,
    );
    stwo::core::verifier::verify_ex(
        &components.components(),
        channel,
        &mut commitment_scheme,
        stark_proof.proof,
        true,
    )
    .map_err(|error| error.to_string())
}

/// The state of `start_xof`, for hashing many inputs in batches.
pub(super) fn labelled_state(label: &[u8]) -> ShakeState {
    let mut state = ShakeState::default();
    state.absorb(PROFILE_LABEL);
    state.absorb(&(label.len() as u64).to_le_bytes());
    state.absorb(label);
    state
}

pub(super) fn start_xof(label: &[u8]) -> Shake256 {
    let mut state = Shake256::default();
    state.update(PROFILE_LABEL);
    state.update(&(label.len() as u64).to_le_bytes());
    state.update(label);
    state
}

pub(super) fn finish_xof(state: Shake256) -> Shake256384Hash {
    let mut output = [0_u8; SHAKE256_384_DIGEST_BYTES];
    state.finalize_xof().read(&mut output);
    Shake256384Hash(output)
}
