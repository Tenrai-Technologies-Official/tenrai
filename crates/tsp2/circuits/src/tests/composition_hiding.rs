use stwo::{
    core::{
        air::Component, fields::m31::BaseField, pcs::CommitmentSchemeVerifier,
        poly::circle::CanonicCoset, proof::StarkProof, verifier::verify_hiding,
    },
    prover::{
        CommitmentSchemeProver, ComponentProver, backend::simd::SimdBackend, poly::circle::PolyOps,
        prove_hiding,
    },
};

use super::{Layout, verify_layout};
use crate::hash::shake256::{
    Shake256384Channel, Shake256384MerkleChannel, Shake256384MerkleHasher,
};

fn prove(
    layout: &Layout,
    random: bool,
    check: bool,
) -> Result<StarkProof<Shake256384MerkleHasher>, String> {
    let config = layout.config();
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
        layout
            .preprocessed()
            .into_iter()
            .map(|(_, column)| column)
            .collect(),
    );
    tree.commit(channel);
    let mut tree = scheme.tree_builder();
    tree.extend_evals(layout.base());
    tree.commit(channel);
    let components = layout.components();
    let provers: Vec<&dyn ComponentProver<SimdBackend>> = components
        .iter()
        .map(|component| component.as_prover())
        .collect();
    let mut state = 0x9e37_79b9_u32;
    let mut randomness = |values: &mut [BaseField]| {
        for value in values.iter_mut() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *value = if random {
                BaseField::from(state >> 1)
            } else {
                BaseField::from(0_u32)
            };
        }
    };
    prove_hiding::<SimdBackend, Shake256384MerkleChannel>(
        &provers,
        channel,
        scheme,
        &mut randomness,
        check,
    )
    .map_err(|error| error.to_string())
}

fn verify(layout: &Layout, proof: StarkProof<Shake256384MerkleHasher>) -> Result<(), String> {
    let config = layout.config();
    let channel = &mut Shake256384Channel::default();
    let scheme = &mut CommitmentSchemeVerifier::<Shake256384MerkleChannel>::new(config);
    let components = layout.components();
    let verifiers: Vec<&dyn Component> = components
        .iter()
        .map(|component| component.as_component())
        .collect();
    let mut preprocessed_sizes = Vec::new();
    let mut base_sizes = Vec::new();
    for component in &verifiers {
        let sizes = component.trace_log_degree_bounds();
        preprocessed_sizes.extend(sizes[0].iter().copied());
        base_sizes.extend(sizes[1].iter().copied());
    }
    scheme.commit(proof.commitments[0], &preprocessed_sizes, channel);
    scheme.commit(proof.commitments[1], &base_sizes, channel);
    verify_hiding(&verifiers, channel, scheme, proof).map_err(|error| error.to_string())
}

fn layouts() -> [Layout; 4] {
    [
        Layout {
            cube: Some(8),
            square: None,
            square_log_degree: 1,
        },
        Layout {
            cube: None,
            square: Some(8),
            square_log_degree: 1,
        },
        Layout {
            cube: Some(7),
            square: Some(8),
            square_log_degree: 2,
        },
        Layout {
            cube: Some(17),
            square: Some(15),
            square_log_degree: 2,
        },
    ]
}

#[test]
fn padded_parts_without_randomness_reconstruct_the_composition() {
    for layout in layouts() {
        let proof = prove(&layout, false, true).expect("the prover's own check holds");
        verify(&layout, proof).expect("the proof verifies");
    }
}

#[test]
fn masked_parts_reconstruct_the_composition() {
    for layout in layouts() {
        let proof = prove(&layout, true, true).expect("the prover's own check holds");
        verify(&layout, proof).expect("the proof verifies");
    }
}

#[test]
fn hiding_and_plain_proofs_are_not_interchangeable() {
    for layout in layouts() {
        let proof = prove(&layout, true, true).expect("the proof object is produced");
        assert!(
            verify_layout(&layout, proof).is_err(),
            "a plain verifier accepted a hiding proof"
        );
        let plain = super::prove_layout(&layout);
        assert!(
            verify(&layout, plain).is_err(),
            "a hiding verifier accepted a plain proof"
        );
    }
}
