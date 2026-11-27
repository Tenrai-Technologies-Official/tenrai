//! A degenerate out-of-domain point, forced end to end through a real proof: the prover ends with
//! an error and the verifier refuses the proof, both without a panic. A release node aborts on any
//! panic, so such a draw must end in an error before anything divides by zero. A real transcript
//! gives such a point with probability about `2^-61` (`y` in CM31) or `2^-123` (`1 + t^2 = 0`); the
//! channel here forces it.

use num_traits::{One, Zero};
use stwo::core::air::Component;
use stwo::core::channel::{Blake2sM31Channel, Channel, MerkleChannel};
use stwo::core::fields::cm31::CM31;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::{QM31, SecureField};
use stwo::core::fri::FriConfig;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::GrindOps;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
use stwo::core::verifier::{VerificationError, verify};
use stwo::prover::backend::BackendForChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::{CommitmentSchemeProver, ProvingError, prove};
use stwo_constraint_framework::TraceLocationAllocator;

use crate::wide_fibonacci::{FibInput, WideFibonacciComponent, WideFibonacciEval, generate_trace};

const FIB_SEQUENCE_LENGTH: usize = 100;
const LOG_N_INSTANCES: u32 = 6;
/// The roots mixed in before the out-of-domain point: the preprocessed, the trace and the
/// composition tree.
const ROOTS_BEFORE_OODS: usize = 3;

/// Answers as `Blake2sM31Channel` does, except that once the composition root is mixed in, every
/// secure-felt draw gives `forced`; the first of them is the out-of-domain point.
#[derive(Clone, Debug, Default)]
struct ForcedOods {
    inner: Blake2sM31Channel,
    roots: usize,
    forced: Option<SecureField>,
}

impl Channel for ForcedOods {
    const BYTES_PER_HASH: usize = Blake2sM31Channel::BYTES_PER_HASH;

    fn verify_pow_nonce(&self, n_bits: u32, nonce: u64) -> bool {
        self.inner.verify_pow_nonce(n_bits, nonce)
    }

    fn mix_u32s(&mut self, data: &[u32]) {
        self.inner.mix_u32s(data)
    }

    fn mix_felts(&mut self, felts: &[SecureField]) {
        self.inner.mix_felts(felts)
    }

    fn mix_u64(&mut self, value: u64) {
        self.inner.mix_u64(value)
    }

    fn draw_secure_felt(&mut self) -> SecureField {
        match self.forced {
            Some(value) if self.roots >= ROOTS_BEFORE_OODS => value,
            _ => self.inner.draw_secure_felt(),
        }
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        self.inner.draw_secure_felts(n_felts)
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        self.inner.draw_u32s()
    }
}

#[derive(Default)]
struct ForcedOodsMerkleChannel;

impl MerkleChannel for ForcedOodsMerkleChannel {
    type C = ForcedOods;
    type H = <Blake2sM31MerkleChannel as MerkleChannel>::H;

    fn mix_hash(channel: &mut ForcedOods, hash: Blake2sHash) {
        Blake2sM31MerkleChannel::mix_hash(&mut channel.inner, hash);
        channel.roots += 1;
    }
}

impl GrindOps<ForcedOods> for SimdBackend {
    fn grind(channel: &ForcedOods, pow_bits: u32) -> u64 {
        <SimdBackend as GrindOps<Blake2sM31Channel>>::grind(&channel.inner, pow_bits)
    }
}

impl BackendForChannel<ForcedOodsMerkleChannel> for SimdBackend {}

fn config() -> PcsConfig {
    let fri_config = FriConfig::default();
    PcsConfig {
        fri_config,
        trace_lifting_log_size: LOG_N_INSTANCES + fri_config.log_blowup_factor,
        // The preprocessed tree is empty, so it is not lifted.
        preprocessed_lifting_log_size: 0,
    }
}

fn component() -> WideFibonacciComponent<FIB_SEQUENCE_LENGTH> {
    WideFibonacciComponent::new(
        &mut TraceLocationAllocator::default(),
        WideFibonacciEval::<FIB_SEQUENCE_LENGTH> { log_n_rows: LOG_N_INSTANCES },
        SecureField::zero(),
    )
}

/// Proves the wide Fibonacci component, each commitment mixed into `channel`.
fn prove_over<MC: MerkleChannel>(channel: &mut MC::C) -> Result<StarkProof<MC::H>, ProvingError>
where
    SimdBackend: BackendForChannel<MC>,
{
    let config = config();
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(LOG_N_INSTANCES + 1 + config.fri_config.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );
    let mut scheme = CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);
    let mut tree_builder = scheme.tree_builder();
    tree_builder.extend_evals(vec![]);
    tree_builder.commit(channel);
    let inputs: Vec<FibInput> = (0..1 << LOG_N_INSTANCES)
        .map(|i| FibInput { a: BaseField::one(), b: BaseField::from_u32_unchecked(i as u32) })
        .collect();
    let mut tree_builder = scheme.tree_builder();
    tree_builder.extend_evals(generate_trace::<FIB_SEQUENCE_LENGTH, _>(&inputs));
    tree_builder.commit(channel);
    prove::<SimdBackend, MC>(&[&component()], channel, scheme)
}

/// Draws that map to no point (`1 + t^2 = 0`) and one that maps to a point with `y` in CM31.
fn degenerate_draws() -> [SecureField; 3] {
    let i = QM31(CM31::from_u32_unchecked(0, 1), CM31::zero());
    let in_cm31 = QM31(CM31::from_u32_unchecked(3, 1), CM31::zero());
    [i, -i, in_cm31]
}

#[test]
fn a_degenerate_out_of_domain_point_ends_the_proof_with_an_error() {
    for forced in degenerate_draws() {
        let channel = &mut ForcedOods { forced: Some(forced), ..ForcedOods::default() };
        let proved = prove_over::<ForcedOodsMerkleChannel>(channel);
        assert!(
            matches!(proved, Err(ProvingError::DegenerateOodsPoint)),
            "draw {forced:?}: {:?}",
            proved.err()
        );
    }
    // Nothing forced, the same channel proves, so the errors above are the forced draws' alone.
    assert!(prove_over::<ForcedOodsMerkleChannel>(&mut ForcedOods::default()).is_ok());
}

#[test]
fn a_verifier_refuses_a_degenerate_out_of_domain_point_without_a_panic() {
    let proof = prove_over::<Blake2sM31MerkleChannel>(&mut Blake2sM31Channel::default()).unwrap();
    let component = component();
    let sizes = component.trace_log_degree_bounds();
    let verify_with = |forced: Option<SecureField>| {
        let channel = &mut ForcedOods { forced, ..ForcedOods::default() };
        let scheme = &mut CommitmentSchemeVerifier::<ForcedOodsMerkleChannel>::new(config());
        scheme.commit(proof.commitments[0], &sizes[0], channel);
        scheme.commit(proof.commitments[1], &sizes[1], channel);
        verify(&[&component], channel, scheme, proof.clone())
    };
    for forced in degenerate_draws() {
        let verdict = verify_with(Some(forced));
        assert!(
            matches!(verdict, Err(VerificationError::InvalidStructure(_))),
            "draw {forced:?}: {verdict:?}"
        );
    }
    // The genuine transcript verifies over the same channel type.
    verify_with(None).unwrap();
}
