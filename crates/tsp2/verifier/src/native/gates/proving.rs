use serde::{Deserialize, Serialize};
use stwo::core::{
    channel::{Channel, MerkleChannel},
    fields::qm31::{QM31, SecureField},
    fri::FriConfig,
    pcs::{CommitmentSchemeVerifier, PcsHardening},
    proof::StarkProof,
    verifier::{HardeningNonces, ProofHardening, verify_hiding_hardened},
};

use super::{
    statement::{GateShape, N_COMPONENTS},
    zero,
};
use crate::{
    hash::shake256::{Shake256384Hash, Shake256384MerkleHasher},
    native::blinding::Blinding,
    native::lookups::CommonLookupElements,
};

/// The proof of work of the interaction round, as in the SHA-512 component.
const INTERACTION_POW_BITS: u32 = 20;

/// Separates the transcript of a hardened profile from the production one.
const HARDENED_PROFILE_LABEL: u32 = 0x4841_5244;
/// The version of the hardened protocol; any change to its rounds or columns raises it.
pub(crate) const HARDENED_PROTOCOL_VERSION: u32 = 1;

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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct GateProof {
    pub(crate) stark_proof: StarkProof<Shake256384MerkleHasher>,
    pub(crate) interaction_pow_nonce: u64,
    pub(crate) claimed_sums: [SecureField; N_COMPONENTS],
    /// The claimed sums of the second LogUp instance of a hardened profile.
    pub(crate) second_claimed_sums: Option<[SecureField; N_COMPONENTS]>,
    pub(crate) hardening_nonces: HardeningNonces,
}

/// The verifier on any transcript with the SHAKE256-384 Merkle hash.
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
