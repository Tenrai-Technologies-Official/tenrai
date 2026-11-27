//! The profile of a generic-circuit proof and the entropy of its trace blinding. A proof names one
//! domain-separated profile, and a real proof takes fresh operating-system entropy for its blinding
//! seed.

use core::fmt;

use circuit_common::{
    N_RESERVED,
    finalize::{add_zk_blinding, add_zk_blinding_values_only},
};
use circuits::{
    context::{FinalizedContext, ValuesOnlyFinalizingContext},
    ivalue::IValue,
};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::{Zeroize, Zeroizing};

use crate::relation::grammar::full_relation_grammar_fingerprint;

/// Domain for the public profile fingerprint.
const PROFILE_FINGERPRINT_DOMAIN: &[u8] = b"TENRAI/TSP2/PROOF-PROFILE-FINGERPRINT/V1";

/// Domain for one generic-circuit trace-blinding seed.
const BLINDING_SEED_DOMAIN: &[u8] = b"TENRAI/TSP2/GENERIC-CIRCUIT-BLINDING-SEED/V1";

/// Versioned identifier for profile grammar.
pub const TSP2_PROOF_PROFILE_V1_ID: &[u8] = b"TRAI_TSP2_PROOF_PROFILE_V1";

/// Fixed width of the canonical TSP-2 statement that current relation reconstructs.
pub const TSP2_STATEMENT_BYTES: usize = 700;

/// Width of the canonical statement digest bound by the generic circuit.
pub const TSP2_STATEMENT_DIGEST_BYTES: usize = 48;

/// The generic proof bundle reserves eight QM31 public output words.
pub const GENERIC_PUBLIC_OUTPUT_WORDS: usize = 8;

const _: () = assert!(N_RESERVED == GENERIC_PUBLIC_OUTPUT_WORDS);

/// The number of rows passed to the backend's generic trace blinding helper.
pub const GENERIC_BLINDING_ROWS: usize = 64;

/// Non-query allowance used by the generic backend, including two OODS openings.
pub const GENERIC_NON_QUERY_INFO_LEAK: usize = 10;

/// A revision is not sufficient to reproduce a dirty working tree.
pub const GENERIC_BACKEND_REVISION: &str = "916aefb53d128fbef51309d7a6ba305bd5fef032";

/// The explicit XOF family used by the only full-relation channel.
/// It is a byte-level profile input rather than an informal implementation
/// detail: a different XOF or digest width defines a different proof system.
pub const SHAKE256_384_XOF_ID: &[u8] = b"SHAKE256";

/// Generic-Circuit-STARK channel suite identifier mirrored from the SHAKE adapter.
pub const SHAKE256_384_CHANNEL_SUITE_ID: &[u8] = b"TSP2_STWO_SHAKE256_384_DIRECT_V1";

/// Version of the fixed label grammar below.
pub const SHAKE256_384_CHANNEL_SUITE_VERSION: u16 = 1;

/// Width of every Merkle and Fiat--Shamir digest in the channel.
pub const SHAKE256_384_CHANNEL_DIGEST_BYTES: usize = 48;

/// Domain for mixing a Merkle commitment into the transcript.
pub const SHAKE256_384_MIX_COMMITMENT_LABEL: &[u8] = b"mix-commitment";

/// Labels consumed by the direct SHAKE256-384 Merkle/transcript adapter in this order. The profile
/// fingerprint commits to both the count and every length-delimited byte string, so adding,
/// dropping, or reordering a transition cannot silently reuse an existing role-proof profile.
pub const SHAKE256_384_CHANNEL_LABELS: [&[u8]; 10] = [
    b"merkle-leaf",
    b"merkle-node",
    b"hash-u32s",
    b"hash-u32s-digest",
    b"mix-felts",
    b"mix-u32s",
    b"draw-u32s",
    SHAKE256_384_MIX_COMMITMENT_LABEL,
    b"pow-prefix",
    b"pow-nonce",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenericChannelSuite {
    pub suite_id: &'static [u8],
    pub suite_version: u16,
    pub xof_id: &'static [u8],
    pub digest_bytes: usize,
    pub labels: &'static [&'static [u8]],
}

/// The only intended generic full-relation channel.  It matches the
/// SHAKE256-384 adapter, but remains expressly unqualified.
pub const SHAKE256_384_CHANNEL_SUITE: GenericChannelSuite = GenericChannelSuite {
    suite_id: SHAKE256_384_CHANNEL_SUITE_ID,
    suite_version: SHAKE256_384_CHANNEL_SUITE_VERSION,
    xof_id: SHAKE256_384_XOF_ID,
    digest_bytes: SHAKE256_384_CHANNEL_DIGEST_BYTES,
    labels: &SHAKE256_384_CHANNEL_LABELS,
};

const _: () = assert!(SHAKE256_384_CHANNEL_DIGEST_BYTES == TSP2_STATEMENT_DIGEST_BYTES);

/// Fixed FRI parameters currently exercised by the generic circuit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FriParameters {
    pub pow_bits: u32,
    pub log_blowup_factor: u32,
    pub log_last_layer_degree_bound: u32,
    pub n_queries: u32,
    pub fold_step: u32,
}

/// The numeric formula of the parameters yields 128.
pub const GENERIC_FRI_PARAMETERS: FriParameters = FriParameters {
    pow_bits: 26,
    log_blowup_factor: 2,
    log_last_layer_degree_bound: 0,
    n_queries: 51,
    fold_step: 4,
};

/// Minimum random rows implied by the backend's current sizing rule. A profile must still
/// establish that this rule applies to its channel and circuit topology.
pub const GENERIC_MIN_BLINDING_ROWS: usize =
    GENERIC_FRI_PARAMETERS.n_queries as usize + GENERIC_NON_QUERY_INFO_LEAK;

const _: () = assert!(GENERIC_BLINDING_ROWS >= GENERIC_MIN_BLINDING_ROWS);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2ProofProfileV1 {
    pub profile_id: &'static [u8],
    pub profile_version: u16,
    pub backend_revision: &'static str,
    pub statement_bytes: usize,
    pub statement_digest_bytes: usize,
    pub generic_public_output_words: usize,
    pub generic_channel_suite: GenericChannelSuite,
    pub fri: FriParameters,
    pub generic_blinding_rows: usize,
}

impl Tsp2ProofProfileV1 {
    /// The generic-circuit full-relation profile. Only the test relations run under it.
    pub const fn generic() -> Self {
        Self {
            profile_id: TSP2_PROOF_PROFILE_V1_ID,
            profile_version: 1,
            backend_revision: GENERIC_BACKEND_REVISION,
            statement_bytes: TSP2_STATEMENT_BYTES,
            statement_digest_bytes: TSP2_STATEMENT_DIGEST_BYTES,
            generic_public_output_words: GENERIC_PUBLIC_OUTPUT_WORDS,
            generic_channel_suite: SHAKE256_384_CHANNEL_SUITE,
            fri: GENERIC_FRI_PARAMETERS,
            generic_blinding_rows: GENERIC_BLINDING_ROWS,
        }
    }

    /// Derives an exact, public fingerprint for this profile.
    pub fn fingerprint(&self) -> [u8; TSP2_STATEMENT_DIGEST_BYTES] {
        let mut state = start_xof(PROFILE_FINGERPRINT_DOMAIN);
        absorb_len_prefixed(&mut state, self.profile_id);
        state.update(&self.profile_version.to_be_bytes());
        // The backend profile alone is not enough: this binds the relation grammar as well.
        absorb_len_prefixed(&mut state, &full_relation_grammar_fingerprint());
        absorb_len_prefixed(&mut state, self.backend_revision.as_bytes());
        state.update(&(self.statement_bytes as u64).to_be_bytes());
        state.update(&(self.statement_digest_bytes as u64).to_be_bytes());
        state.update(&(self.generic_public_output_words as u64).to_be_bytes());
        absorb_len_prefixed(&mut state, self.generic_channel_suite.suite_id);
        state.update(&self.generic_channel_suite.suite_version.to_be_bytes());
        absorb_len_prefixed(&mut state, self.generic_channel_suite.xof_id);
        state.update(&(self.generic_channel_suite.digest_bytes as u64).to_be_bytes());
        state.update(&(self.generic_channel_suite.labels.len() as u64).to_be_bytes());
        for &label in self.generic_channel_suite.labels {
            absorb_len_prefixed(&mut state, label);
        }
        state.update(&self.fri.pow_bits.to_be_bytes());
        state.update(&self.fri.log_blowup_factor.to_be_bytes());
        state.update(&self.fri.log_last_layer_degree_bound.to_be_bytes());
        state.update(&self.fri.n_queries.to_be_bytes());
        state.update(&self.fri.fold_step.to_be_bytes());
        state.update(&(self.generic_blinding_rows as u64).to_be_bytes());
        finish_xof(state)
    }
}

/// A single-use trace-blinding seed. This wrapper clears its own bytes.
/// The proving backend owns the lifetime of its copies.
pub struct GenericCircuitBlindingSeed {
    bytes: [u8; 32],
    consumed: bool,
}

impl fmt::Debug for GenericCircuitBlindingSeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GenericCircuitBlindingSeed")
            .field("consumed", &self.consumed)
            .finish_non_exhaustive()
    }
}

impl Drop for GenericCircuitBlindingSeed {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.consumed = true;
    }
}

/// Errors from constructing or consuming a fresh blinding seed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenericCircuitBlindingSeedError {
    /// The platform CSPRNG failed.  Proving must fail closed in this case.
    EntropyUnavailable,
    /// A seed is one-shot.  Reuse would weaken the intended hiding model.
    AlreadyConsumed,
}

impl fmt::Display for GenericCircuitBlindingSeedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyUnavailable => {
                formatter.write_str("the operating-system CSPRNG is unavailable")
            }
            Self::AlreadyConsumed => formatter.write_str("the blinding seed was already consumed"),
        }
    }
}

impl std::error::Error for GenericCircuitBlindingSeedError {}

impl GenericCircuitBlindingSeed {
    /// Derive one seed from fresh OS entropy, the profile and the statement digest.
    /// An entropy failure aborts proving.
    pub fn fresh(
        profile: &Tsp2ProofProfileV1,
        statement_digest: &[u8; TSP2_STATEMENT_DIGEST_BYTES],
    ) -> Result<Self, GenericCircuitBlindingSeedError> {
        let mut entropy = [0_u8; 32];
        if getrandom::getrandom(&mut entropy).is_err() {
            entropy.zeroize();
            return Err(GenericCircuitBlindingSeedError::EntropyUnavailable);
        }
        let bytes = derive_seed(profile, statement_digest, &entropy);
        entropy.zeroize();
        Ok(Self {
            bytes,
            consumed: false,
        })
    }

    /// Check freshness before allocating a private witness.
    pub(crate) fn ensure_fresh(&self) -> Result<(), GenericCircuitBlindingSeedError> {
        if self.consumed {
            Err(GenericCircuitBlindingSeedError::AlreadyConsumed)
        } else {
            Ok(())
        }
    }

    /// Consume the seed once. Clear the wrapper and local copy after injection.
    pub(crate) fn apply_to_context<Value: IValue>(
        &mut self,
        context: &mut FinalizedContext<Value>,
        rows: usize,
    ) -> Result<(), GenericCircuitBlindingSeedError> {
        let seed = self.take_one_shot_seed()?;
        add_zk_blinding(context, *seed, rows);
        Ok(())
    }

    /// Consume the seed once for a values-only assignment. Clear the local copy
    /// after handing it to the backend.
    pub(crate) fn apply_to_values_only(
        &mut self,
        context: &mut ValuesOnlyFinalizingContext,
        rows: usize,
    ) -> Result<(), GenericCircuitBlindingSeedError> {
        let seed = self.take_one_shot_seed()?;
        add_zk_blinding_values_only(context, *seed, rows);
        Ok(())
    }

    fn take_one_shot_seed(
        &mut self,
    ) -> Result<Zeroizing<[u8; 32]>, GenericCircuitBlindingSeedError> {
        self.ensure_fresh()?;
        self.consumed = true;
        Ok(Zeroizing::new(core::mem::take(&mut self.bytes)))
    }

    #[cfg(test)]
    fn from_test_entropy(
        profile: &Tsp2ProofProfileV1,
        statement_digest: &[u8; TSP2_STATEMENT_DIGEST_BYTES],
        mut entropy: [u8; 32],
    ) -> Self {
        let bytes = derive_seed(profile, statement_digest, &entropy);
        entropy.zeroize();
        Self {
            bytes,
            consumed: false,
        }
    }

    #[cfg(test)]
    fn test_bytes(&self) -> [u8; 32] {
        self.bytes
    }
}

fn derive_seed(
    profile: &Tsp2ProofProfileV1,
    statement_digest: &[u8; TSP2_STATEMENT_DIGEST_BYTES],
    entropy: &[u8; 32],
) -> [u8; 32] {
    let mut state = start_xof(BLINDING_SEED_DOMAIN);
    state.update(&profile.fingerprint());
    state.update(statement_digest);
    state.update(entropy);
    let mut output = [0_u8; 32];
    state.finalize_xof().read(&mut output);
    output
}

fn start_xof(domain: &[u8]) -> Shake256 {
    let mut state = Shake256::default();
    absorb_len_prefixed(&mut state, domain);
    state
}

fn absorb_len_prefixed(state: &mut Shake256, bytes: &[u8]) {
    state.update(&(bytes.len() as u64).to_be_bytes());
    state.update(bytes);
}

fn finish_xof(state: Shake256) -> [u8; TSP2_STATEMENT_DIGEST_BYTES] {
    let mut output = [0_u8; TSP2_STATEMENT_DIGEST_BYTES];
    state.finalize_xof().read(&mut output);
    output
}

#[cfg(test)]
mod tests;
