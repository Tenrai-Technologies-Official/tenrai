//! SHA-512 AIR witness of the direct STARK path.

use crate::{
    hash::sha384::{SHA384_INITIAL_STATE, SHA512_ROUND_CONSTANTS},
    hash::sha384_batch::{
        SHA512_BLOCK_BYTES, SHA512_ROUNDS, Sha384BatchBlock, Sha384BatchError, Sha384BatchTrace,
        Sha384BatchWitness,
    },
};
use stwo::core::fields::m31::BaseField;

mod input;
mod trace;
pub(crate) use trace::*;

const U64_BYTES: usize = 8;
const MAX_ADD_TERMS: usize = 5;

/// The fixed one-compression trace used to qualify the direct row-AIR path.
///
/// Eighty rows carry SHA-512 rounds.
pub(crate) const SHA512_DIRECT_TRACE_ACTIVE_ROWS: usize = SHA512_ROUNDS;
pub(crate) const SHA512_DIRECT_TRACE_ROWS: usize = 128;
const SHA512_DIRECT_TRACE_PADDING_ROWS: usize =
    SHA512_DIRECT_TRACE_ROWS - SHA512_DIRECT_TRACE_ACTIVE_ROWS;

const _: () = assert!(SHA512_DIRECT_TRACE_ROWS.is_power_of_two());
const _: () = assert!(SHA512_DIRECT_TRACE_PADDING_ROWS == 48);

/// One modular `u64` addition represented in little-endian byte limbs.
///
/// Each carry is small enough for a byte range table. An AIR can constrain every lane as `carry_in
/// + sum(terms) = result + 256 * carry_out` while the final carry is discarded modulo `2^64`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct U64AdditionWitness {
    term_count: u8,
    terms: [[u8; U64_BYTES]; MAX_ADD_TERMS],
    result: [u8; U64_BYTES],
    carries: [u8; U64_BYTES],
}

impl U64AdditionWitness {
    fn new(terms: &[u64], result: u64) -> Self {
        assert!(!terms.is_empty());
        assert!(terms.len() <= MAX_ADD_TERMS);

        let mut encoded = [[0_u8; U64_BYTES]; MAX_ADD_TERMS];
        for (destination, value) in encoded.iter_mut().zip(terms) {
            *destination = value.to_le_bytes();
        }
        let mut carries = [0_u8; U64_BYTES];
        let mut carry = 0_u16;
        for (lane, carry_slot) in carries.iter_mut().enumerate() {
            let sum = carry
                + encoded[..terms.len()]
                    .iter()
                    .map(|term| u16::from(term[lane]))
                    .sum::<u16>();
            carry = sum >> 8;
            *carry_slot = u8::try_from(carry).expect("fixed SHA-512 carry fits in a byte");
        }
        Self {
            term_count: u8::try_from(terms.len()).expect("fixed addition arity fits u8"),
            terms: encoded,
            result: result.to_le_bytes(),
            carries,
        }
    }

    fn validate(&self) -> bool {
        let term_count = usize::from(self.term_count);
        if term_count == 0 || term_count > MAX_ADD_TERMS {
            return false;
        }
        if self.terms[term_count..]
            .iter()
            .any(|term| term.iter().any(|byte| *byte != 0))
        {
            return false;
        }

        let mut carry = 0_u16;
        for lane in 0..U64_BYTES {
            let sum = carry
                + self.terms[..term_count]
                    .iter()
                    .map(|term| u16::from(term[lane]))
                    .sum::<u16>();
            if self.result[lane] != (sum & 0xff) as u8 || self.carries[lane] != (sum >> 8) as u8 {
                return false;
            }
            carry = sum >> 8;
        }
        true
    }

    fn result_word(&self) -> u64 {
        u64::from_le_bytes(self.result)
    }
}

/// Private witness for one SHA-512 round.  The fields map directly to the
/// selector-free columns of the planned AIR; no caller controls their layout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha512AirRoundWitness {
    row: usize,
    call_ordinal: u16,
    compression_block: u16,
    round: u8,
    schedule_word: u64,
    round_constant: u64,
    state_before: [u64; 8],
    state_after: [u64; 8],
    schedule_small_sigma0: u64,
    schedule_small_sigma1: u64,
    schedule_addition: Option<U64AdditionWitness>,
    big_sigma0: u64,
    big_sigma1: u64,
    choice: u64,
    majority: u64,
    t1: U64AdditionWitness,
    t2: U64AdditionWitness,
    next_a: U64AdditionWitness,
    next_e: U64AdditionWitness,
}

impl Sha512AirRoundWitness {
    /// Returns the fixed absolute row position assigned by the checked SHA-384 batch plan.
    pub(crate) const fn row(&self) -> usize {
        self.row
    }

    /// Returns the fixed call ordinal selected by the canonical batch plan.
    pub(crate) const fn call_ordinal(&self) -> u16 {
        self.call_ordinal
    }

    /// Returns the compression-block position inside that fixed call.
    pub(crate) const fn compression_block(&self) -> u16 {
        self.compression_block
    }

    /// Returns the SHA-512 round number inside the compression block.
    pub(crate) const fn round(&self) -> u8 {
        self.round
    }
}

/// Fixed dimensions of one direct SHA-512 trace. The relation plan owns the call order; this layout
/// exposes the resulting fixed trace budget to the dedicated AIR builder without making a
/// witness-controlled dimension part of the proof format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Sha512AirLayout {
    pub(crate) call_count: usize,
    pub(crate) compression_block_count: usize,
    pub(crate) round_row_count: usize,
}

/// All private rows necessary for the fixed SHA-384 batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha512AirWitness {
    blocks: Vec<Sha384BatchBlock>,
    rows: Vec<Sha512AirRoundWitness>,
    final_chaining_states: Vec<[u64; 8]>,
    expected_digests: Vec<[u8; 48]>,
}

/// Byte-limb row for one compression trace. Round metadata is preprocessed
/// from its position. Construct through `Sha512AirWitness::fixed_single_compression_trace`.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub(crate) struct Sha512AirTraceRow {
    active: u8,
    schedule_word: [u8; U64_BYTES],
    state_before: [[u8; U64_BYTES]; 8],
    state_after: [[u8; U64_BYTES]; 8],
    schedule_small_sigma0: [u8; U64_BYTES],
    schedule_small_sigma1: [u8; U64_BYTES],
    schedule_addition: Sha512AirAdditionTrace,
    big_sigma0: [u8; U64_BYTES],
    big_sigma1: [u8; U64_BYTES],
    choice: [u8; U64_BYTES],
    majority: [u8; U64_BYTES],
    t1: Sha512AirAdditionTrace,
    t2: Sha512AirAdditionTrace,
    next_a: Sha512AirAdditionTrace,
    next_e: Sha512AirAdditionTrace,
}

/// Byte-limb representation of one modular addition in a direct AIR row.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
struct Sha512AirAdditionTrace {
    present: u8,
    term_count: u8,
    terms: [[u8; U64_BYTES]; MAX_ADD_TERMS],
    result: [u8; U64_BYTES],
    carries: [u8; U64_BYTES],
}

/// A deterministic, fixed-domain trace for exactly one SHA-512 compression.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha512AirTrace {
    block: [u8; SHA512_BLOCK_BYTES],
    final_chaining_state: [[u8; U64_BYTES]; 8],
    expected_digest: [u8; 48],
    rows: [Sha512AirTraceRow; SHA512_DIRECT_TRACE_ROWS],
}

/// Two-term addition columns copied from the checked trace. Active rows contain
/// exactly two terms. The padded rows are zero.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha512TwoTermAdditionColumns {
    pub(crate) term0: [[u8; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
    pub(crate) term1: [[u8; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
    pub(crate) result: [[u8; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
    pub(crate) carry: [[u8; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
}

impl Default for Sha512TwoTermAdditionColumns {
    fn default() -> Self {
        Self {
            term0: [[0; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
            term1: [[0; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
            result: [[0; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
            carry: [[0; SHA512_DIRECT_TRACE_ROWS]; U64_BYTES],
        }
    }
}

/// The three SHA-512 round additions that have exactly two terms on every active row of the fixed
/// trace.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Sha512TwoTermAdditionFamilyColumns {
    pub(crate) t2: Sha512TwoTermAdditionColumns,
    pub(crate) next_a: Sha512TwoTermAdditionColumns,
    pub(crate) next_e: Sha512TwoTermAdditionColumns,
}

/// Compatibility name for the original narrow `next_a` extraction seam.
/// New direct-AIR code should use [`Sha512TwoTermAdditionFamilyColumns`]
/// rather than treating this one relation as the entire SHA-512 round.
pub(crate) type Sha512NextAAdditionColumns = Sha512TwoTermAdditionColumns;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Sha512AirTraceError {
    Witness(Sha512AirWitnessError),
    NotSingleCompression,
    NonCanonicalSourceLayout,
    InvalidActiveSelector { row: usize, found: u8 },
    NonCanonicalPadding { row: usize },
    NonCanonicalAddition,
}

impl From<Sha512AirWitnessError> for Sha512AirTraceError {
    fn from(error: Sha512AirWitnessError) -> Self {
        Self::Witness(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TransparentSha512AirSelectors {
    active: [BaseField; SHA512_DIRECT_TRACE_ROWS],
    round: [BaseField; SHA512_DIRECT_TRACE_ROWS],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransparentSha512AirColumnId {
    ScheduleWord {
        byte: u8,
    },
    StateBefore {
        word: u8,
        byte: u8,
    },
    StateAfter {
        word: u8,
        byte: u8,
    },
    ScheduleSmallSigma0 {
        byte: u8,
    },
    ScheduleSmallSigma1 {
        byte: u8,
    },
    BigSigma0 {
        byte: u8,
    },
    BigSigma1 {
        byte: u8,
    },
    Choice {
        byte: u8,
    },
    Majority {
        byte: u8,
    },
    AdditionPresent {
        slot: TransparentSha512AirAdditionSlot,
    },
    AdditionTermCount {
        slot: TransparentSha512AirAdditionSlot,
    },
    AdditionTerm {
        slot: TransparentSha512AirAdditionSlot,
        term: u8,
        byte: u8,
    },
    AdditionResult {
        slot: TransparentSha512AirAdditionSlot,
        byte: u8,
    },
    AdditionCarry {
        slot: TransparentSha512AirAdditionSlot,
        byte: u8,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransparentSha512AirAdditionSlot {
    Schedule,
    T1,
    T2,
    NextA,
    NextE,
}

impl TransparentSha512AirAdditionSlot {
    const ALL: [Self; 5] = [Self::Schedule, Self::T1, Self::T2, Self::NextA, Self::NextE];
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TransparentSha512AirTraceColumn {
    id: TransparentSha512AirColumnId,
    values: [BaseField; SHA512_DIRECT_TRACE_ROWS],
}

///
/// The pinned direct-STWO API currently exposes no reviewed, explicit trace-masking construction
/// for this row-AIR path. Generic-circuit blinding must not be transplanted here by analogy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TransparentSha512AirSoundnessScaffold {
    selectors: TransparentSha512AirSelectors,
    trace_columns: Vec<TransparentSha512AirTraceColumn>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TransparentSha512AirScaffoldError {
    Trace(Sha512AirTraceError),
    NonCanonicalSelectors,
    NonCanonicalTraceColumns,
}

impl From<Sha512AirTraceError> for TransparentSha512AirScaffoldError {
    fn from(error: Sha512AirTraceError) -> Self {
        Self::Trace(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Sha512AirWitnessError {
    Batch(Sha384BatchError),
    BlockTraceLength,
    Metadata,
    Schedule,
    RoundTransition,
    Addition,
    BlockBoundary,
    FinalDigest,
}

impl From<Sha384BatchError> for Sha512AirWitnessError {
    fn from(error: Sha384BatchError) -> Self {
        Self::Batch(error)
    }
}

#[cfg(test)]
mod tests;
