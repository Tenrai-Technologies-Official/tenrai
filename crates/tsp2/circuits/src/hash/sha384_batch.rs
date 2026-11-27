//! The fixed layout of a SHA-384 batch. Inputs, chaining states and intermediate digests stay
//! private.

use sha2::{Digest, Sha384};

use crate::hash::sha384::{
    SHA384_DIGEST_BYTES, SHA384_INITIAL_STATE, SHA512_ROUND_CONSTANTS, domain_hash_reference,
};

pub(crate) const SHA512_BLOCK_BYTES: usize = 128;
pub(crate) const SHA512_ROUNDS: usize = 80;

/// The fixed role of one SHA-384 invocation in the two-input/two-output TSP-2
/// relation.  The locator is structural metadata only; no note coordinate,
/// digest, or witness byte becomes public through this enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) enum Sha384BatchCallKind {
    SourceOpening {
        source: u8,
    },
    SourceLineage {
        source: u8,
    },
    SourceLeaf {
        source: u8,
    },
    SourceBranch {
        source: u8,
        height: u8,
    },
    SourceOwnerAuthorization {
        source: u8,
    },
    SourceNullifier {
        source: u8,
    },
    SourceRecipientMapKey {
        source: u8,
    },
    SourceRecipientRecordDigest {
        source: u8,
    },
    SourceRecipientLeaf {
        source: u8,
    },
    SourceRecipientBranch {
        source: u8,
        height: u8,
    },
    /// The complete canonical TSP-2 resource schedule whose digest is committed into the public
    /// transfer statement.
    ResourceSchedule,
    TransferIntent,
    OutputNoteId {
        output: u8,
    },
    OutputOpening {
        output: u8,
    },
    OutputCapsule {
        output: u8,
    },
    OutputRecipientMapKey {
        output: u8,
    },
    OutputRecipientRecordDigest {
        output: u8,
    },
    OutputRecipientLeaf {
        output: u8,
    },
    OutputRecipientBranch {
        output: u8,
        height: u8,
    },
    AnchorNoteTreeState,
    AnchorPrivateNoteLogState,
    AnchorRecipientRecordLogState,
    AnchorRecipientRegistryBundle,
    AnchorExtensionRoot,
    PublicStatement,
}

impl Sha384BatchCallKind {
    /// A stable private-trace selector.
    pub(crate) const fn selector(self) -> u16 {
        match self {
            Self::SourceOpening { source } => 0x0100 | source as u16,
            Self::SourceLineage { source } => 0x0110 | source as u16,
            Self::SourceLeaf { source } => 0x0120 | source as u16,
            Self::SourceBranch { source, height } => {
                0x1000 | ((source as u16) << 8) | height as u16
            }
            Self::SourceOwnerAuthorization { source } => 0x0200 | source as u16,
            Self::SourceNullifier { source } => 0x0210 | source as u16,
            Self::SourceRecipientMapKey { source } => 0x6000 | source as u16,
            Self::SourceRecipientRecordDigest { source } => 0x6010 | source as u16,
            Self::SourceRecipientLeaf { source } => 0x6020 | source as u16,
            Self::SourceRecipientBranch { source, height } => {
                0x7000 | ((source as u16) << 8) | height as u16
            }
            Self::ResourceSchedule => 0x0501,
            Self::TransferIntent => 0x0300,
            Self::OutputNoteId { output } => 0x0400 | output as u16,
            Self::OutputOpening { output } => 0x0410 | output as u16,
            Self::OutputCapsule { output } => 0x0420 | output as u16,
            Self::OutputRecipientMapKey { output } => 0x8000 | output as u16,
            Self::OutputRecipientRecordDigest { output } => 0x8010 | output as u16,
            Self::OutputRecipientLeaf { output } => 0x8020 | output as u16,
            Self::OutputRecipientBranch { output, height } => {
                0x9000 | ((output as u16) << 8) | height as u16
            }
            Self::AnchorNoteTreeState => 0xa000,
            Self::AnchorPrivateNoteLogState => 0xa001,
            Self::AnchorRecipientRecordLogState => 0xa002,
            Self::AnchorRecipientRegistryBundle => 0xa003,
            Self::AnchorExtensionRoot => 0xa004,
            Self::PublicStatement => 0x0500,
        }
    }
}

/// One immutable call slot in a fixed SHA-384 batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchCall {
    pub(crate) ordinal: u16,
    pub(crate) kind: Sha384BatchCallKind,
    pub(crate) domain: &'static [u8],
    pub(crate) part_lengths: Vec<usize>,
    pub(crate) preimage_bytes: usize,
    pub(crate) compression_blocks: u16,
    pub(crate) first_round_row: usize,
}

/// A single fixed SHA-512 compression round location.
///
/// A dedicated AIR must constrain the round witness at this location against
/// its block, chaining state, and the matching [`Sha384BatchCall`].  It must
/// not accept a caller-selected call or block number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchRoundRow {
    pub(crate) row: usize,
    pub(crate) call_ordinal: u16,
    pub(crate) compression_block: u16,
    pub(crate) round: u8,
}

/// The deterministic schedule for all SHA-384 calls in one relation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchPlan {
    calls: Vec<Sha384BatchCall>,
    round_rows: Vec<Sha384BatchRoundRow>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchBlock {
    pub(crate) call_ordinal: u16,
    pub(crate) compression_block: u16,
    pub(crate) bytes: [u8; SHA512_BLOCK_BYTES],
}

/// The private witness for one SHA-512 compression round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchRoundWitness {
    pub(crate) row: usize,
    pub(crate) call_ordinal: u16,
    pub(crate) compression_block: u16,
    pub(crate) round: u8,
    pub(crate) schedule_word: u64,
    pub(crate) state_before: [u64; 8],
    pub(crate) state_after: [u64; 8],
}

/// A deterministic private trace for all SHA-512 rounds in a fixed SHA-384
/// batch.  It has no proof semantics by itself; its purpose is to make the
/// AIR boundary explicit and testable before the prover consumes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchTrace {
    rounds: Vec<Sha384BatchRoundWitness>,
    final_chaining_states: Vec<[u64; 8]>,
}

/// The private host-side inputs for one fixed batch call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchCallWitness {
    pub(crate) ordinal: u16,
    pub(crate) parts: Vec<Vec<u8>>,
    pub(crate) digest: [u8; SHA384_DIGEST_BYTES],
}

/// A checked private witness for a complete fixed SHA-384 batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sha384BatchWitness {
    plan: Sha384BatchPlan,
    calls: Vec<Sha384BatchCallWitness>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Sha384BatchError {
    EmptyPlan,
    NonCanonicalOrdinal {
        expected: u16,
        found: u16,
    },
    DuplicateSelector {
        selector: u16,
    },
    CallOffsetMismatch {
        ordinal: u16,
    },
    BlockCountMismatch {
        ordinal: u16,
    },
    RowLayoutMismatch,
    CallCountMismatch {
        expected: usize,
        found: usize,
    },
    WitnessOrdinalMismatch {
        expected: u16,
        found: u16,
    },
    PartCountMismatch {
        ordinal: u16,
        expected: usize,
        found: usize,
    },
    PartLengthMismatch {
        ordinal: u16,
        part: usize,
        expected: usize,
        found: usize,
    },
    DigestMismatch {
        ordinal: u16,
    },
    BlockLayoutMismatch,
}

impl std::fmt::Display for Sha384BatchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyPlan => formatter.write_str("SHA-384 batch plan has no calls"),
            Self::NonCanonicalOrdinal { expected, found } => write!(
                formatter,
                "SHA-384 batch call ordinal is {found}, expected {expected}"
            ),
            Self::DuplicateSelector { selector } => {
                write!(
                    formatter,
                    "SHA-384 batch selector {selector:#06x} is duplicated"
                )
            }
            Self::CallOffsetMismatch { ordinal } => write!(
                formatter,
                "SHA-384 batch call {ordinal} has a non-contiguous round offset"
            ),
            Self::BlockCountMismatch { ordinal } => write!(
                formatter,
                "SHA-384 batch call {ordinal} has an invalid compression-block count"
            ),
            Self::RowLayoutMismatch => formatter.write_str("SHA-384 batch round layout is invalid"),
            Self::CallCountMismatch { expected, found } => write!(
                formatter,
                "SHA-384 batch has {found} call witnesses, expected {expected}"
            ),
            Self::WitnessOrdinalMismatch { expected, found } => write!(
                formatter,
                "SHA-384 batch witness ordinal is {found}, expected {expected}"
            ),
            Self::PartCountMismatch {
                ordinal,
                expected,
                found,
            } => write!(
                formatter,
                "SHA-384 batch call {ordinal} has {found} parts, expected {expected}"
            ),
            Self::PartLengthMismatch {
                ordinal,
                part,
                expected,
                found,
            } => write!(
                formatter,
                "SHA-384 batch call {ordinal} part {part} has {found} bytes, expected {expected}"
            ),
            Self::DigestMismatch { ordinal } => {
                write!(
                    formatter,
                    "SHA-384 batch call {ordinal} has a mismatched digest"
                )
            }
            Self::BlockLayoutMismatch => {
                formatter.write_str("SHA-384 batch block layout is invalid")
            }
        }
    }
}

impl std::error::Error for Sha384BatchError {}

impl Sha384BatchPlan {
    /// Builds and validates a fixed plan. Call descriptors must already be in canonical relation
    /// order; there is no sorting fallback.
    pub(crate) fn new(
        descriptors: impl IntoIterator<Item = (Sha384BatchCallKind, &'static [u8], Vec<usize>)>,
    ) -> Result<Self, Sha384BatchError> {
        let mut calls = Vec::new();
        let mut first_round_row = 0;
        for (ordinal, (kind, domain, part_lengths)) in descriptors.into_iter().enumerate() {
            let ordinal = u16::try_from(ordinal).expect("fixed relation call count fits u16");
            let preimage_bytes = domain_hash_preimage_bytes(domain.len(), &part_lengths);
            let compression_blocks = sha512_compression_blocks(preimage_bytes);
            calls.push(Sha384BatchCall {
                ordinal,
                kind,
                domain,
                part_lengths,
                preimage_bytes,
                compression_blocks,
                first_round_row,
            });
            first_round_row += usize::from(compression_blocks) * SHA512_ROUNDS;
        }
        if calls.is_empty() {
            return Err(Sha384BatchError::EmptyPlan);
        }

        let mut round_rows = Vec::with_capacity(first_round_row);
        for call in &calls {
            for compression_block in 0..call.compression_blocks {
                for round in 0..SHA512_ROUNDS {
                    round_rows.push(Sha384BatchRoundRow {
                        row: call.first_round_row
                            + usize::from(compression_block) * SHA512_ROUNDS
                            + round,
                        call_ordinal: call.ordinal,
                        compression_block,
                        round: u8::try_from(round).expect("SHA-512 round fits u8"),
                    });
                }
            }
        }
        let plan = Self { calls, round_rows };
        plan.validate()?;
        Ok(plan)
    }

    pub(crate) fn calls(&self) -> &[Sha384BatchCall] {
        &self.calls
    }

    pub(crate) fn round_rows(&self) -> &[Sha384BatchRoundRow] {
        &self.round_rows
    }

    pub(crate) fn round_count(&self) -> usize {
        self.round_rows.len()
    }

    pub(crate) fn compression_block_count(&self) -> usize {
        self.calls
            .iter()
            .map(|call| usize::from(call.compression_blocks))
            .sum()
    }

    pub(crate) fn validate(&self) -> Result<(), Sha384BatchError> {
        if self.calls.is_empty() {
            return Err(Sha384BatchError::EmptyPlan);
        }
        let mut expected_offset = 0;
        let mut selectors = std::collections::BTreeSet::new();
        for (index, call) in self.calls.iter().enumerate() {
            let expected = u16::try_from(index).expect("fixed relation call count fits u16");
            if call.ordinal != expected {
                return Err(Sha384BatchError::NonCanonicalOrdinal {
                    expected,
                    found: call.ordinal,
                });
            }
            if !selectors.insert(call.kind.selector()) {
                return Err(Sha384BatchError::DuplicateSelector {
                    selector: call.kind.selector(),
                });
            }
            if call.first_round_row != expected_offset {
                return Err(Sha384BatchError::CallOffsetMismatch {
                    ordinal: call.ordinal,
                });
            }
            if call.preimage_bytes
                != domain_hash_preimage_bytes(call.domain.len(), &call.part_lengths)
                || call.compression_blocks != sha512_compression_blocks(call.preimage_bytes)
            {
                return Err(Sha384BatchError::BlockCountMismatch {
                    ordinal: call.ordinal,
                });
            }
            expected_offset += usize::from(call.compression_blocks) * SHA512_ROUNDS;
        }
        if self.round_rows.len() != expected_offset {
            return Err(Sha384BatchError::RowLayoutMismatch);
        }
        for (expected_row, row) in self.round_rows.iter().enumerate() {
            let call = self
                .calls
                .get(usize::from(row.call_ordinal))
                .ok_or(Sha384BatchError::RowLayoutMismatch)?;
            if row.row != expected_row
                || row.compression_block >= call.compression_blocks
                || usize::from(row.round) >= SHA512_ROUNDS
                || row.row
                    != call.first_round_row
                        + usize::from(row.compression_block) * SHA512_ROUNDS
                        + usize::from(row.round)
            {
                return Err(Sha384BatchError::RowLayoutMismatch);
            }
        }
        Ok(())
    }
}

impl Sha384BatchWitness {
    /// Builds a checked private witness in the plan's call order.
    pub(crate) fn from_parts(
        plan: Sha384BatchPlan,
        call_parts: Vec<Vec<Vec<u8>>>,
    ) -> Result<Self, Sha384BatchError> {
        plan.validate()?;
        if call_parts.len() != plan.calls.len() {
            return Err(Sha384BatchError::CallCountMismatch {
                expected: plan.calls.len(),
                found: call_parts.len(),
            });
        }
        let mut calls = Vec::with_capacity(plan.calls.len());
        for (descriptor, parts) in plan.calls.iter().zip(call_parts) {
            validate_part_lengths(descriptor, &parts)?;
            let slices = parts.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let digest = domain_hash_reference(descriptor.domain, &slices);
            calls.push(Sha384BatchCallWitness {
                ordinal: descriptor.ordinal,
                parts,
                digest,
            });
        }
        let witness = Self { plan, calls };
        witness.validate()?;
        Ok(witness)
    }

    pub(crate) fn plan(&self) -> &Sha384BatchPlan {
        &self.plan
    }

    pub(crate) fn calls(&self) -> &[Sha384BatchCallWitness] {
        &self.calls
    }

    /// Produces the private padded blocks that a dedicated SHA-512 AIR must consume. The blocks are
    /// not an externally serializable proof representation.
    pub(crate) fn private_blocks(&self) -> Result<Vec<Sha384BatchBlock>, Sha384BatchError> {
        self.validate()?;
        let mut blocks = Vec::with_capacity(self.plan.compression_block_count());
        for (descriptor, witness) in self.plan.calls.iter().zip(&self.calls) {
            let preimage = domain_hash_preimage(descriptor.domain, &witness.parts);
            if preimage.len() != descriptor.preimage_bytes {
                return Err(Sha384BatchError::BlockLayoutMismatch);
            }
            let padded = sha512_padded_message(&preimage);
            if padded.len() != usize::from(descriptor.compression_blocks) * SHA512_BLOCK_BYTES {
                return Err(Sha384BatchError::BlockLayoutMismatch);
            }
            for (compression_block, bytes) in padded.chunks_exact(SHA512_BLOCK_BYTES).enumerate() {
                blocks.push(Sha384BatchBlock {
                    call_ordinal: descriptor.ordinal,
                    compression_block: u16::try_from(compression_block)
                        .expect("fixed SHA-512 block count fits u16"),
                    bytes: bytes
                        .try_into()
                        .expect("SHA-512 padded block has exact width"),
                });
            }
        }
        validate_private_blocks(&self.plan, &blocks)?;
        Ok(blocks)
    }

    /// Reconstructs the SHA-512 witness trace for this fixed batch. This checks every schedule
    /// word, round state and final SHA-384 digest against the canonical host primitive.
    pub(crate) fn private_trace(&self) -> Result<Sha384BatchTrace, Sha384BatchError> {
        self.validate()?;
        let blocks = self.private_blocks()?;
        let mut block_cursor = 0;
        let mut rounds = Vec::with_capacity(self.plan.round_count());
        let mut final_chaining_states = Vec::with_capacity(self.calls.len());

        for (descriptor, witness) in self.plan.calls.iter().zip(&self.calls) {
            let mut chaining = SHA384_INITIAL_STATE;
            for compression_block in 0..descriptor.compression_blocks {
                let block = blocks
                    .get(block_cursor)
                    .ok_or(Sha384BatchError::BlockLayoutMismatch)?;
                if block.call_ordinal != descriptor.ordinal
                    || block.compression_block != compression_block
                {
                    return Err(Sha384BatchError::BlockLayoutMismatch);
                }
                let schedule = sha512_schedule(&block.bytes);
                let working_start = chaining;
                let mut working = working_start;
                for round in 0..SHA512_ROUNDS {
                    let row = descriptor.first_round_row
                        + usize::from(compression_block) * SHA512_ROUNDS
                        + round;
                    let state_before = working;
                    working = sha512_round(working, schedule[round], SHA512_ROUND_CONSTANTS[round]);
                    rounds.push(Sha384BatchRoundWitness {
                        row,
                        call_ordinal: descriptor.ordinal,
                        compression_block,
                        round: u8::try_from(round).expect("SHA-512 round fits u8"),
                        schedule_word: schedule[round],
                        state_before,
                        state_after: working,
                    });
                }
                chaining =
                    std::array::from_fn(|index| working_start[index].wrapping_add(working[index]));
                block_cursor += 1;
            }
            if sha384_digest_from_chaining(chaining) != witness.digest {
                return Err(Sha384BatchError::DigestMismatch {
                    ordinal: descriptor.ordinal,
                });
            }
            final_chaining_states.push(chaining);
        }
        if block_cursor != blocks.len() || rounds.len() != self.plan.round_count() {
            return Err(Sha384BatchError::BlockLayoutMismatch);
        }
        for (expected, actual) in self.plan.round_rows.iter().zip(&rounds) {
            if expected.row != actual.row
                || expected.call_ordinal != actual.call_ordinal
                || expected.compression_block != actual.compression_block
                || expected.round != actual.round
            {
                return Err(Sha384BatchError::RowLayoutMismatch);
            }
        }
        Ok(Sha384BatchTrace {
            rounds,
            final_chaining_states,
        })
    }

    pub(crate) fn validate(&self) -> Result<(), Sha384BatchError> {
        self.plan.validate()?;
        if self.calls.len() != self.plan.calls.len() {
            return Err(Sha384BatchError::CallCountMismatch {
                expected: self.plan.calls.len(),
                found: self.calls.len(),
            });
        }
        for (descriptor, witness) in self.plan.calls.iter().zip(&self.calls) {
            if witness.ordinal != descriptor.ordinal {
                return Err(Sha384BatchError::WitnessOrdinalMismatch {
                    expected: descriptor.ordinal,
                    found: witness.ordinal,
                });
            }
            validate_part_lengths(descriptor, &witness.parts)?;
            let slices = witness.parts.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let expected = domain_hash_reference(descriptor.domain, &slices);
            if witness.digest != expected {
                return Err(Sha384BatchError::DigestMismatch {
                    ordinal: descriptor.ordinal,
                });
            }
            let encoded = domain_hash_preimage(descriptor.domain, &witness.parts);
            let direct: [u8; SHA384_DIGEST_BYTES] = Sha384::digest(&encoded).into();
            if direct != expected {
                return Err(Sha384BatchError::DigestMismatch {
                    ordinal: descriptor.ordinal,
                });
            }
        }
        Ok(())
    }
}

impl Sha384BatchTrace {
    pub(crate) fn rounds(&self) -> &[Sha384BatchRoundWitness] {
        &self.rounds
    }

    pub(crate) fn final_chaining_states(&self) -> &[[u64; 8]] {
        &self.final_chaining_states
    }
}

fn validate_part_lengths(
    descriptor: &Sha384BatchCall,
    parts: &[Vec<u8>],
) -> Result<(), Sha384BatchError> {
    if parts.len() != descriptor.part_lengths.len() {
        return Err(Sha384BatchError::PartCountMismatch {
            ordinal: descriptor.ordinal,
            expected: descriptor.part_lengths.len(),
            found: parts.len(),
        });
    }
    for (part, (bytes, expected)) in parts.iter().zip(&descriptor.part_lengths).enumerate() {
        if bytes.len() != *expected {
            return Err(Sha384BatchError::PartLengthMismatch {
                ordinal: descriptor.ordinal,
                part,
                expected: *expected,
                found: bytes.len(),
            });
        }
    }
    Ok(())
}

fn validate_private_blocks(
    plan: &Sha384BatchPlan,
    blocks: &[Sha384BatchBlock],
) -> Result<(), Sha384BatchError> {
    if blocks.len() != plan.compression_block_count() {
        return Err(Sha384BatchError::BlockLayoutMismatch);
    }
    let mut index = 0;
    for call in plan.calls() {
        for compression_block in 0..call.compression_blocks {
            let block = blocks
                .get(index)
                .ok_or(Sha384BatchError::BlockLayoutMismatch)?;
            if block.call_ordinal != call.ordinal || block.compression_block != compression_block {
                return Err(Sha384BatchError::BlockLayoutMismatch);
            }
            index += 1;
        }
    }
    Ok(())
}

/// Byte count of `domain_hash_preimage(domain, parts)`.
pub(crate) fn domain_hash_preimage_bytes(domain_bytes: usize, part_lengths: &[usize]) -> usize {
    2 + domain_bytes + 8 + part_lengths.iter().map(|length| 8 + length).sum::<usize>()
}

/// Number of SHA-512 compression blocks used by one SHA-384 message.
pub(crate) fn sha512_compression_blocks(message_bytes: usize) -> u16 {
    u16::try_from(sha512_padded_length(message_bytes) / SHA512_BLOCK_BYTES)
        .expect("fixed SHA-512 message length fits u16 blocks")
}

fn sha512_padded_length(message_bytes: usize) -> usize {
    let zero_bytes = (112 + SHA512_BLOCK_BYTES - ((message_bytes + 1) % SHA512_BLOCK_BYTES))
        % SHA512_BLOCK_BYTES;
    message_bytes + 1 + zero_bytes + 16
}

/// Reconstructs the domain-separated SHA-384 preimage used by the primitive. It is
/// differential-checked against `domain_hash_reference` in [`Sha384BatchWitness::validate`].
fn domain_hash_preimage(domain: &[u8], parts: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(domain_hash_preimage_bytes(
        domain.len(),
        &parts.iter().map(Vec::len).collect::<Vec<_>>(),
    ));
    bytes.extend_from_slice(
        &u16::try_from(domain.len())
            .expect("fixed SHA-384 domain fits u16")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(
        &u64::try_from(parts.len())
            .expect("fixed SHA-384 part count fits u64")
            .to_be_bytes(),
    );
    for part in parts {
        bytes.extend_from_slice(
            &u64::try_from(part.len())
                .expect("fixed SHA-384 part length fits u64")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(part);
    }
    bytes
}

fn sha512_padded_message(message: &[u8]) -> Vec<u8> {
    let bit_length = u128::try_from(message.len())
        .expect("fixed SHA-512 message length fits u128")
        .checked_mul(8)
        .expect("fixed SHA-512 bit length fits u128");
    let mut bytes = Vec::with_capacity(sha512_padded_length(message.len()));
    bytes.extend_from_slice(message);
    bytes.push(0x80);
    bytes.resize(
        bytes.len() + (sha512_padded_length(message.len()) - bytes.len() - 16),
        0,
    );
    bytes.extend_from_slice(&bit_length.to_be_bytes());
    debug_assert_eq!(bytes.len() % SHA512_BLOCK_BYTES, 0);
    bytes
}

fn sha512_schedule(block: &[u8; SHA512_BLOCK_BYTES]) -> [u64; SHA512_ROUNDS] {
    let mut schedule = [0_u64; SHA512_ROUNDS];
    for (index, word) in block.chunks_exact(8).enumerate() {
        schedule[index] = u64::from_be_bytes(
            word.try_into()
                .expect("SHA-512 block contains exactly sixteen words"),
        );
    }
    for index in 16..SHA512_ROUNDS {
        schedule[index] = sha512_small_sigma1(schedule[index - 2])
            .wrapping_add(schedule[index - 7])
            .wrapping_add(sha512_small_sigma0(schedule[index - 15]))
            .wrapping_add(schedule[index - 16]);
    }
    schedule
}

fn sha512_round(state: [u64; 8], schedule_word: u64, round_constant: u64) -> [u64; 8] {
    let [a, b, c, d, e, f, g, h] = state;
    let temporary_one = h
        .wrapping_add(sha512_big_sigma1(e))
        .wrapping_add((e & f) ^ ((!e) & g))
        .wrapping_add(round_constant)
        .wrapping_add(schedule_word);
    let temporary_two = sha512_big_sigma0(a).wrapping_add((a & b) ^ (a & c) ^ (b & c));
    [
        temporary_one.wrapping_add(temporary_two),
        a,
        b,
        c,
        d.wrapping_add(temporary_one),
        e,
        f,
        g,
    ]
}

fn sha512_small_sigma0(word: u64) -> u64 {
    word.rotate_right(1) ^ word.rotate_right(8) ^ (word >> 7)
}

fn sha512_small_sigma1(word: u64) -> u64 {
    word.rotate_right(19) ^ word.rotate_right(61) ^ (word >> 6)
}

fn sha512_big_sigma0(word: u64) -> u64 {
    word.rotate_right(28) ^ word.rotate_right(34) ^ word.rotate_right(39)
}

fn sha512_big_sigma1(word: u64) -> u64 {
    word.rotate_right(14) ^ word.rotate_right(18) ^ word.rotate_right(41)
}

fn sha384_digest_from_chaining(chaining: [u64; 8]) -> [u8; SHA384_DIGEST_BYTES] {
    let mut digest = [0_u8; SHA384_DIGEST_BYTES];
    for (index, word) in chaining.into_iter().take(6).enumerate() {
        let start = index * 8;
        digest[start..start + 8].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[cfg(test)]
mod tests;
