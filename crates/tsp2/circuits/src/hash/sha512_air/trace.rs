use super::*;

pub(super) fn push_trace_byte_column(
    destination: &mut Vec<TransparentSha512AirTraceColumn>,
    id: TransparentSha512AirColumnId,
    rows: &[Sha512AirTraceRow; SHA512_DIRECT_TRACE_ROWS],
    value: impl Fn(&Sha512AirTraceRow) -> u8,
) {
    destination.push(TransparentSha512AirTraceColumn {
        id,
        values: std::array::from_fn(|row| {
            BaseField::from_u32_unchecked(u32::from(value(&rows[row])))
        }),
    });
}

/// The complete full-relation trace boundary uses this list for every active batch round rather
/// than inventing a parallel layout.
pub(crate) fn transparent_sha512_air_trace_column_ids() -> Vec<TransparentSha512AirColumnId> {
    let mut ids = Vec::with_capacity(TransparentSha512AirSoundnessScaffold::TRACE_COLUMN_COUNT);
    for byte in 0..U64_BYTES {
        ids.push(TransparentSha512AirColumnId::ScheduleWord {
            byte: byte_index(byte),
        });
    }
    for word in 0..8 {
        for byte in 0..U64_BYTES {
            ids.push(TransparentSha512AirColumnId::StateBefore {
                word: byte_index(word),
                byte: byte_index(byte),
            });
        }
    }
    for word in 0..8 {
        for byte in 0..U64_BYTES {
            ids.push(TransparentSha512AirColumnId::StateAfter {
                word: byte_index(word),
                byte: byte_index(byte),
            });
        }
    }
    for byte in 0..U64_BYTES {
        ids.push(TransparentSha512AirColumnId::ScheduleSmallSigma0 {
            byte: byte_index(byte),
        });
        ids.push(TransparentSha512AirColumnId::ScheduleSmallSigma1 {
            byte: byte_index(byte),
        });
    }
    for slot in TransparentSha512AirAdditionSlot::ALL {
        ids.push(TransparentSha512AirColumnId::AdditionPresent { slot });
        ids.push(TransparentSha512AirColumnId::AdditionTermCount { slot });
        for term in 0..MAX_ADD_TERMS {
            for byte in 0..U64_BYTES {
                ids.push(TransparentSha512AirColumnId::AdditionTerm {
                    slot,
                    term: byte_index(term),
                    byte: byte_index(byte),
                });
            }
        }
        for byte in 0..U64_BYTES {
            ids.push(TransparentSha512AirColumnId::AdditionResult {
                slot,
                byte: byte_index(byte),
            });
            ids.push(TransparentSha512AirColumnId::AdditionCarry {
                slot,
                byte: byte_index(byte),
            });
        }
    }
    for byte in 0..U64_BYTES {
        ids.push(TransparentSha512AirColumnId::BigSigma0 {
            byte: byte_index(byte),
        });
        ids.push(TransparentSha512AirColumnId::BigSigma1 {
            byte: byte_index(byte),
        });
        ids.push(TransparentSha512AirColumnId::Choice {
            byte: byte_index(byte),
        });
        ids.push(TransparentSha512AirColumnId::Majority {
            byte: byte_index(byte),
        });
    }
    debug_assert_eq!(
        ids.len(),
        TransparentSha512AirSoundnessScaffold::TRACE_COLUMN_COUNT
    );
    ids
}

pub(super) fn byte_index(index: usize) -> u8 {
    u8::try_from(index).expect("fixed SHA-512 trace index fits u8")
}

impl Sha512AirTraceRow {
    pub(super) fn from_witness(witness: &Sha512AirRoundWitness) -> Self {
        Self {
            active: 1,
            schedule_word: witness.schedule_word.to_le_bytes(),
            state_before: words_to_trace_bytes(witness.state_before),
            state_after: words_to_trace_bytes(witness.state_after),
            schedule_small_sigma0: witness.schedule_small_sigma0.to_le_bytes(),
            schedule_small_sigma1: witness.schedule_small_sigma1.to_le_bytes(),
            schedule_addition: Sha512AirAdditionTrace::from_witness(
                witness.schedule_addition.as_ref(),
            ),
            big_sigma0: witness.big_sigma0.to_le_bytes(),
            big_sigma1: witness.big_sigma1.to_le_bytes(),
            choice: witness.choice.to_le_bytes(),
            majority: witness.majority.to_le_bytes(),
            t1: Sha512AirAdditionTrace::from_witness(Some(&witness.t1)),
            t2: Sha512AirAdditionTrace::from_witness(Some(&witness.t2)),
            next_a: Sha512AirAdditionTrace::from_witness(Some(&witness.next_a)),
            next_e: Sha512AirAdditionTrace::from_witness(Some(&witness.next_e)),
        }
    }

    pub(super) fn to_witness(
        &self,
        row: usize,
    ) -> Result<Sha512AirRoundWitness, Sha512AirTraceError> {
        Ok(Sha512AirRoundWitness {
            row,
            call_ordinal: 0,
            compression_block: 0,
            round: u8::try_from(row).expect("fixed SHA-512 round fits u8"),
            schedule_word: u64::from_le_bytes(self.schedule_word),
            round_constant: SHA512_ROUND_CONSTANTS[row],
            state_before: trace_bytes_to_words(self.state_before),
            state_after: trace_bytes_to_words(self.state_after),
            schedule_small_sigma0: u64::from_le_bytes(self.schedule_small_sigma0),
            schedule_small_sigma1: u64::from_le_bytes(self.schedule_small_sigma1),
            schedule_addition: self.schedule_addition.to_witness()?,
            big_sigma0: u64::from_le_bytes(self.big_sigma0),
            big_sigma1: u64::from_le_bytes(self.big_sigma1),
            choice: u64::from_le_bytes(self.choice),
            majority: u64::from_le_bytes(self.majority),
            t1: self
                .t1
                .to_witness()?
                .ok_or(Sha512AirTraceError::NonCanonicalAddition)?,
            t2: self
                .t2
                .to_witness()?
                .ok_or(Sha512AirTraceError::NonCanonicalAddition)?,
            next_a: self
                .next_a
                .to_witness()?
                .ok_or(Sha512AirTraceError::NonCanonicalAddition)?,
            next_e: self
                .next_e
                .to_witness()?
                .ok_or(Sha512AirTraceError::NonCanonicalAddition)?,
        })
    }
}

impl Sha512AirAdditionTrace {
    pub(super) fn from_witness(witness: Option<&U64AdditionWitness>) -> Self {
        let Some(witness) = witness else {
            return Self::default();
        };
        Self {
            present: 1,
            term_count: witness.term_count,
            terms: witness.terms,
            result: witness.result,
            carries: witness.carries,
        }
    }

    pub(super) fn to_witness(&self) -> Result<Option<U64AdditionWitness>, Sha512AirTraceError> {
        match self.present {
            0 => {
                if *self != Self::default() {
                    return Err(Sha512AirTraceError::NonCanonicalAddition);
                }
                Ok(None)
            }
            1 => {
                let term_count = usize::from(self.term_count);
                if term_count == 0
                    || term_count > MAX_ADD_TERMS
                    || self.terms[term_count..]
                        .iter()
                        .any(|term| term.iter().any(|byte| *byte != 0))
                {
                    return Err(Sha512AirTraceError::NonCanonicalAddition);
                }
                let witness = U64AdditionWitness {
                    term_count: self.term_count,
                    terms: self.terms,
                    result: self.result,
                    carries: self.carries,
                };
                if !witness.validate() {
                    return Err(Sha512AirTraceError::NonCanonicalAddition);
                }
                Ok(Some(witness))
            }
            _ => Err(Sha512AirTraceError::NonCanonicalAddition),
        }
    }
}

pub(super) fn words_to_trace_bytes(words: [u64; 8]) -> [[u8; U64_BYTES]; 8] {
    std::array::from_fn(|index| words[index].to_le_bytes())
}

pub(super) fn trace_bytes_to_words(bytes: [[u8; U64_BYTES]; 8]) -> [u64; 8] {
    std::array::from_fn(|index| u64::from_le_bytes(bytes[index]))
}

pub(super) fn build_rows(
    blocks: &[Sha384BatchBlock],
    trace: &Sha384BatchTrace,
) -> Result<Vec<Sha512AirRoundWitness>, Sha512AirWitnessError> {
    if trace.rounds().len() != blocks.len() * SHA512_ROUNDS {
        return Err(Sha512AirWitnessError::BlockTraceLength);
    }
    let mut rows = Vec::with_capacity(trace.rounds().len());
    for (block_index, block) in blocks.iter().enumerate() {
        let range = block_index * SHA512_ROUNDS..(block_index + 1) * SHA512_ROUNDS;
        let trace_rows = &trace.rounds()[range];
        let mut schedule = [0_u64; SHA512_ROUNDS];
        for (round, trace_row) in trace_rows.iter().enumerate() {
            let (schedule_small_sigma0, schedule_small_sigma1, schedule_addition) = if round < 16 {
                (0, 0, None)
            } else {
                let sigma0 = small_sigma0(schedule[round - 15]);
                let sigma1 = small_sigma1(schedule[round - 2]);
                (
                    sigma0,
                    sigma1,
                    Some(U64AdditionWitness::new(
                        &[sigma1, schedule[round - 7], sigma0, schedule[round - 16]],
                        trace_row.schedule_word,
                    )),
                )
            };
            schedule[round] = trace_row.schedule_word;
            let [a, b, c, d, e, f, g, h] = trace_row.state_before;
            let big_sigma0 = big_sigma0(a);
            let big_sigma1 = big_sigma1(e);
            let choice = (e & f) ^ ((!e) & g);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t1_value = h
                .wrapping_add(big_sigma1)
                .wrapping_add(choice)
                .wrapping_add(SHA512_ROUND_CONSTANTS[round])
                .wrapping_add(trace_row.schedule_word);
            let t2_value = big_sigma0.wrapping_add(majority);
            rows.push(Sha512AirRoundWitness {
                row: trace_row.row,
                call_ordinal: block.call_ordinal,
                compression_block: block.compression_block,
                round: trace_row.round,
                schedule_word: trace_row.schedule_word,
                round_constant: SHA512_ROUND_CONSTANTS[round],
                state_before: trace_row.state_before,
                state_after: trace_row.state_after,
                schedule_small_sigma0,
                schedule_small_sigma1,
                schedule_addition,
                big_sigma0,
                big_sigma1,
                choice,
                majority,
                t1: U64AdditionWitness::new(
                    &[
                        h,
                        big_sigma1,
                        choice,
                        SHA512_ROUND_CONSTANTS[round],
                        trace_row.schedule_word,
                    ],
                    t1_value,
                ),
                t2: U64AdditionWitness::new(&[big_sigma0, majority], t2_value),
                next_a: U64AdditionWitness::new(&[t1_value, t2_value], trace_row.state_after[0]),
                next_e: U64AdditionWitness::new(&[d, t1_value], trace_row.state_after[4]),
            });
        }
    }
    Ok(rows)
}

pub(super) fn validate_round(row: &Sha512AirRoundWitness) -> Result<(), Sha512AirWitnessError> {
    let [a, b, c, d, e, f, g, h] = row.state_before;
    let expected_big_sigma0 = big_sigma0(a);
    let expected_big_sigma1 = big_sigma1(e);
    let expected_choice = (e & f) ^ ((!e) & g);
    let expected_majority = (a & b) ^ (a & c) ^ (b & c);
    if row.big_sigma0 != expected_big_sigma0
        || row.big_sigma1 != expected_big_sigma1
        || row.choice != expected_choice
        || row.majority != expected_majority
        || !row.t1.validate()
        || !row.t2.validate()
        || !row.next_a.validate()
        || !row.next_e.validate()
    {
        return Err(Sha512AirWitnessError::Addition);
    }
    let t1 = row.t1.result_word();
    let t2 = row.t2.result_word();
    if row.t1
        != U64AdditionWitness::new(
            &[
                h,
                row.big_sigma1,
                row.choice,
                row.round_constant,
                row.schedule_word,
            ],
            t1,
        )
        || row.t2 != U64AdditionWitness::new(&[row.big_sigma0, row.majority], t2)
    {
        return Err(Sha512AirWitnessError::Addition);
    }
    let expected_after = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    if row.next_a.result_word() != expected_after[0]
        || row.next_e.result_word() != expected_after[4]
        || row.state_after != expected_after
    {
        return Err(Sha512AirWitnessError::RoundTransition);
    }
    Ok(())
}

pub(super) fn small_sigma0(value: u64) -> u64 {
    value.rotate_right(1) ^ value.rotate_right(8) ^ (value >> 7)
}

pub(super) fn small_sigma1(value: u64) -> u64 {
    value.rotate_right(19) ^ value.rotate_right(61) ^ (value >> 6)
}

pub(super) fn big_sigma0(value: u64) -> u64 {
    value.rotate_right(28) ^ value.rotate_right(34) ^ value.rotate_right(39)
}

pub(super) fn big_sigma1(value: u64) -> u64 {
    value.rotate_right(14) ^ value.rotate_right(18) ^ value.rotate_right(41)
}

pub(super) fn sha384_digest(chaining: [u64; 8]) -> [u8; 48] {
    let mut digest = [0_u8; 48];
    for (index, word) in chaining[..6].iter().enumerate() {
        digest[index * U64_BYTES..(index + 1) * U64_BYTES].copy_from_slice(&word.to_be_bytes());
    }
    digest
}
