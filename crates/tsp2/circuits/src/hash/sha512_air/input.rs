use super::*;

impl Sha512AirWitness {
    /// Build the byte-limb witness from the fixed SHA-384 batch.
    pub(crate) fn from_batch(batch: &Sha384BatchWitness) -> Result<Self, Sha512AirWitnessError> {
        let blocks = batch.private_blocks()?;
        let trace = batch.private_trace()?;
        let rows = build_rows(&blocks, &trace)?;
        let witness = Self {
            blocks,
            rows,
            final_chaining_states: trace.final_chaining_states().to_vec(),
            expected_digests: batch.calls().iter().map(|call| call.digest).collect(),
        };
        witness.validate()?;
        Ok(witness)
    }

    pub(crate) fn rows(&self) -> &[Sha512AirRoundWitness] {
        &self.rows
    }

    /// Trace dimensions from the canonical relation plan.
    pub(crate) fn layout(&self) -> Sha512AirLayout {
        Sha512AirLayout {
            call_count: self.expected_digests.len(),
            compression_block_count: self.blocks.len(),
            round_row_count: self.rows.len(),
        }
    }

    /// Build one compression trace with 80 round rows and 48 zero rows.
    /// The AIR derives round constants and call metadata from the row index.
    pub(crate) fn fixed_single_compression_trace(
        &self,
    ) -> Result<Sha512AirTrace, Sha512AirTraceError> {
        self.validate()?;
        if self.blocks.len() != 1
            || self.rows.len() != SHA512_DIRECT_TRACE_ACTIVE_ROWS
            || self.final_chaining_states.len() != 1
            || self.expected_digests.len() != 1
        {
            return Err(Sha512AirTraceError::NotSingleCompression);
        }

        let block = &self.blocks[0];
        if block.call_ordinal != 0 || block.compression_block != 0 {
            return Err(Sha512AirTraceError::NonCanonicalSourceLayout);
        }
        for (index, row) in self.rows.iter().enumerate() {
            if row.row != index
                || row.call_ordinal != 0
                || row.compression_block != 0
                || usize::from(row.round) != index
            {
                return Err(Sha512AirTraceError::NonCanonicalSourceLayout);
            }
        }

        let mut rows = std::array::from_fn(|_| Sha512AirTraceRow::default());
        for (destination, source) in rows[..SHA512_DIRECT_TRACE_ACTIVE_ROWS]
            .iter_mut()
            .zip(&self.rows)
        {
            *destination = Sha512AirTraceRow::from_witness(source);
        }
        let trace = Sha512AirTrace {
            block: block.bytes,
            final_chaining_state: words_to_trace_bytes(self.final_chaining_states[0]),
            expected_digest: self.expected_digests[0],
            rows,
        };
        trace.validate()?;
        Ok(trace)
    }

    /// Recheck byte limbs and SHA-512 transitions independently of the host digest.
    pub(crate) fn validate(&self) -> Result<(), Sha512AirWitnessError> {
        if self.rows.len() != self.blocks.len() * SHA512_ROUNDS {
            return Err(Sha512AirWitnessError::BlockTraceLength);
        }
        if self.expected_digests.len() != self.final_chaining_states.len() {
            return Err(Sha512AirWitnessError::FinalDigest);
        }

        let mut chaining = SHA384_INITIAL_STATE;
        let mut digest_index = 0_usize;
        for (block_index, block) in self.blocks.iter().enumerate() {
            let range_start = block_index * SHA512_ROUNDS;
            let range_end = (block_index + 1) * SHA512_ROUNDS;
            let round_rows = &self.rows[range_start..range_end];
            let mut schedule = [0_u64; SHA512_ROUNDS];
            for (round, row) in round_rows.iter().enumerate() {
                if row.row != range_start + round
                    || row.call_ordinal != block.call_ordinal
                    || row.compression_block != block.compression_block
                    || usize::from(row.round) != round
                    || row.round_constant != SHA512_ROUND_CONSTANTS[round]
                {
                    return Err(Sha512AirWitnessError::Metadata);
                }
                if row.state_before
                    != if round == 0 {
                        chaining
                    } else {
                        round_rows[round - 1].state_after
                    }
                {
                    return Err(Sha512AirWitnessError::BlockBoundary);
                }

                let expected_schedule = if round < 16 {
                    u64::from_be_bytes(
                        block.bytes[round * U64_BYTES..(round + 1) * U64_BYTES]
                            .try_into()
                            .expect("full SHA-512 word slice"),
                    )
                } else {
                    small_sigma1(schedule[round - 2])
                        .wrapping_add(schedule[round - 7])
                        .wrapping_add(small_sigma0(schedule[round - 15]))
                        .wrapping_add(schedule[round - 16])
                };
                if row.schedule_word != expected_schedule {
                    return Err(Sha512AirWitnessError::Schedule);
                }
                if round < 16 {
                    if row.schedule_addition.is_some()
                        || row.schedule_small_sigma0 != 0
                        || row.schedule_small_sigma1 != 0
                    {
                        return Err(Sha512AirWitnessError::Schedule);
                    }
                } else {
                    let expected_small_sigma0 = small_sigma0(schedule[round - 15]);
                    let expected_small_sigma1 = small_sigma1(schedule[round - 2]);
                    if row.schedule_small_sigma0 != expected_small_sigma0
                        || row.schedule_small_sigma1 != expected_small_sigma1
                    {
                        return Err(Sha512AirWitnessError::Schedule);
                    }
                    let Some(addition) = &row.schedule_addition else {
                        return Err(Sha512AirWitnessError::Schedule);
                    };
                    if !addition.validate() || addition.result_word() != row.schedule_word {
                        return Err(Sha512AirWitnessError::Addition);
                    }
                }
                schedule[round] = row.schedule_word;
                validate_round(row)?;
            }

            let final_working = round_rows[SHA512_ROUNDS - 1].state_after;
            chaining = std::array::from_fn(|word| chaining[word].wrapping_add(final_working[word]));
            let call_ends = self
                .blocks
                .get(block_index + 1)
                .is_none_or(|next| next.call_ordinal != block.call_ordinal);
            if call_ends {
                let expected_chaining = self
                    .final_chaining_states
                    .get(digest_index)
                    .ok_or(Sha512AirWitnessError::FinalDigest)?;
                let expected_digest = self
                    .expected_digests
                    .get(digest_index)
                    .ok_or(Sha512AirWitnessError::FinalDigest)?;
                if &chaining != expected_chaining || sha384_digest(chaining) != *expected_digest {
                    return Err(Sha512AirWitnessError::FinalDigest);
                }
                digest_index += 1;
                chaining = SHA384_INITIAL_STATE;
            }
        }
        if digest_index != self.expected_digests.len() {
            return Err(Sha512AirWitnessError::FinalDigest);
        }
        Ok(())
    }
}

impl Sha512AirTrace {
    pub(crate) fn rows(&self) -> &[Sha512AirTraceRow; SHA512_DIRECT_TRACE_ROWS] {
        &self.rows
    }

    /// Validate the trace dimensions, padding and every SHA-512 round.
    pub(crate) fn validate(&self) -> Result<(), Sha512AirTraceError> {
        for (index, row) in self.rows[..SHA512_DIRECT_TRACE_ACTIVE_ROWS]
            .iter()
            .enumerate()
        {
            if row.active != 1 {
                return Err(Sha512AirTraceError::InvalidActiveSelector {
                    row: index,
                    found: row.active,
                });
            }
        }
        for (offset, row) in self.rows[SHA512_DIRECT_TRACE_ACTIVE_ROWS..]
            .iter()
            .enumerate()
        {
            if *row != Sha512AirTraceRow::default() {
                return Err(Sha512AirTraceError::NonCanonicalPadding {
                    row: SHA512_DIRECT_TRACE_ACTIVE_ROWS + offset,
                });
            }
        }

        let mut rows = Vec::with_capacity(SHA512_DIRECT_TRACE_ACTIVE_ROWS);
        for (index, row) in self.rows[..SHA512_DIRECT_TRACE_ACTIVE_ROWS]
            .iter()
            .enumerate()
        {
            rows.push(row.to_witness(index)?);
        }
        let witness = Sha512AirWitness {
            blocks: vec![Sha384BatchBlock {
                call_ordinal: 0,
                compression_block: 0,
                bytes: self.block,
            }],
            rows,
            final_chaining_states: vec![trace_bytes_to_words(self.final_chaining_state)],
            expected_digests: vec![self.expected_digest],
        };
        witness.validate()?;
        Ok(())
    }

    /// Validate the trace and extract two-term additions for `t2`, `next_a` and `next_e`.
    /// The padded rows remain zero.
    pub(crate) fn canonical_two_term_addition_family_columns(
        &self,
    ) -> Result<Sha512TwoTermAdditionFamilyColumns, Sha512AirTraceError> {
        self.validate()?;
        let mut columns = Sha512TwoTermAdditionFamilyColumns::default();
        for (row_index, row) in self.rows[..SHA512_DIRECT_TRACE_ACTIVE_ROWS]
            .iter()
            .enumerate()
        {
            Self::copy_two_term_addition_columns(&row.t2, row_index, &mut columns.t2)?;
            Self::copy_two_term_addition_columns(&row.next_a, row_index, &mut columns.next_a)?;
            Self::copy_two_term_addition_columns(&row.next_e, row_index, &mut columns.next_e)?;
        }
        Ok(columns)
    }

    /// Read `next_a = t1 + t2` from the checked two-term addition columns.
    pub(crate) fn canonical_next_a_addition_columns(
        &self,
    ) -> Result<Sha512NextAAdditionColumns, Sha512AirTraceError> {
        Ok(self.canonical_two_term_addition_family_columns()?.next_a)
    }

    fn copy_two_term_addition_columns(
        source: &Sha512AirAdditionTrace,
        row_index: usize,
        destination: &mut Sha512TwoTermAdditionColumns,
    ) -> Result<(), Sha512AirTraceError> {
        if source.present != 1 || source.term_count != 2 {
            return Err(Sha512AirTraceError::NonCanonicalAddition);
        }
        if source.terms[2..]
            .iter()
            .any(|term| term.iter().any(|byte| *byte != 0))
        {
            return Err(Sha512AirTraceError::NonCanonicalAddition);
        }
        for byte in 0..U64_BYTES {
            destination.term0[byte][row_index] = source.terms[0][byte];
            destination.term1[byte][row_index] = source.terms[1][byte];
            destination.result[byte][row_index] = source.result[byte];
            destination.carry[byte][row_index] = source.carries[byte];
        }
        Ok(())
    }
}

impl TransparentSha512AirSoundnessScaffold {
    /// Byte-limb columns, excluding the two preprocessed selectors.
    pub(crate) const TRACE_COLUMN_COUNT: usize = 474;

    /// Validate the source trace before building its byte-limb columns.
    pub(crate) fn from_trace(
        trace: &Sha512AirTrace,
    ) -> Result<Self, TransparentSha512AirScaffoldError> {
        trace.validate()?;
        let selectors = TransparentSha512AirSelectors::fixed();
        let mut trace_columns = Vec::with_capacity(Self::TRACE_COLUMN_COUNT);

        for byte in 0..U64_BYTES {
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::ScheduleWord {
                    byte: byte_index(byte),
                },
                &trace.rows,
                |row| row.schedule_word[byte],
            );
        }
        for word in 0..8 {
            for byte in 0..U64_BYTES {
                push_trace_byte_column(
                    &mut trace_columns,
                    TransparentSha512AirColumnId::StateBefore {
                        word: byte_index(word),
                        byte: byte_index(byte),
                    },
                    &trace.rows,
                    |row| row.state_before[word][byte],
                );
            }
        }
        for word in 0..8 {
            for byte in 0..U64_BYTES {
                push_trace_byte_column(
                    &mut trace_columns,
                    TransparentSha512AirColumnId::StateAfter {
                        word: byte_index(word),
                        byte: byte_index(byte),
                    },
                    &trace.rows,
                    |row| row.state_after[word][byte],
                );
            }
        }
        for byte in 0..U64_BYTES {
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::ScheduleSmallSigma0 {
                    byte: byte_index(byte),
                },
                &trace.rows,
                |row| row.schedule_small_sigma0[byte],
            );
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::ScheduleSmallSigma1 {
                    byte: byte_index(byte),
                },
                &trace.rows,
                |row| row.schedule_small_sigma1[byte],
            );
        }
        for slot in TransparentSha512AirAdditionSlot::ALL {
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::AdditionPresent { slot },
                &trace.rows,
                |row| row.addition(slot).present,
            );
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::AdditionTermCount { slot },
                &trace.rows,
                |row| row.addition(slot).term_count,
            );
            for term in 0..MAX_ADD_TERMS {
                for byte in 0..U64_BYTES {
                    push_trace_byte_column(
                        &mut trace_columns,
                        TransparentSha512AirColumnId::AdditionTerm {
                            slot,
                            term: byte_index(term),
                            byte: byte_index(byte),
                        },
                        &trace.rows,
                        |row| row.addition(slot).terms[term][byte],
                    );
                }
            }
            for byte in 0..U64_BYTES {
                push_trace_byte_column(
                    &mut trace_columns,
                    TransparentSha512AirColumnId::AdditionResult {
                        slot,
                        byte: byte_index(byte),
                    },
                    &trace.rows,
                    |row| row.addition(slot).result[byte],
                );
                push_trace_byte_column(
                    &mut trace_columns,
                    TransparentSha512AirColumnId::AdditionCarry {
                        slot,
                        byte: byte_index(byte),
                    },
                    &trace.rows,
                    |row| row.addition(slot).carries[byte],
                );
            }
        }
        for byte in 0..U64_BYTES {
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::BigSigma0 {
                    byte: byte_index(byte),
                },
                &trace.rows,
                |row| row.big_sigma0[byte],
            );
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::BigSigma1 {
                    byte: byte_index(byte),
                },
                &trace.rows,
                |row| row.big_sigma1[byte],
            );
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::Choice {
                    byte: byte_index(byte),
                },
                &trace.rows,
                |row| row.choice[byte],
            );
            push_trace_byte_column(
                &mut trace_columns,
                TransparentSha512AirColumnId::Majority {
                    byte: byte_index(byte),
                },
                &trace.rows,
                |row| row.majority[byte],
            );
        }

        debug_assert_eq!(trace_columns.len(), Self::TRACE_COLUMN_COUNT);
        debug_assert_eq!(
            trace_columns
                .iter()
                .map(|column| column.id)
                .collect::<Vec<_>>(),
            transparent_sha512_air_trace_column_ids()
        );
        Ok(Self {
            selectors,
            trace_columns,
        })
    }

    /// Recompute the column encoding to check order, selectors and padding.
    pub(crate) fn validate_against(
        &self,
        trace: &Sha512AirTrace,
    ) -> Result<(), TransparentSha512AirScaffoldError> {
        trace.validate()?;
        if self.selectors != TransparentSha512AirSelectors::fixed() {
            return Err(TransparentSha512AirScaffoldError::NonCanonicalSelectors);
        }
        let expected = Self::from_trace(trace)?;
        if self.trace_columns != expected.trace_columns {
            return Err(TransparentSha512AirScaffoldError::NonCanonicalTraceColumns);
        }
        Ok(())
    }
}

impl TransparentSha512AirSelectors {
    pub(super) fn fixed() -> Self {
        Self {
            active: std::array::from_fn(|row| {
                BaseField::from_u32_unchecked(if row < SHA512_DIRECT_TRACE_ACTIVE_ROWS {
                    1
                } else {
                    0
                })
            }),
            round: std::array::from_fn(|row| {
                BaseField::from_u32_unchecked(if row < SHA512_DIRECT_TRACE_ACTIVE_ROWS {
                    row as u32
                } else {
                    0
                })
            }),
        }
    }
}

impl Sha512AirTraceRow {
    pub(super) fn addition(
        &self,
        slot: TransparentSha512AirAdditionSlot,
    ) -> &Sha512AirAdditionTrace {
        match slot {
            TransparentSha512AirAdditionSlot::Schedule => &self.schedule_addition,
            TransparentSha512AirAdditionSlot::T1 => &self.t1,
            TransparentSha512AirAdditionSlot::T2 => &self.t2,
            TransparentSha512AirAdditionSlot::NextA => &self.next_a,
            TransparentSha512AirAdditionSlot::NextE => &self.next_e,
        }
    }
}
