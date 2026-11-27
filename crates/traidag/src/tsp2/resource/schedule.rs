use super::*;

impl Tsp2ResourceSchedule {
    pub(crate) fn new(
        version: u16,
        transfer_limits: Tsp2ResourceUsage,
        cut_limits: Tsp2ResourceUsage,
        minimum_note_value_atoms: u128,
        mass_rules: Tsp2MassRules,
        minimum_fee_per_mass_atoms: u128,
    ) -> Result<Self, Tsp2ResourceScheduleError> {
        let schedule = Self {
            version,
            transfer_limits,
            cut_limits,
            minimum_note_value_atoms,
            mass_rules,
            minimum_fee_per_mass_atoms,
        };
        schedule.validate()?;
        Ok(schedule)
    }

    /// Rechecks the invariant set shared by every TSP-2 implementation.
    pub(crate) fn validate(self) -> Result<(), Tsp2ResourceScheduleError> {
        if self.version != TSP2_RESOURCE_SCHEDULE_VERSION {
            return Err(Tsp2ResourceScheduleError::UnsupportedScheduleVersion {
                received: self.version,
            });
        }
        validate_limit_vector("transfer", self.transfer_limits)?;
        validate_limit_vector("cut", self.cut_limits)?;
        validate_transfer_within_cut(self.transfer_limits, self.cut_limits)?;
        if self.minimum_note_value_atoms == 0 {
            return Err(Tsp2ResourceScheduleError::ZeroMinimumNoteValue);
        }
        if self.minimum_fee_per_mass_atoms == 0 {
            return Err(Tsp2ResourceScheduleError::ZeroMinimumFeePerMass);
        }
        self.mass_rules.validate()?;

        // Check mass and fee arithmetic at the largest allowed transfer.
        // Reject a schedule whose caps could cause overflow
        // during execution.
        let transfer_mass = self.logical_mass_unchecked(self.transfer_limits)?;
        self.fee_quote_for_mass(transfer_mass)?;
        let cut_mass = self.logical_mass_unchecked(self.cut_limits)?;
        self.fee_quote_for_mass(cut_mass)?;
        Ok(())
    }

    pub(crate) const fn transfer_limits(self) -> Tsp2ResourceUsage {
        self.transfer_limits
    }

    #[cfg(test)]
    pub(crate) const fn cut_limits(self) -> Tsp2ResourceUsage {
        self.cut_limits
    }

    pub(crate) const fn minimum_note_value_atoms(self) -> u128 {
        self.minimum_note_value_atoms
    }

    pub(crate) const fn minimum_fee_per_mass_atoms(self) -> u128 {
        self.minimum_fee_per_mass_atoms
    }

    /// Rejects a private note smaller than the schedule's dust floor.
    #[cfg(test)]
    pub(crate) fn validate_note_value(
        self,
        value_atoms: u128,
    ) -> Result<(), Tsp2ResourceScheduleError> {
        if value_atoms < self.minimum_note_value_atoms {
            return Err(Tsp2ResourceScheduleError::NoteBelowMinimum);
        }
        Ok(())
    }

    /// Verifies one private transfer against its fixed TSP-2 caps.
    pub(crate) fn validate_transfer_usage(
        self,
        usage: Tsp2ResourceUsage,
    ) -> Result<(), Tsp2ResourceScheduleError> {
        validate_usage("transfer", usage, self.transfer_limits)
    }

    /// Verifies aggregate private work charged to one candidate cut.
    pub(crate) fn validate_cut_usage(
        self,
        usage: Tsp2ResourceUsage,
    ) -> Result<(), Tsp2ResourceScheduleError> {
        validate_usage("cut", usage, self.cut_limits)
    }

    /// Adds one validated transfer to a candidate cut without wrapping any
    /// fixed-width counter.
    pub(crate) fn add_to_cut_usage(
        self,
        current: Tsp2ResourceUsage,
        next: Tsp2ResourceUsage,
    ) -> Result<Tsp2ResourceUsage, Tsp2ResourceScheduleError> {
        self.validate_transfer_usage(next)?;
        let aggregate = current.checked_add(next)?;
        self.validate_cut_usage(aggregate)?;
        Ok(aggregate)
    }

    /// Quotes the deterministic TSP-2 private fee, including its fixed burn.
    ///
    /// This is only an TSP-2 quote. It neither reads nor binds the active
    /// transparent transaction-fee rules.
    pub(crate) fn quote_transfer_fee(
        self,
        usage: Tsp2ResourceUsage,
    ) -> Result<Tsp2FeeQuote, Tsp2ResourceScheduleError> {
        self.validate_transfer_usage(usage)?;
        self.fee_quote_for_mass(self.logical_mass_unchecked(usage)?)
    }

    /// Encodes all schedule parameters in their fixed consensus order.
    pub(crate) fn canonical_bytes(self) -> [u8; TSP2_RESOURCE_SCHEDULE_BYTES] {
        let mut bytes = [0; TSP2_RESOURCE_SCHEDULE_BYTES];
        let mut offset = 0;
        push_u16(&mut bytes, &mut offset, self.version);
        for value in self.transfer_limits.values() {
            push_u64(&mut bytes, &mut offset, value);
        }
        for value in self.cut_limits.values() {
            push_u64(&mut bytes, &mut offset, value);
        }
        push_u128(&mut bytes, &mut offset, self.minimum_note_value_atoms);
        for value in self.mass_rules.values() {
            push_u64(&mut bytes, &mut offset, value);
        }
        push_u128(&mut bytes, &mut offset, self.minimum_fee_per_mass_atoms);
        debug_assert_eq!(offset, TSP2_RESOURCE_SCHEDULE_BYTES);
        bytes
    }

    /// Decodes and validates the only accepted TSP-2 schedule representation.
    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2ResourceScheduleError> {
        if bytes.len() != TSP2_RESOURCE_SCHEDULE_BYTES {
            return Err(Tsp2ResourceScheduleError::CanonicalScheduleWrongLength);
        }
        let mut offset = 0;
        let version = read_u16(bytes, &mut offset);
        let transfer_limits = read_usage(bytes, &mut offset);
        let cut_limits = read_usage(bytes, &mut offset);
        let minimum_note_value_atoms = read_u128(bytes, &mut offset);
        let mass_rules = read_mass_rules(bytes, &mut offset)?;
        let minimum_fee_per_mass_atoms = read_u128(bytes, &mut offset);
        debug_assert_eq!(offset, TSP2_RESOURCE_SCHEDULE_BYTES);
        Self::new(
            version,
            transfer_limits,
            cut_limits,
            minimum_note_value_atoms,
            mass_rules,
            minimum_fee_per_mass_atoms,
        )
    }

    /// Commits every fixed-width parameter under the TSP-2 schedule domain.
    pub(crate) fn digest(self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_RESOURCE_SCHEDULE_DIGEST_DOMAIN, &[&bytes])
    }

    /// Each resource of `usage` in the order of the schedule: the amount the mass counts
    /// (scratch memory by the KiB), its mass per unit and the fee it adds; the fees add up to
    /// the fee of `usage`.
    pub(crate) fn fee_components(
        self,
        usage: Tsp2ResourceUsage,
    ) -> [(u64, u64, u128); RESOURCE_LIMIT_FIELD_COUNT] {
        let mut amounts = usage.values();
        amounts[SCRATCH_BYTES_FIELD] = amounts[SCRATCH_BYTES_FIELD].div_ceil(1024);
        let weights = self.mass_rules.values();
        std::array::from_fn(|index| {
            let fee = u128::from(amounts[index])
                .saturating_mul(u128::from(weights[index]))
                .saturating_mul(self.minimum_fee_per_mass_atoms)
                .saturating_mul(TSP2_PRIVATE_FEE_MULTIPLIER);
            (amounts[index], weights[index], fee)
        })
    }

    fn logical_mass_unchecked(
        self,
        usage: Tsp2ResourceUsage,
    ) -> Result<u128, Tsp2ResourceScheduleError> {
        let mut mass = 0_u128;
        let mut amounts = usage.values();
        // Charge transient scratch memory per KiB. Verification releases it.
        amounts[SCRATCH_BYTES_FIELD] = amounts[SCRATCH_BYTES_FIELD].div_ceil(1024);
        for (amount, weight) in amounts.into_iter().zip(self.mass_rules.values()) {
            let component = u128::from(amount)
                .checked_mul(u128::from(weight))
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?;
            mass = mass
                .checked_add(component)
                .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?;
        }
        Ok(mass)
    }

    fn fee_quote_for_mass(
        self,
        logical_mass: u128,
    ) -> Result<Tsp2FeeQuote, Tsp2ResourceScheduleError> {
        let unmultiplied_fee_atoms = logical_mass
            .checked_mul(self.minimum_fee_per_mass_atoms)
            .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?;
        let private_fee_atoms = unmultiplied_fee_atoms
            .checked_mul(TSP2_PRIVATE_FEE_MULTIPLIER)
            .ok_or(Tsp2ResourceScheduleError::ArithmeticOverflow)?;
        let distribution =
            Tsp2FeeDistribution::from_effective_envelope_fee_atoms(private_fee_atoms);
        Ok(Tsp2FeeQuote {
            logical_mass,
            unmultiplied_fee_atoms,
            private_fee_atoms,
            burned_fee_atoms: distribution.burned_fee_atoms(),
            distributable_fee_atoms: distribution.distributable_fee_atoms(),
        })
    }
}

fn validate_limit_vector(
    scope: &'static str,
    limits: Tsp2ResourceUsage,
) -> Result<(), Tsp2ResourceScheduleError> {
    for (resource, value) in named_values(limits) {
        if value == 0 {
            return Err(Tsp2ResourceScheduleError::ZeroResourceLimit { scope, resource });
        }
    }
    if limits.proof_bytes > limits.wire_bytes {
        return Err(Tsp2ResourceScheduleError::ProofLimitExceedsWireLimit { scope });
    }
    if limits.queue_bytes < limits.wire_bytes {
        return Err(Tsp2ResourceScheduleError::QueueLimitBelowWireLimit { scope });
    }
    Ok(())
}

fn validate_transfer_within_cut(
    transfer: Tsp2ResourceUsage,
    cut: Tsp2ResourceUsage,
) -> Result<(), Tsp2ResourceScheduleError> {
    for ((resource, transfer_value), (_, cut_value)) in
        named_values(transfer).into_iter().zip(named_values(cut))
    {
        if transfer_value > cut_value {
            return Err(Tsp2ResourceScheduleError::TransferLimitExceedsCutLimit { resource });
        }
    }
    Ok(())
}

fn validate_usage(
    scope: &'static str,
    usage: Tsp2ResourceUsage,
    limits: Tsp2ResourceUsage,
) -> Result<(), Tsp2ResourceScheduleError> {
    if usage.proof_bytes > usage.wire_bytes {
        return Err(Tsp2ResourceScheduleError::ProofUsageExceedsWireUsage { scope });
    }
    if usage.queue_bytes < usage.wire_bytes {
        return Err(Tsp2ResourceScheduleError::QueueUsageBelowWireUsage { scope });
    }
    for ((resource, used), (_, limit)) in named_values(usage).into_iter().zip(named_values(limits))
    {
        if used > limit {
            return Err(Tsp2ResourceScheduleError::ResourceLimitExceeded { scope, resource });
        }
    }
    Ok(())
}

fn named_values(usage: Tsp2ResourceUsage) -> [(&'static str, u64); RESOURCE_LIMIT_FIELD_COUNT] {
    [
        ("wire bytes", usage.wire_bytes),
        ("proof bytes", usage.proof_bytes),
        ("verifier work", usage.verifier_work),
        ("scratch bytes", usage.scratch_bytes),
        ("queue bytes", usage.queue_bytes),
        ("note appends", usage.note_appends),
        ("nullifiers", usage.nullifiers),
        ("recovery bytes", usage.recovery_bytes),
    ]
}

fn push_u16(bytes: &mut [u8], offset: &mut usize, value: u16) {
    let end = *offset + 2;
    bytes[*offset..end].copy_from_slice(&value.to_be_bytes());
    *offset = end;
}

fn push_u64(bytes: &mut [u8], offset: &mut usize, value: u64) {
    let end = *offset + 8;
    bytes[*offset..end].copy_from_slice(&value.to_be_bytes());
    *offset = end;
}

fn push_u128(bytes: &mut [u8], offset: &mut usize, value: u128) {
    let end = *offset + 16;
    bytes[*offset..end].copy_from_slice(&value.to_be_bytes());
    *offset = end;
}

fn read_u16(bytes: &[u8], offset: &mut usize) -> u16 {
    let end = *offset + 2;
    let mut value = [0; 2];
    value.copy_from_slice(&bytes[*offset..end]);
    *offset = end;
    u16::from_be_bytes(value)
}

fn read_u64(bytes: &[u8], offset: &mut usize) -> u64 {
    let end = *offset + 8;
    let mut value = [0; 8];
    value.copy_from_slice(&bytes[*offset..end]);
    *offset = end;
    u64::from_be_bytes(value)
}

fn read_u128(bytes: &[u8], offset: &mut usize) -> u128 {
    let end = *offset + 16;
    let mut value = [0; 16];
    value.copy_from_slice(&bytes[*offset..end]);
    *offset = end;
    u128::from_be_bytes(value)
}

fn read_usage(bytes: &[u8], offset: &mut usize) -> Tsp2ResourceUsage {
    Tsp2ResourceUsage::new(
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
    )
}

fn read_mass_rules(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<Tsp2MassRules, Tsp2ResourceScheduleError> {
    Tsp2MassRules::new(
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
        read_u64(bytes, offset),
    )
}

/// Construction or accounting failure for the TSP-2 schedule.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum Tsp2ResourceScheduleError {
    #[error("unsupported TSP-2 resource schedule version {received}")]
    UnsupportedScheduleVersion { received: u16 },
    #[error("TSP-2 {scope} {resource} limit must be positive")]
    ZeroResourceLimit {
        scope: &'static str,
        resource: &'static str,
    },
    #[error("TSP-2 {scope} proof-byte limit exceeds its wire-byte limit")]
    ProofLimitExceedsWireLimit { scope: &'static str },
    #[error("TSP-2 {scope} queue-byte limit is below its wire-byte limit")]
    QueueLimitBelowWireLimit { scope: &'static str },
    #[error("TSP-2 {scope} proof-byte usage exceeds its wire-byte usage")]
    ProofUsageExceedsWireUsage { scope: &'static str },
    #[error("TSP-2 {scope} queue-byte usage is below its wire-byte usage")]
    QueueUsageBelowWireUsage { scope: &'static str },
    #[error("TSP-2 transfer {resource} limit exceeds its cut limit")]
    TransferLimitExceedsCutLimit { resource: &'static str },
    #[error("TSP-2 minimum note value must be positive")]
    ZeroMinimumNoteValue,
    #[error("TSP-2 {resource} mass weight must be positive")]
    ZeroMassWeight { resource: &'static str },
    #[error("TSP-2 minimum fee per mass must be positive")]
    ZeroMinimumFeePerMass,
    #[error("TSP-2 private note value is below the committed minimum")]
    #[cfg(test)]
    NoteBelowMinimum,
    #[error("TSP-2 {scope} usage exceeds its {resource} limit")]
    ResourceLimitExceeded {
        scope: &'static str,
        resource: &'static str,
    },
    #[error("TSP-2 resource schedule arithmetic overflowed")]
    ArithmeticOverflow,
    #[error("TSP-2 resource schedule has the wrong canonical byte length")]
    CanonicalScheduleWrongLength,
}
