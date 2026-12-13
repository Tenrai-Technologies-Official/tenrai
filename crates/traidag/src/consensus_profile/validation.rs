use super::*;

impl ConsensusProfile {
    /// These rules with private transfers under the profile of this release. The network check
    /// lies with whoever assembles the profile and with the rule schedule.
    pub(crate) fn with_private_transfers(mut self) -> Self {
        self.tsp2 = Tsp2ConsensusParams::private(crate::tsp2::profile::Tsp2Profile::release());
        self
    }

    pub const fn registration_window_version(self) -> u16 {
        self.registration_window_version
    }

    pub const fn controller_segment_id(self) -> Hash384 {
        self.controller_segment_id
    }

    pub fn params_hash(self) -> Hash384 {
        self.params_hash_with_rule_versions(self.hashed_rule_versions())
    }

    pub(super) fn hashed_rule_versions(self) -> HashedRuleVersions {
        HashedRuleVersions {
            pos: self.rule_set.pos_rules_version(),
            attendance: self.rule_set.attendance_rules_version(),
            commission: self.rule_set.commission_rules_version(),
            settlement: self.rule_set.settlement_rules_version(),
            max_positions_per_validator: self.epoch_snapshot.max_positions_per_validator(),
        }
    }

    pub fn id(self) -> RuleSetId {
        RuleSetId {
            protocol_version: self.execution_rules.protocol_version(),
            params_hash: self.params_hash(),
        }
    }

    fn params_hash_with_rule_versions(self, versions: HashedRuleVersions) -> Hash384 {
        self.params_hash_with_native_rules(
            versions,
            native_lock_rules_digest(tenrai_primitives::HTLC_PREIMAGE_BYTES as u16),
            reward_burn_rules_digest(1),
        )
    }

    pub(super) fn params_hash_with_native_rules(
        self,
        versions: HashedRuleVersions,
        native_rules: Hash384,
        reward_burn_rules: Hash384,
    ) -> Hash384 {
        let HashedRuleVersions {
            pos: pos_rules_version,
            attendance: attendance_rules_version,
            commission: commission_rules_version,
            settlement: settlement_rules_version,
            max_positions_per_validator,
        } = versions;
        let mut bytes = Vec::with_capacity(704);
        append_hash(&mut bytes, self.execution_rules.configuration_fingerprint());

        let rate = self.operating_work.rate();
        append_u32(&mut bytes, rate.work_blocks_per_second());
        append_u32(&mut bytes, rate.target_cut_interval_millis());
        append_u32(
            &mut bytes,
            self.operating_work
                .transaction_throughput()
                .transactions_per_work_block(),
        );
        append_u32(&mut bytes, self.operating_work.registration_block_cap());
        append_u32(&mut bytes, self.operating_work.execution_block_cap());
        append_u64(
            &mut bytes,
            self.operating_work.registration_window_heights(),
        );
        append_u64(&mut bytes, self.operating_work.daa_half_life_work_blocks());
        append_u64(&mut bytes, self.operating_work.accounting_interval_cuts());

        append_target(&mut bytes, self.daa.initial_target());
        append_target(&mut bytes, self.daa.maximum_target());
        append_u64(&mut bytes, self.daa.target_count_numerator());
        append_u64(&mut bytes, self.daa.target_count_denominator());
        append_u64(&mut bytes, self.daa.half_life_blocks());

        append_hash(&mut bytes, self.admission.profile_id());
        let registration = self.admission.registration_limits();
        append_u32(&mut bytes, registration.blocks);
        append_u64(&mut bytes, registration.encoded_bytes);
        append_u64(&mut bytes, registration.logical_mass);
        append_u32(&mut bytes, registration.authorizations);
        let queue = self.admission.queue_limits();
        append_u32(&mut bytes, queue.blocks);
        append_u64(&mut bytes, queue.encoded_bytes);
        let maximum_block = self.admission.maximum_block();
        append_u64(&mut bytes, maximum_block.encoded_bytes);
        append_u64(&mut bytes, maximum_block.logical_mass);
        append_u32(&mut bytes, maximum_block.authorizations);

        append_u32(&mut bytes, self.queue.max_entries);
        append_u64(&mut bytes, self.queue.max_encoded_bytes);
        append_u32(&mut bytes, self.execution.max_blocks);
        append_u64(&mut bytes, self.execution.max_encoded_bytes);
        append_u64(&mut bytes, self.execution.max_logical_mass);
        append_u32(&mut bytes, self.execution.max_authorizations);
        append_u32(&mut bytes, self.committee.max_active_validators);
        append_u16(&mut bytes, self.committee.required_coverage_bps);

        append_u128(&mut bytes, self.emission.total_supply_atoms());
        append_u128(&mut bytes, self.emission.developer_allocation_atoms());
        append_u128(&mut bytes, self.emission.emission_budget_atoms());
        append_u128(&mut bytes, self.emission.initial_subsidy_atoms());
        append_u64(&mut bytes, self.emission.reduction_interval_heights());
        append_u128(&mut bytes, self.emission.reduction_numerator());
        append_u128(&mut bytes, self.emission.reduction_denominator());
        append_u128(&mut bytes, self.emission.work_share_numerator());
        append_u128(&mut bytes, self.emission.stake_share_numerator());
        append_u128(&mut bytes, self.emission.share_denominator());
        append_u128(&mut bytes, self.stake_admission.minimum_self_bond_atoms());
        append_u128(&mut bytes, self.stake_admission.minimum_delegation_atoms());
        append_u16(
            &mut bytes,
            self.stake_admission.minimum_validator_commission_bps(),
        );
        append_u16(
            &mut bytes,
            self.stake_admission.maximum_validator_commission_bps(),
        );
        append_u16(
            &mut bytes,
            self.stake_admission.validator_commission_step_bps(),
        );
        append_u64(&mut bytes, self.unbonding.delay_finalized_cuts());
        append_u64(&mut bytes, self.unbonding.evidence_window_finalized_cuts());
        bytes.push(self.rule_set.evidence_window_enforcement());
        append_u64(&mut bytes, self.rule_set.validator_heartbeat_grace_epochs());
        append_u64(&mut bytes, self.rule_set.validator_jail_epochs());
        append_u64(
            &mut bytes,
            self.rule_set.validator_activation_delay_epochs(),
        );
        append_u16(&mut bytes, attendance_rules_version);
        append_u16(&mut bytes, commission_rules_version);
        append_u16(&mut bytes, self.rule_set.minimum_validator_commission_bps());
        append_u16(&mut bytes, self.rule_set.maximum_validator_commission_bps());
        append_u16(&mut bytes, self.rule_set.validator_commission_step_bps());
        append_u64(&mut bytes, self.rule_set.commission_change_delay_epochs());
        append_u16(&mut bytes, self.rule_set.delegator_equivocation_slash_bps());
        append_u16(&mut bytes, settlement_rules_version);
        append_u32(&mut bytes, self.rule_set.max_stake_payout_records());
        append_u16(&mut bytes, self.rule_set.attendance_slots_per_epoch());
        append_u16(
            &mut bytes,
            self.rule_set.minimum_attendance_slots_per_epoch(),
        );
        append_u16(&mut bytes, self.rule_set.maximum_attendance_members());
        append_u64(&mut bytes, self.epoch.cuts_per_epoch());
        append_u64(&mut bytes, self.epoch.first_height());
        append_u64(&mut bytes, self.epoch.first_epoch());
        append_u64(&mut bytes, self.epoch.key_rotation_delay_epochs());
        append_u32(&mut bytes, self.epoch_snapshot.max_validator_records());
        append_u32(&mut bytes, self.epoch_snapshot.max_stake_positions());
        append_u32(&mut bytes, max_positions_per_validator);
        append_u32(&mut bytes, self.epoch_snapshot.max_nodes_per_map());
        append_u32(&mut bytes, self.epoch_snapshot.max_stake_releases_per_cut());

        append_hash(&mut bytes, self.tsp2.digest());
        append_u16(&mut bytes, pos_rules_version);
        append_u16(&mut bytes, self.registration_window_version);
        append_hash(&mut bytes, self.controller_segment_id);
        if self.execution_rules.protocol_version()
            >= tenrai_primitives::NATIVE_LOCK_MIN_PROTOCOL_VERSION
        {
            append_hash(&mut bytes, native_rules);
            append_hash(&mut bytes, reward_burn_rules);
        }
        sha384_domain_hash(CONSENSUS_PROFILE_DOMAIN, &[&bytes])
    }

    #[cfg(test)]
    pub(crate) fn params_hash_for_test_with_pos_rules_version(
        self,
        pos_rules_version: u16,
    ) -> Hash384 {
        self.params_hash_with_rule_versions(HashedRuleVersions {
            pos: pos_rules_version,
            ..self.hashed_rule_versions()
        })
    }

    #[cfg(test)]
    pub(crate) fn params_hash_for_test_with_attendance_rules_version(
        self,
        attendance_rules_version: u16,
    ) -> Hash384 {
        self.params_hash_with_rule_versions(HashedRuleVersions {
            attendance: attendance_rules_version,
            ..self.hashed_rule_versions()
        })
    }

    #[cfg(test)]
    pub(crate) fn params_hash_for_test_with_commission_rules_version(
        self,
        commission_rules_version: u16,
    ) -> Hash384 {
        self.params_hash_with_rule_versions(HashedRuleVersions {
            commission: commission_rules_version,
            ..self.hashed_rule_versions()
        })
    }

    #[cfg(test)]
    pub(crate) fn params_hash_for_test_with_settlement_rules_version(
        self,
        settlement_rules_version: u16,
    ) -> Hash384 {
        self.params_hash_with_rule_versions(HashedRuleVersions {
            settlement: settlement_rules_version,
            ..self.hashed_rule_versions()
        })
    }

    #[cfg(test)]
    pub(crate) fn params_hash_for_test_with_max_positions_per_validator(
        self,
        max_positions_per_validator: u32,
    ) -> Hash384 {
        self.params_hash_with_rule_versions(HashedRuleVersions {
            max_positions_per_validator,
            ..self.hashed_rule_versions()
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct HashedRuleVersions {
    pub(super) pos: u16,
    pub(super) attendance: u16,
    pub(super) commission: u16,
    pub(super) settlement: u16,
    pub(super) max_positions_per_validator: u32,
}

#[derive(Clone, Copy)]
struct WorkBatchCapacity {
    pub(super) encoded_bytes: u64,
    pub(super) logical_mass: u64,
    pub(super) authorizations: u32,
}

pub(super) fn validate_maximum_block_limits(
    execution_rules: ExecutionRules,
    maximum_block: MaximumSingleBlock,
) -> Result<(), ConsensusProfileError> {
    let body = execution_rules.work_body();
    let body_bytes = u64::try_from(body.max_body_bytes)
        .map_err(|_| ConsensusProfileError::MaximumBlockLimits)?;
    if maximum_block.encoded_bytes != body_bytes
        || maximum_block.logical_mass != execution_rules.work_mass().max_payload_mass
        || maximum_block.authorizations != body.max_authorizations
    {
        return Err(ConsensusProfileError::MaximumBlockLimits);
    }
    Ok(())
}

pub(super) fn validate_work_batch_capacity(
    operating_work: OperatingWorkProfile,
    admission: AdmissionCapacityProfile,
    execution: ExecutionLimits,
) -> Result<(), ConsensusProfileError> {
    let required = required_work_batch_capacity(
        operating_work.registration_block_cap(),
        admission.maximum_block(),
    )?;
    let registration = admission.registration_limits();
    if registration.encoded_bytes < required.encoded_bytes
        || registration.logical_mass < required.logical_mass
        || registration.authorizations < required.authorizations
    {
        return Err(ConsensusProfileError::RegistrationResourceCapacity);
    }
    if execution.max_encoded_bytes < required.encoded_bytes
        || execution.max_logical_mass < required.logical_mass
        || execution.max_authorizations < required.authorizations
    {
        return Err(ConsensusProfileError::ExecutionResourceCapacity);
    }
    Ok(())
}

pub(super) fn validate_stake_payout_capacity(
    operating_work: OperatingWorkProfile,
    snapshot: EpochSnapshotLimits,
    rule_set: RuleSetParameters,
) -> Result<(), ConsensusProfileError> {
    if snapshot.max_positions_per_validator() > rule_set.max_stake_payout_records() {
        return Err(ConsensusProfileError::ValidatorPayoutGroupCapacity);
    }
    stake_payouts_fit_between_closures(
        operating_work.accounting_interval_cuts(),
        snapshot.max_stake_positions(),
        snapshot.max_positions_per_validator(),
        rule_set,
    )
    .then_some(())
    .ok_or(ConsensusProfileError::StakePayoutCapacity)
}

pub(super) fn validate_unbonding_safety(
    unbonding: UnbondingPolicy,
    epoch: EpochRules,
    operating_work: OperatingWorkProfile,
    snapshot: EpochSnapshotLimits,
    rule_set: RuleSetParameters,
) -> Result<(), ConsensusProfileError> {
    let evidence_capacity = u64::from(snapshot.max_validator_records())
        .div_ceil(u64::from(rule_set.max_equivocation_evidence_per_cut()));
    if unbonding.evidence_window_finalized_cuts() < evidence_capacity {
        return Err(ConsensusProfileError::EvidenceWindowCapacity);
    }

    let exposure_delay = unbonding
        .evidence_window_finalized_cuts()
        .checked_add(epoch.cuts_per_epoch())
        .and_then(|height| height.checked_add(2))
        .ok_or(UnbondingError::FinalizedCutOverflow)?;
    let payout_cuts = crate::settlement::stake_payout_drain_cuts(
        snapshot.max_stake_positions(),
        snapshot.max_positions_per_validator(),
        rule_set.max_stake_payout_records(),
    )
    .map_err(|_| ConsensusProfileError::StakePayoutCapacity)?;
    let settlement_delay = operating_work
        .accounting_interval_cuts()
        .checked_add(payout_cuts)
        .ok_or(UnbondingError::FinalizedCutOverflow)?;
    let minimum_delay = exposure_delay.max(settlement_delay);
    if unbonding.delay_finalized_cuts() < minimum_delay {
        return Err(ConsensusProfileError::UnbondingSafetyWindow);
    }
    Ok(())
}

pub(super) fn stake_payouts_fit_between_closures(
    accounting_interval_cuts: u64,
    max_stake_positions: u32,
    max_positions_per_validator: u32,
    rule_set: RuleSetParameters,
) -> bool {
    crate::settlement::stake_payout_drain_cuts(
        max_stake_positions,
        max_positions_per_validator,
        rule_set.max_stake_payout_records(),
    )
    .is_ok_and(|required| required < accounting_interval_cuts)
}

fn required_work_batch_capacity(
    blocks: u32,
    maximum_block: MaximumSingleBlock,
) -> Result<WorkBatchCapacity, ConsensusProfileError> {
    let block_count = u64::from(blocks);
    Ok(WorkBatchCapacity {
        encoded_bytes: block_count
            .checked_mul(maximum_block.encoded_bytes)
            .ok_or(ConsensusProfileError::WorkBatchCapacityArithmetic)?,
        logical_mass: block_count
            .checked_mul(maximum_block.logical_mass)
            .ok_or(ConsensusProfileError::WorkBatchCapacityArithmetic)?,
        authorizations: blocks
            .checked_mul(maximum_block.authorizations)
            .ok_or(ConsensusProfileError::WorkBatchCapacityArithmetic)?,
    })
}

pub(super) fn validate_public_committee(
    network: crate::Network,
    version: u16,
    committee: CommitteeLimits,
) -> Result<(), ConsensusProfileError> {
    if network == crate::Network::Development {
        return Ok(());
    }
    let known_upgrade = version > crate::GENESIS_PROTOCOL_VERSION
        && network
            .known_params()
            .iter()
            .any(|params| params.max_active_validators == committee.max_active_validators);
    if !known_upgrade && committee.max_active_validators != network.params().max_active_validators {
        return Err(ConsensusProfileError::PublicCommitteeSize);
    }
    if committee.required_coverage_bps != consensus::REQUIRED_COVERAGE_BPS {
        return Err(ConsensusProfileError::PublicCommitteeCoverage);
    }
    Ok(())
}

pub(super) fn validate_network_profile(
    network: crate::Network,
    operating_work: OperatingWorkProfile,
) -> Result<(), ConsensusProfileError> {
    if network
        .known_params()
        .iter()
        .any(|params| operating_work == OperatingWorkProfile::from_params(*params))
    {
        return Ok(());
    }
    // Test chains of the development network may shorten their days, nothing else.
    #[cfg(any(test, feature = "test-support"))]
    if network == crate::Network::Development
        && network.known_params().iter().any(|params| {
            operating_work
                == OperatingWorkProfile::from_params(*params)
                    .with_accounting_interval_for_test(operating_work.accounting_interval_cuts())
        })
    {
        return Ok(());
    }
    Err(match network {
        crate::Network::Mainnet => ConsensusProfileError::MainnetOperatingProfile,
        crate::Network::Testnet => ConsensusProfileError::TestnetOperatingProfile,
        crate::Network::Testnet100 => ConsensusProfileError::Testnet100OperatingProfile,
        crate::Network::Development => ConsensusProfileError::DevelopmentOperatingProfile,
    })
}

pub(super) fn validate_public_work_envelope(
    network: crate::Network,
    execution_rules: ExecutionRules,
) -> Result<(), ConsensusProfileError> {
    if network == crate::Network::Development {
        return Ok(());
    }

    let body = execution_rules.work_body();
    if body.max_body_bytes != consensus::WORK_BODY_BYTES
        || body.max_transactions != consensus::WORK_TRANSACTIONS
        || body.max_authorizations != consensus::WORK_AUTHORIZATIONS
        || body.max_transparent_payload_bytes != consensus::MAX_TRANSPARENT_PAYLOAD_BYTES
        || execution_rules.work_mass().max_payload_mass != consensus::WORK_PAYLOAD_MASS
    {
        return Err(ConsensusProfileError::PublicWorkEnvelope);
    }
    Ok(())
}

/// Final native V1 semantics are part of the chain's identity, including the
/// secret-size rule required for safe interoperability with 32-byte HTLCs.
pub(super) fn native_lock_rules_digest(htlc_preimage_bytes: u16) -> Hash384 {
    let fields: [u16; 10] = [
        1, // Native consensus rule version.
        1, // Descriptor encoding version.
        1,
        2,
        3, // Timelock, hashlock and HTLC opcodes.
        tenrai_primitives::AuthProfile::NativeV1 as u16,
        5, // Native witness profile.
        tenrai_primitives::MAX_NATIVE_LOCK_DESCRIPTOR_BYTES as u16,
        tenrai_primitives::MAX_NATIVE_PREIMAGE_BYTES as u16,
        htlc_preimage_bytes,
    ];
    let mut bytes = Vec::with_capacity(fields.len() * 2);
    for field in fields {
        append_u16(&mut bytes, field);
    }
    sha384_domain_hash(b"TRAI_NATIVE_LOCK_RULES_V1", &[&bytes])
}

/// Protocol-two rewards to the canonical burn lock retire their claim without
/// adding an unspendable UTXO, and account the retired value as burned.
pub(super) fn reward_burn_rules_digest(version: u16) -> Hash384 {
    sha384_domain_hash(
        b"TRAI_REWARD_BURN_RULES_V1",
        &[
            &version.to_be_bytes(),
            tenrai_primitives::SpendLock::BURN.as_bytes(),
        ],
    )
}

fn append_hash(bytes: &mut Vec<u8>, value: Hash384) {
    bytes.extend_from_slice(value.as_bytes());
}

fn append_target(bytes: &mut Vec<u8>, value: crate::Target) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn append_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn append_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn append_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn append_u128(bytes: &mut Vec<u8>, value: u128) {
    bytes.extend_from_slice(&value.to_be_bytes());
}
