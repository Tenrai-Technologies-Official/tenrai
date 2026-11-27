use super::*;
use crate::{
    AdmissionCapacityProfile, AdmissionQueueLimits, CommitteeLimits, ConsensusProfile,
    EmissionPolicy, ExecutionLimits, ExecutionRules, FeeRules, LedgerRules, MaximumSingleBlock,
    OperatingWorkProfile, QueueLimits, RegistrationBatchLimits, Target, TenQProfile,
    TransactionLimits, TransactionMassRules, WORK_HEADER_VERSION, WorkBodyLimits, WorkMassRules,
};

fn rules(network: Network, profile: TenQProfile) -> ExecutionRules {
    let ledger = LedgerRules::new(
        TransactionLimits {
            max_wire_bytes: 20_000,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap();
    ExecutionRules::new(
        crate::ExecutionIdentity::new(
            network,
            Hash384([1; 48]),
            WORK_HEADER_VERSION,
            profile,
            Hash384([2; 48]),
        ),
        ledger,
        WorkBodyLimits {
            max_body_bytes: 40_000,
            max_transactions: 8,
            max_authorizations: 80,
            max_transparent_payload_bytes: 8_192,
            transaction_limits: ledger.transaction_limits(),
        },
        WorkMassRules {
            base_body_mass: 1,
            parent_mass: 2,
            max_payload_mass: 80_000,
            transaction: ledger.mass_rules(),
        },
    )
    .unwrap()
}

fn profile(network: Network, tenq_profile: TenQProfile) -> ConsensusProfile {
    let execution_rules = rules(network, tenq_profile);
    let operating_work = OperatingWorkProfile::release();
    let mut initial_target = [0_u8; 32];
    initial_target[31] = 1;
    let mut maximum_target = [0_u8; 32];
    maximum_target[31] = 2;
    let daa = operating_work
        .daa_parameters(
            Target::from_be_bytes(initial_target).unwrap(),
            Target::from_be_bytes(maximum_target).unwrap(),
        )
        .unwrap();
    let batch = crate::consensus_profile::canonical::batch_limits(operating_work);

    let per_cut = operating_work.registration_block_cap();
    let admission = AdmissionCapacityProfile::new(
        Hash384([3; 48]),
        RegistrationBatchLimits {
            blocks: operating_work.registration_block_cap(),
            encoded_bytes: u64::from(per_cut) * 40_000,
            logical_mass: u64::from(per_cut) * 80_000,
            authorizations: 32_000,
        },
        AdmissionQueueLimits {
            blocks: 512,
            encoded_bytes: 16_000_000,
        },
        MaximumSingleBlock {
            encoded_bytes: 40_000,
            logical_mass: 80_000,
            authorizations: 80,
        },
    )
    .unwrap();
    ConsensusProfile::new(
        execution_rules,
        operating_work,
        daa,
        admission,
        QueueLimits {
            max_entries: admission.queue_limits().blocks,
            max_encoded_bytes: admission.queue_limits().encoded_bytes,
        },
        ExecutionLimits {
            max_blocks: operating_work.execution_block_cap(),
            max_encoded_bytes: batch.0,
            max_logical_mass: batch.1,
            max_authorizations: 32_000,
        },
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
        EmissionPolicy::tenrai_release().unwrap(),
        1,
        Hash384([4; 48]),
    )
    .unwrap()
}

fn descriptor() -> GenesisDescriptor {
    GenesisDescriptor::new(
        profile(Network::Development, TenQProfile::Test),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
    )
    .unwrap()
}

#[test]
fn descriptor_binds_the_canonical_height_zero_head() {
    let profile = profile(Network::Development, TenQProfile::Test);
    let rules = profile.execution_rules();
    let descriptor = descriptor();
    let head = descriptor.decode_head().unwrap();

    assert_eq!(descriptor.network(), Network::Development);
    assert_eq!(descriptor.chain_id(), rules.chain_id());
    assert_eq!(descriptor.protocol_version(), rules.protocol_version());
    assert_eq!(descriptor.params_hash(), profile.params_hash());
    assert_eq!(head.height(), 0);
    assert_eq!(head.pacing_slot(), 0);
    assert_eq!(head.cut_id(), Hash384([3; 48]));
    assert_eq!(head.state_root(), Hash384([4; 48]));
    assert_eq!(head.validator_set_id(), Hash384([5; 48]));
    assert_eq!(
        descriptor.genesis_id(),
        sha384_domain_hash(GENESIS_DESCRIPTOR_DOMAIN, &[descriptor.head_record()])
    );
}

#[test]
fn imported_record_must_match_the_active_rules() {
    let descriptor = descriptor();

    let mut wrong_height = *descriptor.head_record();
    wrong_height[50..58].copy_from_slice(&1_u64.to_be_bytes());
    assert_eq!(
        GenesisDescriptor::from_record(
            profile(Network::Development, TenQProfile::Test),
            &wrong_height
        ),
        Err(GenesisDescriptorError::Height)
    );

    let mut wrong_pacing_slot = *descriptor.head_record();
    wrong_pacing_slot[58..66].copy_from_slice(&1_u64.to_be_bytes());
    assert_eq!(
        GenesisDescriptor::from_record(
            profile(Network::Development, TenQProfile::Test),
            &wrong_pacing_slot
        ),
        Err(GenesisDescriptorError::PacingSlot)
    );

    let mut wrong_chain = *descriptor.head_record();
    wrong_chain[0] ^= 1;
    assert_eq!(
        GenesisDescriptor::from_record(
            profile(Network::Development, TenQProfile::Test),
            &wrong_chain
        ),
        Err(GenesisDescriptorError::ChainId)
    );

    let mut wrong_protocol = *descriptor.head_record();
    wrong_protocol[48..50].copy_from_slice(&0_u16.to_be_bytes());
    assert_eq!(
        GenesisDescriptor::from_record(
            profile(Network::Development, TenQProfile::Test),
            &wrong_protocol
        ),
        Err(GenesisDescriptorError::ProtocolVersion)
    );

    let mut wrong_parameters = *descriptor.head_record();
    wrong_parameters[210] ^= 1;
    assert_eq!(
        GenesisDescriptor::from_record(
            profile(Network::Development, TenQProfile::Test),
            &wrong_parameters
        ),
        Err(GenesisDescriptorError::Parameters)
    );
}

#[test]
fn descriptor_id_changes_with_the_head_or_rule_profile() {
    let first = descriptor();
    let second = GenesisDescriptor::new(
        profile(Network::Development, TenQProfile::Test),
        Hash384([6; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
    )
    .unwrap();
    let profile_changed = GenesisDescriptor::new(
        profile(Network::Development, TenQProfile::Bench),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
    )
    .unwrap();

    assert_ne!(first.genesis_id(), second.genesis_id());
    assert_ne!(first.params_hash(), profile_changed.params_hash());
    assert_ne!(first.genesis_id(), profile_changed.genesis_id());
}
