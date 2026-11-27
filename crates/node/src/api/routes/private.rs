use super::{error::Failure, state::ApiState};
use crate::chain::api_limits::RpcLane;
use axum::{Json, extract::State};
use tenrai_client_api::{
    ApiVersion, AtomAmount, PrivateCapacity, PrivateCircuitKey, PrivateFeeComponent,
    PrivateFeeRule, PrivateNoteCounts, PrivatePoolCounts, PrivateProofProtocol,
    PrivateSecurityQualification, PrivateTransferLimits, PrivateTransferStatus,
};
use tenrai_traidag::tsp2::{
    TSP2_NOTE_TREE_DEPTH, TSP2_PRIVATE_FEE_BURN_DENOMINATOR, TSP2_PRIVATE_FEE_MULTIPLIER,
    profile::{TSP2_MAX_REGISTRATIONS_PER_CUT, TSP2_MAX_TRANSFERS_PER_CUT, Tsp2Profile},
};
use tenrai_tsp2_verifier::{
    LARGEST_MEASURED_PROOF_BYTES, Tsp2Circuit, VERIFIER_SCRATCH_BYTES, VERIFIER_WORK_UNITS,
};

/// The steps of the Q1 security argument that no independent review has
/// checked (`docs/tsp2/security-argument.md`).
const OPEN_REVIEW_ITEMS: [&str; 5] = [
    "soundness of FRI on the lifted single domain",
    "proof-of-work grinding in the quantum random oracle model",
    "zero knowledge with two out-of-domain points",
    "hiding of salted Merkle commitments in the quantum random oracle model",
    "the changes to the vendored STWO backend",
];

/// The name the API gives a circuit, as its key file is named.
const fn circuit_name(circuit: Tsp2Circuit) -> &'static str {
    match circuit {
        Tsp2Circuit::Transfer => "transfer",
        Tsp2Circuit::Enter1 => "enter-1",
        Tsp2Circuit::Enter2 => "enter-2",
        Tsp2Circuit::Exit1 => "exit-1",
        Tsp2Circuit::Exit2 => "exit-2",
    }
}

/// The finalized cuts whose private items the status counts, about four minutes at 2.5 s a cut.
const RECENT_CUTS: u64 = 100;

#[derive(Default)]
struct PrivateCounts {
    notes: u64,
    records: u64,
    confidential_atoms: u128,
    statements: u64,
    registrations: u64,
    pool_bytes: u64,
    recent_cuts: u64,
    recent_statements: u64,
    recent_registrations: u64,
}

pub(crate) async fn status(
    State(state): State<ApiState>,
) -> Result<Json<PrivateTransferStatus>, Failure> {
    let snapshot = state.snapshot()?;
    let active = snapshot.profile.tsp2_parameters().private_profile();
    // Report private state and pool counts after activation.
    // Before activation, return the prepared profile's limits and empty counts.
    let counts = match active {
        Some(_) => {
            let _permit = state.admit(RpcLane::StateQuery).await?;
            state
                .with_engine(|engine| {
                    let (statements, registrations, pool_bytes) = engine.private_pool_counts();
                    let private = engine.private_state().map_err(|_| Failure::internal())?;
                    let (recent_cuts, recent_statements, recent_registrations) = engine
                        .private_recent_items(RECENT_CUTS)
                        .map_err(|_| Failure::internal())?;
                    let mut counts = PrivateCounts {
                        statements: statements as u64,
                        registrations: registrations as u64,
                        pool_bytes,
                        recent_cuts,
                        recent_statements,
                        recent_registrations,
                        ..PrivateCounts::default()
                    };
                    // Before the activation cut installs, the state is still empty.
                    if let Some(private) = private {
                        counts.notes = u64::try_from(private.note_count()).unwrap_or(u64::MAX);
                        counts.records = u64::try_from(private.record_count()).unwrap_or(u64::MAX);
                        counts.confidential_atoms = private.confidential_atoms();
                    }
                    Ok(counts)
                })
                .await?
        }
        None => PrivateCounts::default(),
    };
    let profile = active.unwrap_or_else(Tsp2Profile::release);
    let cut_interval = u64::from(
        snapshot
            .profile
            .operating_work()
            .rate()
            .target_cut_interval_millis(),
    );
    let schedule = |value: AtomAmount| active.is_some().then_some(value);
    Ok(Json(PrivateTransferStatus {
        api_version: ApiVersion::V1,
        finalized_height: snapshot.head.height(),
        active: active.is_some(),
        protocol: PrivateProofProtocol {
            name: "TSP-2 Q1".to_owned(),
            verifier_keys_digest: hex::encode(profile.verifier_keys_digest().as_bytes()),
            circuits: Tsp2Circuit::ALL
                .iter()
                .map(|circuit| PrivateCircuitKey {
                    circuit: circuit_name(*circuit).to_owned(),
                    verifier_key_digest: hex::encode(circuit.pinned_key_digest()),
                })
                .collect(),
            target_security_bits: 128,
            // `Complete` also requires independent review.
            security_qualification: PrivateSecurityQualification::InternallyQualified,
            open_review_items: OPEN_REVIEW_ITEMS.map(str::to_owned).to_vec(),
            verifier_work_units: VERIFIER_WORK_UNITS,
            verifier_scratch_bytes: VERIFIER_SCRATCH_BYTES,
            largest_measured_proof_bytes: LARGEST_MEASURED_PROOF_BYTES,
            fits_consensus_limits: LARGEST_MEASURED_PROOF_BYTES <= profile.max_proof_bytes(),
        },
        limits: PrivateTransferLimits {
            max_proof_bytes: profile.max_proof_bytes(),
            max_wire_bytes: profile.max_wire_bytes(),
            sources: 2,
            outputs: 2,
            statements_per_cut: TSP2_MAX_TRANSFERS_PER_CUT as u16,
            registrations_per_cut: TSP2_MAX_REGISTRATIONS_PER_CUT as u16,
        },
        fees: PrivateFeeRule {
            multiplier: TSP2_PRIVATE_FEE_MULTIPLIER as u64,
            burned_percent: (100 / TSP2_PRIVATE_FEE_BURN_DENOMINATOR) as u8,
            schedule_digest: active
                .is_some()
                .then(|| hex::encode(profile.schedule_digest().as_bytes())),
            minimum_fee_per_mass: schedule(AtomAmount::new(profile.minimum_fee_per_mass_atoms())),
            minimum_note_value: schedule(AtomAmount::new(profile.minimum_note_value_atoms())),
            transfer_fee: schedule(AtomAmount::new(profile.transfer_fee_atoms())),
            registration: active.map(|_| {
                use tenrai_traidag::tsp2::registration_frame as registration;
                let ledger = snapshot.profile.execution_rules().ledger();
                tenrai_client_api::PrivateRegistrationFeeRule {
                    format_version: tenrai_traidag::tsp2::registration_frame::TSP2_REGISTRATION_FRAME_VERSION,
                    funding_transaction_type: tenrai_traidag::TransactionType::PrivateRegister as u8,
                    max_frame_bytes: registration::TSP2_REGISTRATION_MAX_FRAME_BYTES as u64,
                    max_funding_inputs: registration::TSP2_REGISTRATION_MAX_INPUTS,
                    max_funding_outputs: registration::TSP2_REGISTRATION_MAX_OUTPUTS,
                    max_sponsor_signature_checks: registration::TSP2_REGISTRATION_MAX_SPONSOR_SIGNATURE_CHECKS,
                    max_inline_public_keys: registration::TSP2_REGISTRATION_MAX_INLINE_KEYS,
                    max_cut_wire_bytes: registration::TSP2_REGISTRATION_MAX_CUT_BYTES,
                    max_cut_signature_checks: registration::TSP2_REGISTRATION_MAX_CUT_SIGNATURE_CHECKS,
                    rules_digest: hex::encode(tenrai_traidag::tsp2::tsp2_registration_funding_rules_digest().as_bytes()),
                    frame_fixed_bytes: tenrai_traidag::tsp2::registration_frame::TSP2_REGISTRATION_FRAME_FIXED_BYTES as u64,
                    owner_signature_checks: 1,
                    recipient_recovery_bytes: tenrai_traidag::tsp2::registration_funding::TSP2_REGISTRATION_RECOVERY_BYTES,
                    inline_public_key_recovery_bytes: tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES as u64,
                    recovery_byte_mass: tenrai_traidag::tsp2::registration_funding::TSP2_REGISTRATION_RECOVERY_BYTE_MASS,
                    funding_mass: tenrai_client_api::TransactionMassRulesDto::from_wire(ledger.mass_rules()),
                    minimum_fee_per_mass: AtomAmount::new(ledger.fee_rules().minimum_fee_per_mass),
                    multiplier: TSP2_PRIVATE_FEE_MULTIPLIER as u64,
                    burned_percent: (100 / TSP2_PRIVATE_FEE_BURN_DENOMINATOR) as u8,
                }
            }),
            components: match active {
                Some(_) => profile
                    .fee_components()
                    .iter()
                    .map(|component| PrivateFeeComponent {
                        resource: component.resource.to_owned(),
                        units: component.units,
                        mass_per_unit: component.mass_per_unit,
                        fee: AtomAmount::new(component.fee_atoms),
                    })
                    .collect(),
                None => Vec::new(),
            },
        },
        capacity: PrivateCapacity {
            cut_interval_millis: cut_interval,
            statements_per_minute: TSP2_MAX_TRANSFERS_PER_CUT * 60_000 / cut_interval.max(1),
            recent_cuts: counts.recent_cuts,
            recent_statements: counts.recent_statements,
            recent_registrations: counts.recent_registrations,
        },
        notes: PrivateNoteCounts {
            appended: counts.notes,
            capacity: (1_u128 << TSP2_NOTE_TREE_DEPTH).to_string(),
            records: counts.records,
            confidential_atoms: AtomAmount::new(counts.confidential_atoms),
        },
        pool: PrivatePoolCounts {
            statements: counts.statements,
            registrations: counts.registrations,
            bytes: counts.pool_bytes,
        },
    }))
}
