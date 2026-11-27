use super::*;
use tenrai_client_api::{
    ApiVersion, AtomAmount, PrivateCapacity, PrivateFeeRule, PrivateNoteCounts, PrivatePoolCounts,
    PrivateProofProtocol, PrivateTransferLimits,
};

fn status(qualification: PrivateSecurityQualification) -> PrivateTransferStatus {
    let profile = Tsp2Profile::release();
    PrivateTransferStatus {
        api_version: ApiVersion::V1,
        finalized_height: 1,
        active: true,
        protocol: PrivateProofProtocol {
            name: "TSP-2 Q1".to_owned(),
            verifier_keys_digest: hex::encode(tsp2_verifier_keys_digest().as_bytes()),
            circuits: Vec::new(),
            target_security_bits: 128,
            security_qualification: qualification,
            open_review_items: Vec::new(),
            verifier_work_units: 0,
            verifier_scratch_bytes: 0,
            largest_measured_proof_bytes: profile.max_proof_bytes(),
            fits_consensus_limits: true,
        },
        limits: PrivateTransferLimits {
            max_proof_bytes: profile.max_proof_bytes(),
            max_wire_bytes: profile.max_wire_bytes(),
            sources: 2,
            outputs: 2,
            statements_per_cut: 1,
            registrations_per_cut: 1,
        },
        fees: PrivateFeeRule {
            multiplier: 1,
            burned_percent: 0,
            schedule_digest: Some(hex::encode(profile.schedule_digest().as_bytes())),
            minimum_fee_per_mass: Some(AtomAmount::new(profile.minimum_fee_per_mass_atoms())),
            minimum_note_value: Some(AtomAmount::new(profile.minimum_note_value_atoms())),
            transfer_fee: Some(AtomAmount::new(profile.transfer_fee_atoms())),
            components: Vec::new(),
            registration: None,
        },
        capacity: PrivateCapacity {
            cut_interval_millis: 3_000,
            statements_per_minute: 20,
            recent_cuts: 0,
            recent_statements: 0,
            recent_registrations: 0,
        },
        notes: PrivateNoteCounts {
            appended: 0,
            capacity: (1_u128 << 64).to_string(),
            records: 0,
            confidential_atoms: AtomAmount::new(0),
        },
        pool: PrivatePoolCounts {
            statements: 0,
            registrations: 0,
            bytes: 0,
        },
    }
}

#[test]
fn internally_qualified_and_complete_private_rules_are_usable_on_every_network() {
    for qualification in [
        PrivateSecurityQualification::InternallyQualified,
        PrivateSecurityQualification::Complete,
    ] {
        let status = status(qualification);
        for network in [
            Network::Mainnet,
            Network::Testnet,
            Network::Testnet100,
            Network::Development,
        ] {
            for accept_unreviewed in [false, true] {
                let profile = require_usable_on(&status, accept_unreviewed, network).unwrap();
                assert_eq!(profile, Tsp2Profile::release());
            }
        }
    }
}

#[test]
fn incomplete_private_review_cannot_be_overridden_on_mainnet() {
    let status = status(PrivateSecurityQualification::Incomplete);
    for accept_unreviewed in [false, true] {
        let error = require_usable_on(&status, accept_unreviewed, Network::Mainnet).unwrap_err();
        assert!(error.to_string().contains("stay off on mainnet"));
    }
}

#[test]
fn incomplete_private_review_needs_explicit_acceptance_on_test_networks() {
    let status = status(PrivateSecurityQualification::Incomplete);
    for network in [Network::Testnet, Network::Testnet100, Network::Development] {
        let error = require_usable_on(&status, false, network).unwrap_err();
        assert!(error.to_string().contains("--accept-unreviewed"));
        assert_eq!(
            require_usable_on(&status, true, network).unwrap(),
            Tsp2Profile::release()
        );
    }
}

#[test]
fn qualification_and_test_override_do_not_bypass_private_rules_or_limits() {
    for qualification in [
        PrivateSecurityQualification::Incomplete,
        PrivateSecurityQualification::InternallyQualified,
        PrivateSecurityQualification::Complete,
    ] {
        let original = status(qualification);
        let mut inactive = original.clone();
        inactive.active = false;
        let mut wrong_keys = original.clone();
        wrong_keys.protocol.verifier_keys_digest = "00".repeat(48);
        let mut wrong_schedule = original.clone();
        wrong_schedule.fees.schedule_digest = Some("00".repeat(48));
        let mut missing_schedule = original.clone();
        missing_schedule.fees.schedule_digest = None;
        let mut oversized = original;
        oversized.protocol.largest_measured_proof_bytes = oversized.limits.max_proof_bytes + 1;
        oversized.protocol.fits_consensus_limits = false;
        for (status, reason) in [
            (inactive, "not active"),
            (wrong_keys, "other private rules"),
            (wrong_schedule, "other private rules"),
            (missing_schedule, "other private rules"),
            (oversized, "proofs do not fit"),
        ] {
            // Development + explicit override would accept the original even
            // when incomplete. Mainnet accepts both qualified originals.
            for network in [Network::Development, Network::Mainnet] {
                for accept_unreviewed in [false, true] {
                    let error = require_usable_on(&status, accept_unreviewed, network).unwrap_err();
                    assert!(
                        error.to_string().contains(reason),
                        "{qualification:?}: {error}"
                    );
                }
            }
        }
    }
}

#[test]
fn private_review_labels_distinguish_internal_from_independent_qualification() {
    assert_eq!(
        review_text(PrivateSecurityQualification::Incomplete),
        "open"
    );
    assert_eq!(
        review_text(PrivateSecurityQualification::InternallyQualified),
        "internally qualified"
    );
    assert_eq!(
        review_text(PrivateSecurityQualification::Complete),
        "complete"
    );
}
