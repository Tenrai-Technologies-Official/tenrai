use super::*;
use crate::rocks::epoch_snapshot_tests::profile;
use tenrai_traidag::{MLDSA65_SIGNATURE_BYTES, OutPoint, TransactionBody, TxOutput, Witness};

fn hash(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}
fn rules() -> RuleSchedule {
    profile().into()
}
fn owner() -> SpendLock {
    SpendLock::key_mldsa65([31; 40]).unwrap()
}

fn funding(registration: bool) -> (WireTransaction, PrivateFundingSource) {
    let execution = rules().at(10).execution_rules();
    let operation = if registration {
        NativeOperation::PrivateRegister {
            authorization_id: hash(12),
        }
    } else {
        NativeOperation::PrivateEnter {
            statement_digest: hash(13),
        }
    };
    let source = if registration {
        PrivateFundingSource::Registration {
            frame_id: hash(11),
            authorization_id: hash(12),
            owner: owner(),
        }
    } else {
        PrivateFundingSource::Enter {
            statement_digest: hash(13),
        }
    };
    let body = TransactionBody::new(
        execution.protocol_version(),
        execution.chain_id(),
        execution.ledger().hash(),
        operation.transaction_type(),
        1,
        100,
        vec![OutPoint {
            transaction_id: hash(9),
            output_index: 0,
        }],
        if registration {
            vec![TxOutput {
                amount: u128::MAX - 100,
                lock: owner(),
            }]
        } else {
            vec![]
        },
        Some(operation),
        execution.ledger().transaction_limits(),
    )
    .unwrap();
    let wire = WireTransaction::new(
        body,
        vec![Witness::referenced([0xa7; MLDSA65_SIGNATURE_BYTES])],
        execution.ledger().transaction_limits(),
    )
    .unwrap();
    (wire, source)
}

#[test]
fn both_private_funding_kinds_keep_exact_public_body_and_u128_accounting_without_signatures() {
    for registration in [false, true] {
        let (wire, source) = funding(registration);
        let facts = PrivateFundingFacts::from_validated(10, source, &wire, u128::MAX, 100, rules())
            .unwrap();
        let bytes = facts.encode();
        let restored = PrivateFundingFacts::decode(&bytes, rules()).unwrap();
        assert_eq!(restored, facts);
        assert_eq!(restored.transaction().body(), wire.body());
        assert_eq!(restored.transaction().witness_id(), wire.witness_id());
        assert_eq!(restored.input_total(), u128::MAX);
        assert_eq!(restored.fee_atoms(), 100);
        assert_eq!(
            restored.source().item().encode()[1..],
            source.execution_id().as_bytes()[..]
        );
        assert!(bytes.len() < wire.canonical_bytes().len());
        assert!(!bytes.windows(96).any(|part| part == [0xa7; 96]));
    }
}

#[test]
fn enter_and_registration_source_bindings_cannot_be_substituted() {
    for registration in [false, true] {
        let (wire, source) = funding(registration);
        let mut facts =
            PrivateFundingFacts::from_validated(10, source, &wire, u128::MAX, 100, rules())
                .unwrap();
        facts.source = match source {
            PrivateFundingSource::Enter { .. } => PrivateFundingSource::Enter {
                statement_digest: hash(14),
            },
            PrivateFundingSource::Registration {
                frame_id, owner, ..
            } => PrivateFundingSource::Registration {
                frame_id,
                owner,
                authorization_id: hash(14),
            },
        };
        assert!(PrivateFundingFacts::decode(&facts.encode(), rules()).is_err());
        facts.source = if registration {
            PrivateFundingSource::Enter {
                statement_digest: hash(13),
            }
        } else {
            PrivateFundingSource::Registration {
                frame_id: hash(11),
                authorization_id: hash(12),
                owner: owner(),
            }
        };
        assert!(PrivateFundingFacts::decode(&facts.encode(), rules()).is_err());
    }
}

#[test]
fn wrong_total_overflowed_fee_and_nonexecuting_height_are_refused() {
    let (wire, source) = funding(true);
    assert!(
        PrivateFundingFacts::from_validated(10, source, &wire, u128::MAX - 1, 100, rules())
            .is_err()
    );
    assert!(PrivateFundingFacts::from_validated(10, source, &wire, 1, u128::MAX, rules()).is_err());
    assert!(
        PrivateFundingFacts::from_validated(101, source, &wire, u128::MAX, 100, rules()).is_err()
    );
    assert!(
        PrivateFundingFacts::from_validated(0, source, &wire, u128::MAX, 100, rules()).is_err()
    );
}

#[test]
fn every_truncation_unknown_version_and_oversized_fact_fail_before_allocating_unbounded_rows() {
    let (wire, source) = funding(true);
    let facts =
        PrivateFundingFacts::from_validated(10, source, &wire, u128::MAX, 100, rules()).unwrap();
    let bytes = facts.encode();
    for end in 0..bytes.len() {
        assert!(
            PrivateFundingFacts::decode(&bytes[..end], rules()).is_err(),
            "accepted prefix {end}"
        );
    }
    let mut changed = bytes.clone();
    changed.push(0);
    assert!(PrivateFundingFacts::decode(&changed, rules()).is_err());
    changed = bytes.clone();
    changed[1] = 2;
    assert!(PrivateFundingFacts::decode(&changed, rules()).is_err());
    assert!(PrivateFundingFacts::decode(&vec![0; MAX_FACT_BYTES + 1], rules()).is_err());
}

#[test]
fn registration_fee_boundary_and_wrong_canonical_frame_are_explicit() {
    let (wire, source) = funding(true);
    let mut facts =
        PrivateFundingFacts::from_validated(10, source, &wire, u128::MAX, 100, rules()).unwrap();
    assert!(
        facts
            .canonical_transaction(&wire.canonical_bytes(), rules())
            .is_err()
    );
    facts.fee_atoms = 101;
    assert!(PrivateFundingFacts::decode(&facts.encode(), rules()).is_err());
    facts.fee_atoms = 100;
    facts.source = PrivateFundingSource::Registration {
        frame_id: hash(11),
        authorization_id: hash(12),
        owner: SpendLock::BURN,
    };
    assert!(PrivateFundingFacts::decode(&facts.encode(), rules()).is_err());
}
