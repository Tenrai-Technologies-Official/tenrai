use super::*;
use crate::rocks::test_support::{remove_test_directory, test_directory};
use rocksdb::IteratorMode;

#[path = "test_fixtures.rs"]
mod fixtures;
use fixtures::*;

fn saved_records(store: &TraiDagStore) -> (Vec<u8>, Vec<u8>) {
    let column = store.cf(schema::CF_SIGNER_SAFETY).unwrap();
    (
        store
            .db
            .get_cf(&column, round_recovery_key(SIGNER, identity().chain_id()))
            .unwrap()
            .unwrap(),
        store
            .db
            .get_cf(&column, values_key(SIGNER, identity().chain_id()))
            .unwrap()
            .unwrap(),
    )
}

#[test]
fn protected_proofs_and_their_exact_checkpoint_survive_reopening() {
    let path = test_directory("protected-round-values-reopen");
    let fixture = Fixture::new();
    let locked = fixture.proof(7, 2, 0x11);
    let valid = fixture.proof(7, 3, 0x12);
    let state = fixture.state(7, 4, Some(&locked), Some(&valid));
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .store_round_recovery_with_values(
            SIGNER,
            &state,
            fixture.parent(7),
            &[valid.clone(), locked.clone()],
            limits(),
        )
        .unwrap();
    let before = saved_records(&store);
    drop(store);

    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(saved_records(&store), before);
    assert_eq!(
        store.round_recovery(SIGNER, state.context()).unwrap(),
        Some(state)
    );
    assert_eq!(
        store
            .protected_round_values(
                SIGNER,
                fixture.context(7),
                fixture.parent(7),
                &fixture.committee,
                limits(),
            )
            .unwrap(),
        vec![locked, valid]
    );
    drop(store);
    remove_test_directory(path);
}

#[test]
fn same_height_regressions_leave_both_durable_records_unchanged() {
    let path = test_directory("protected-round-values-regression");
    let fixture = Fixture::new();
    let locked = fixture.proof(7, 2, 0x13);
    let valid = fixture.proof(7, 3, 0x14);
    let conflicting = fixture.proof(7, 3, 0x15);
    let state = fixture.state(7, 7, Some(&locked), Some(&valid));
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .store_round_recovery_with_values(
            SIGNER,
            &state,
            fixture.parent(7),
            &[locked.clone(), valid.clone()],
            limits(),
        )
        .unwrap();
    let before = saved_records(&store);
    for (next, proofs) in [
        (
            fixture.state(7, 6, Some(&locked), Some(&valid)),
            vec![locked.clone(), valid.clone()],
        ),
        (fixture.state(7, 8, None, Some(&valid)), vec![valid.clone()]),
        (
            fixture.state(7, 8, Some(&locked), Some(&locked)),
            vec![locked.clone()],
        ),
        (
            fixture.state(7, 8, Some(&locked), Some(&conflicting)),
            vec![locked.clone(), conflicting],
        ),
        (fixture.state(7, 8, None, None), Vec::new()),
    ] {
        assert!(matches!(
            store.store_round_recovery_with_values(
                SIGNER,
                &next,
                fixture.parent(7),
                &proofs,
                limits(),
            ),
            Err(ProtectedRoundValueStoreError::Regression)
        ));
        assert_eq!(saved_records(&store), before);
    }
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(saved_records(&store), before);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn proofs_require_the_exact_context_and_authentic_prevote_quorum() {
    let fixture = Fixture::new();
    let proof = fixture.proof(7, 2, 0x16);
    let make = |context, parent, committee: &ActiveCommittee, envelope, certificate| {
        ProtectedRoundValueProof::new(context, parent, committee, envelope, certificate, limits())
    };
    for (context, parent) in [
        (RoundContext::new(hash(91), VERSION, 7), fixture.parent(7)),
        (
            RoundContext::new(identity().chain_id(), VERSION + 1, 7),
            fixture.parent(7),
        ),
        (fixture.context(8), fixture.parent(7)),
        (fixture.context(7), hash(92)),
    ] {
        assert!(matches!(
            make(
                context,
                parent,
                &fixture.committee,
                proof.envelope.clone(),
                proof.prevote.clone()
            ),
            Err(ProtectedRoundValueStoreError::WrongContext)
        ));
    }
    let other = Fixture::with_identity(identity(), 0x51);
    assert!(matches!(
        make(
            fixture.context(7),
            fixture.parent(7),
            &other.committee,
            proof.envelope.clone(),
            proof.prevote.clone()
        ),
        Err(ProtectedRoundValueStoreError::WrongContext)
    ));

    let mut signatures = proof.prevote.signatures().to_vec();
    signatures[0].signature[20] ^= 1;
    let bad_signature = Certificate::new(proof.prevote.body(), signatures).unwrap();
    assert!(matches!(
        make(
            fixture.context(7),
            fixture.parent(7),
            &fixture.committee,
            proof.envelope.clone(),
            bad_signature
        ),
        Err(ProtectedRoundValueStoreError::Certificate(_))
    ));
    let insufficient = fixture.certificate(proof.prevote.body(), 1);
    assert!(matches!(
        make(
            fixture.context(7),
            fixture.parent(7),
            &fixture.committee,
            proof.envelope.clone(),
            insufficient
        ),
        Err(ProtectedRoundValueStoreError::Certificate(
            CertificateError::InsufficientWeight
        ))
    ));
    let body = proof.prevote.body();
    let wrong_phase = fixture.certificate(
        VoteBody::new(
            body.chain_id(),
            body.protocol_version(),
            body.validator_set_id(),
            body.height(),
            body.view(),
            VotePhase::Precommit,
            body.value_digest(),
        ),
        2,
    );
    assert!(matches!(
        make(
            fixture.context(7),
            fixture.parent(7),
            &fixture.committee,
            proof.envelope.clone(),
            wrong_phase
        ),
        Err(ProtectedRoundValueStoreError::Certificate(
            CertificateError::UnexpectedVoteBody
        ))
    ));
    let mut encoded = proof.envelope.encode().unwrap();
    // The first encoded object is the fixed-size proposal, immediately after the version.
    encoded[2 + tenrai_traidag::PROPOSAL_BYTES - 1] ^= 1;
    let invalid_proposal = ProposalEnvelope::from_bytes(&encoded, limits()).unwrap();
    assert!(matches!(
        make(
            fixture.context(7),
            fixture.parent(7),
            &fixture.committee,
            invalid_proposal,
            proof.prevote
        ),
        Err(ProtectedRoundValueStoreError::Proposal(_))
    ));
}

#[test]
fn missing_duplicate_or_excess_proofs_cannot_change_the_checkpoint() {
    let path = test_directory("protected-round-values-cardinality");
    let fixture = Fixture::new();
    let proof = fixture.proof(7, 2, 0x17);
    let state = fixture.state(7, 3, Some(&proof), Some(&proof));
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .store_round_recovery_with_values(
            SIGNER,
            &state,
            fixture.parent(7),
            std::slice::from_ref(&proof),
            limits(),
        )
        .unwrap();
    let before = saved_records(&store);
    for proofs in [Vec::new(), vec![proof.clone(); 2], vec![proof.clone(); 3]] {
        assert!(
            store
                .store_round_recovery_with_values(
                    SIGNER,
                    &state,
                    fixture.parent(7),
                    &proofs,
                    limits(),
                )
                .is_err()
        );
        assert_eq!(saved_records(&store), before);
    }
    assert!(matches!(
        store.store_round_recovery_with_values(
            SIGNER,
            &state,
            hash(93),
            std::slice::from_ref(&proof),
            limits(),
        ),
        Err(ProtectedRoundValueStoreError::WrongContext)
    ));
    assert_eq!(saved_records(&store), before);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn replacing_heights_keeps_one_proof_record_and_loads_only_the_current_round() {
    let path = test_directory("protected-round-values-bounded");
    let fixture = Fixture::new();
    let store = TraiDagStore::open(&path, identity()).unwrap();
    for height in 7..=12 {
        let proof = fixture.proof(height, 0, height as u8 + 0x18);
        let state = fixture.state(height, 1, Some(&proof), Some(&proof));
        store
            .store_round_recovery_with_values(
                SIGNER,
                &state,
                fixture.parent(height),
                std::slice::from_ref(&proof),
                limits(),
            )
            .unwrap();
        let column = store.cf(schema::CF_SIGNER_SAFETY).unwrap();
        assert_eq!(
            store.db.iterator_cf(&column, IteratorMode::Start).count(),
            2
        );
        assert_eq!(
            store
                .protected_round_values(
                    SIGNER,
                    fixture.context(height),
                    fixture.parent(height),
                    &fixture.committee,
                    limits(),
                )
                .unwrap(),
            vec![proof]
        );
        if height > 7 {
            assert!(
                store
                    .protected_round_values(
                        SIGNER,
                        fixture.context(height - 1),
                        fixture.parent(height - 1),
                        &fixture.committee,
                        limits(),
                    )
                    .unwrap()
                    .is_empty()
            );
        }
    }
    let before = saved_records(&store);
    let old = fixture.proof(11, 1, 0x31);
    let state = fixture.state(11, 2, Some(&old), Some(&old));
    assert!(matches!(
        store.store_round_recovery_with_values(
            SIGNER,
            &state,
            fixture.parent(11),
            &[old],
            limits(),
        ),
        Err(ProtectedRoundValueStoreError::Regression)
    ));
    assert_eq!(saved_records(&store), before);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn a_failed_sync_leaves_the_old_checkpoint_and_proofs_together() {
    let path = test_directory("protected-round-values-sync-failure");
    let fixture = Fixture::new();
    let proof = fixture.proof(7, 2, 0x32);
    let state = fixture.state(7, 3, Some(&proof), Some(&proof));
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .store_round_recovery_with_values(
            SIGNER,
            &state,
            fixture.parent(7),
            std::slice::from_ref(&proof),
            limits(),
        )
        .unwrap();
    let before = saved_records(&store);
    let next = fixture.state(7, 4, Some(&proof), Some(&proof));
    crate::rocks::DURABILITY_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| Err(StoreError::DurabilityLockPoisoned)));
    });
    assert!(matches!(
        store.store_round_recovery_with_values(
            SIGNER,
            &next,
            fixture.parent(7),
            &[proof],
            limits(),
        ),
        Err(ProtectedRoundValueStoreError::Storage(_))
    ));
    assert_eq!(saved_records(&store), before);
    drop(store);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    assert_eq!(saved_records(&store), before);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn loaders_reject_missing_proofs_and_mismatched_atomic_records() {
    let path = test_directory("protected-round-values-load-integrity");
    let fixture = Fixture::new();
    let proof = fixture.proof(7, 2, 0x33);
    let state = fixture.state(7, 3, Some(&proof), Some(&proof));
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .store_round_recovery_with_values(
            SIGNER,
            &state,
            fixture.parent(7),
            std::slice::from_ref(&proof),
            limits(),
        )
        .unwrap();
    let load = || {
        store.protected_round_values(
            SIGNER,
            fixture.context(7),
            fixture.parent(7),
            &fixture.committee,
            limits(),
        )
    };
    let column = store.cf(schema::CF_SIGNER_SAFETY).unwrap();
    let key = values_key(SIGNER, identity().chain_id());
    store.db.delete_cf(&column, key).unwrap();
    assert!(matches!(
        load(),
        Err(ProtectedRoundValueStoreError::MissingProof)
    ));
    let absent = encode_values(&state, fixture.parent(7), &[], limits()).unwrap();
    store.db.put_cf(&column, key, absent).unwrap();
    assert!(matches!(
        load(),
        Err(ProtectedRoundValueStoreError::MissingProof)
    ));
    let other = fixture.state(7, 4, Some(&proof), Some(&proof));
    let mismatched = encode_values(&other, fixture.parent(7), &[proof], limits()).unwrap();
    store.db.put_cf(&column, key, &mismatched).unwrap();
    assert!(matches!(
        load(),
        Err(ProtectedRoundValueStoreError::WrongContext)
    ));
    assert_eq!(store.db.get_cf(&column, key).unwrap().unwrap(), mismatched);
    drop(column);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn the_proof_codec_rejects_truncation_lengths_versions_and_trailing_data() {
    let fixture = Fixture::new();
    let proof = fixture.proof(7, 2, 0x34);
    let state = fixture.state(7, 3, Some(&proof), Some(&proof));
    let encoded = encode_values(
        &state,
        fixture.parent(7),
        std::slice::from_ref(&proof),
        limits(),
    )
    .unwrap();
    let count_offset = 1 + 48 + 4 + round_recovery_record(&state).unwrap().len();
    let envelope_length = count_offset + 1;
    let certificate_length = envelope_length + 4 + proof.envelope.encode().unwrap().len();
    for length in [
        0,
        1,
        48,
        52,
        count_offset,
        envelope_length + 3,
        certificate_length + 3,
        encoded.len() - 1,
    ] {
        assert!(decode_values(&encoded[..length], &fixture.committee, limits()).is_err());
    }
    let mut malformed = encoded.clone();
    malformed[0] = 0xff;
    assert!(decode_values(&malformed, &fixture.committee, limits()).is_err());
    let mut excess = encoded.clone();
    excess[count_offset] = 3;
    assert!(matches!(
        decode_values(&excess, &fixture.committee, limits()),
        Err(ProtectedRoundValueStoreError::Limit)
    ));
    for offset in [1 + 48, envelope_length, certificate_length] {
        let mut oversized = encoded.clone();
        oversized[offset..offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_values(&oversized, &fixture.committee, limits()),
            Err(ProtectedRoundValueStoreError::Limit)
        ));
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_values(&trailing, &fixture.committee, limits()).is_err());
}

#[test]
fn foreign_store_contexts_cannot_replace_or_load_the_current_proofs() {
    let path = test_directory("protected-round-values-foreign-store");
    let fixture = Fixture::new();
    let proof = fixture.proof(7, 2, 0x35);
    let state = fixture.state(7, 3, Some(&proof), Some(&proof));
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .store_round_recovery_with_values(SIGNER, &state, fixture.parent(7), &[proof], limits())
        .unwrap();
    let before = saved_records(&store);
    let foreign_identity = crate::StoreIdentity::new(hash(91), hash(92), hash(93)).unwrap();
    let foreign = Fixture::with_identity(foreign_identity, 0x41);
    let foreign_proof = foreign.proof(7, 2, 0x36);
    let foreign_state = foreign.state(7, 4, Some(&foreign_proof), Some(&foreign_proof));
    assert!(matches!(
        store.store_round_recovery_with_values(
            SIGNER,
            &foreign_state,
            foreign.parent(7),
            &[foreign_proof],
            limits(),
        ),
        Err(ProtectedRoundValueStoreError::WrongContext)
    ));
    assert!(matches!(
        store.protected_round_values(
            SIGNER,
            foreign.context(7),
            foreign.parent(7),
            &foreign.committee,
            limits(),
        ),
        Err(ProtectedRoundValueStoreError::WrongContext)
    ));
    assert!(matches!(
        store.protected_round_values(
            SIGNER,
            fixture.context(7),
            hash(94),
            &fixture.committee,
            limits(),
        ),
        Err(ProtectedRoundValueStoreError::WrongContext)
    ));
    let changed = Fixture::with_identity(identity(), 0x51);
    assert!(matches!(
        store.protected_round_values(
            SIGNER,
            fixture.context(7),
            fixture.parent(7),
            &changed.committee,
            limits(),
        ),
        Err(ProtectedRoundValueStoreError::WrongContext)
    ));
    assert_eq!(saved_records(&store), before);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn encoded_proofs_must_be_unique_and_in_canonical_order() {
    let fixture = Fixture::new();
    let locked = fixture.proof(7, 2, 0x37);
    let valid = fixture.proof(7, 3, 0x38);
    let state = fixture.state(7, 4, Some(&locked), Some(&valid));
    let encoded = encode_values(
        &state,
        fixture.parent(7),
        &[locked.clone(), valid.clone()],
        limits(),
    )
    .unwrap();
    let count_offset = 1 + 48 + 4 + round_recovery_record(&state).unwrap().len();
    let prefix = &encoded[..=count_offset];
    let proof_bytes = |proof: &ProtectedRoundValueProof| {
        let mut bytes = Vec::new();
        for part in [proof.envelope.encode().unwrap(), proof.prevote.encode()] {
            bytes.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(&part);
        }
        bytes
    };
    let first = proof_bytes(&locked);
    let second = proof_bytes(&valid);
    for parts in [[&second, &first], [&first, &first]] {
        let mut malformed = prefix.to_vec();
        for part in parts {
            malformed.extend_from_slice(part);
        }
        assert!(matches!(
            decode_values(&malformed, &fixture.committee, limits()),
            Err(ProtectedRoundValueStoreError::MalformedRecord)
        ));
    }
}

#[test]
fn even_an_empty_protected_checkpoint_cannot_change_its_parent() {
    let path = test_directory("protected-round-values-empty-parent");
    let fixture = Fixture::new();
    let state = fixture.state(7, 0, None, None);
    let store = TraiDagStore::open(&path, identity()).unwrap();
    store
        .store_round_recovery_with_values(SIGNER, &state, fixture.parent(7), &[], limits())
        .unwrap();
    let before = saved_records(&store);
    assert!(
        store
            .store_round_recovery_with_values(SIGNER, &state, hash(95), &[], limits())
            .is_err()
    );
    assert_eq!(saved_records(&store), before);
    drop(store);
    remove_test_directory(path);
}

#[test]
fn an_identical_retry_still_establishes_a_durability_barrier() {
    let path = test_directory("protected-round-values-identical-sync");
    let fixture = Fixture::new();
    let proof = fixture.proof(7, 2, 0x39);
    let state = fixture.state(7, 3, Some(&proof), Some(&proof));
    let store = TraiDagStore::open(&path, identity()).unwrap();
    let save = || {
        store.store_round_recovery_with_values(
            SIGNER,
            &state,
            fixture.parent(7),
            std::slice::from_ref(&proof),
            limits(),
        )
    };
    save().unwrap();
    let before = saved_records(&store);
    crate::rocks::DURABILITY_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| Err(StoreError::DurabilityLockPoisoned)));
    });
    let retried = save();
    crate::rocks::DURABILITY_TEST_HOOK.with(|hook| drop(hook.borrow_mut().take()));
    assert!(matches!(
        retried,
        Err(ProtectedRoundValueStoreError::Storage(_))
    ));
    assert_eq!(saved_records(&store), before);
    save().unwrap();
    assert_eq!(saved_records(&store), before);
    drop(store);
    remove_test_directory(path);
}
