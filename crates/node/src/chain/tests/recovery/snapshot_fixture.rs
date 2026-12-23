use crate::StorageConfig;
use crate::chain::bootstrap::{ChainStore, ChainStoreError, StagedSnapshotRecovery};
use crate::chain::engine::CutEngine;
use std::path::Path;
use tenrai_traidag::{
    BootstrapContinuation, BootstrapContinuationLimits, BootstrapContinuationRecord,
    BootstrapContinuationRecordKind, Certificate, GenesisState, SnapshotSemanticLimits,
    SnapshotStateNodeLimits, TrustedFinalizedCheckpoint,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackageLimits, BootstrapBundlePackageMetadata, FinalizedStateLocator,
    LocalMaskedBootstrapBundlePackageStaging, RawCertifiedCutRecord, SnapshotExportLimits,
    SnapshotRestoreLimits,
};

fn semantic_limits() -> SnapshotSemanticLimits {
    SnapshotSemanticLimits::new(
        SnapshotStateNodeLimits::new(524_288, 256 * 1024 * 1024).unwrap(),
        256 * 1024 * 1024,
        524_288,
        524_288,
    )
    .unwrap()
}

fn export_limits() -> SnapshotExportLimits {
    SnapshotExportLimits::new(1, 256 * 1024 * 1024, 256 * 1024 * 1024, semantic_limits()).unwrap()
}

pub(crate) fn continuation_limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(64, 48, 8 * 1024 * 1024, 16 * 1024 * 1024).unwrap()
}

/// Starts `target_root` from a certified snapshot of the source's current head, as a fresh
/// node does, and returns the activated store.
pub(crate) fn restore_snapshot(
    source: &CutEngine,
    genesis_state: GenesisState,
    target_root: &Path,
    package_path: &Path,
    storage: StorageConfig,
) -> ChainStore {
    stage_snapshot(
        source,
        genesis_state,
        target_root,
        package_path,
        storage,
        |continuation| continuation,
    )
    .unwrap()
    .activate_at_snapshot()
    .unwrap()
}

/// Stages a snapshot of the source's head whose continuation `change` may alter on the way, as
/// a provider could.
pub(crate) fn stage_snapshot(
    source: &CutEngine,
    genesis_state: GenesisState,
    target_root: &Path,
    package_path: &Path,
    storage: StorageConfig,
    change: impl FnOnce(BootstrapContinuation) -> BootstrapContinuation,
) -> Result<StagedSnapshotRecovery, ChainStoreError> {
    stage_with_policy(
        source,
        genesis_state,
        target_root,
        package_path,
        storage,
        false,
        change,
    )
}

fn stage_with_policy(
    source: &CutEngine,
    genesis_state: GenesisState,
    target_root: &Path,
    package_path: &Path,
    storage: StorageConfig,
    preserve: bool,
    change: impl FnOnce(BootstrapContinuation) -> BootstrapContinuation,
) -> Result<StagedSnapshotRecovery, ChainStoreError> {
    let chain = source.chain();
    let (rules, genesis) = (chain.rules(), chain.genesis());
    let head = chain.finalized_head().unwrap();
    let store = chain.store();
    let artifact = store
        .export_finalized_snapshot(
            genesis,
            rules,
            FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root()),
            export_limits(),
        )
        .unwrap();
    let continuation = store
        .export_bootstrap_continuation_for_artifact(
            genesis,
            rules,
            &artifact,
            semantic_limits().state_nodes(),
            continuation_limits(),
        )
        .unwrap();
    let continuation = change((*continuation).clone());
    let package_limits = BootstrapBundlePackageLimits::new(
        SnapshotRestoreLimits::new(u16::MAX as usize, 256 * 1024 * 1024).unwrap(),
        continuation_limits(),
        512 * 1024 * 1024,
    )
    .unwrap();
    let mut staging = LocalMaskedBootstrapBundlePackageStaging::begin(
        package_path,
        [0x73; 32],
        genesis,
        rules,
        package_limits,
        BootstrapBundlePackageMetadata::new(
            artifact.manifest().encode(),
            continuation.encode().unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    for segment in artifact.segments() {
        let descriptor = artifact
            .manifest()
            .segments()
            .iter()
            .copied()
            .find(|descriptor| {
                descriptor.namespace() == segment.namespace()
                    && descriptor.index() == segment.index()
            })
            .unwrap();
        staging
            .write_segment(descriptor, segment.bytes().to_vec())
            .unwrap();
    }
    let package = staging.finish().unwrap();
    let mut session = ChainStore::begin_session(target_root, rules, genesis_state).unwrap();
    if preserve {
        session.require_preserved_snapshot_recovery_target()?;
        return session.stage_local_masked_peer_snapshot_package_preserving_active_store(
            storage,
            package,
            TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head),
            &[],
            semantic_limits(),
            None,
        );
    }
    session.stage_local_masked_peer_snapshot_package(
        storage,
        package,
        TrustedFinalizedCheckpoint::for_test(genesis.genesis_id(), head),
        &[],
        semantic_limits(),
        None,
    )
}

/// Breaks one signature in the certificate of every continuation cut; the cuts themselves stay
/// as they were.
pub(crate) fn forge_cut_certificates(continuation: BootstrapContinuation) -> BootstrapContinuation {
    let records = continuation
        .records()
        .iter()
        .map(|record| {
            if record.kind() != BootstrapContinuationRecordKind::CertifiedCut {
                return record.clone();
            }
            let cut = RawCertifiedCutRecord::decode(&record.value().unwrap(), 64, None).unwrap();
            let mut certificate = cut.certificate().encode();
            *certificate.last_mut().unwrap() ^= 1;
            let forged = RawCertifiedCutRecord::new(
                cut.candidate(),
                Certificate::from_bytes(&certificate, 64).unwrap(),
                cut.availability_receipt().clone(),
                cut.transition_proof().clone(),
                cut.parent_precommit_receipt().clone(),
            )
            .unwrap();
            BootstrapContinuationRecord::new(record.kind(), record.key().to_vec(), forged.encode())
        })
        .collect();
    BootstrapContinuation::new(records, continuation_limits()).unwrap()
}

#[test]
fn a_preserved_handoff_past_the_signer_journal_carries_it_whole() {
    use crate::chain::engine::tests::{directory, manifest, seats};
    use crate::chain::recovery_journal::RecoveryTarget;
    use tenrai_primitives::Hash384;
    use tenrai_traidag::{VoteBody, VotePhase, WorkBody, WorkHeader};
    use tenrai_traidag_storage::{SignerSafetyStoreError, VotedWorkError};

    let root = directory("preserved-handoff-from-genesis");
    let manifest = manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let chain = ChainStore::open(root.join("source"), &manifest).unwrap();
    let mut source = CutEngine::new(chain, seats()).unwrap();
    let signer = seats().remove(0).seed.public_key();
    // The source is past the 16-cut signing window of the old head.
    for _ in 0..18 {
        source.advance().unwrap();
    }
    let anchor = source.chain().finalized_head().unwrap();
    assert_eq!(anchor.height(), 18);
    // A vote the old journal holds above the anchor keeps its slot on the replacement.
    let vote = |value: u8| {
        VoteBody::new(
            anchor.chain_id(),
            1,
            Hash384([4; 48]),
            anchor.height() + 7,
            0,
            VotePhase::Prevote,
            Hash384([value; 48]),
        )
    };
    let no_work = || std::iter::empty::<(&WorkHeader, &WorkBody)>();

    for (mode, storage) in [
        ("full", StorageConfig::full(1).unwrap()),
        ("pruned", StorageConfig::pruned(1).unwrap()),
    ] {
        for validator in [false, true] {
            let path = root.join(format!("{mode}-{validator}"));
            let open = || ChainStore::open_with_storage_mode(&path, &manifest, storage).unwrap();
            let local = open();
            let previous = local.finalized_head().unwrap();
            assert_eq!(previous.height(), 0);
            let original = local.database_path().to_path_buf();
            if validator {
                local
                    .prepare_genesis_validator_signer_continuity(signer.as_bytes())
                    .unwrap();
                local.store().reserve_vote_body(0, vote(0x61)).unwrap();
                // Custody closed at 3, below the anchor the replacement starts from.
                local.store().prune_voted_work(3).unwrap();
                crate::note_signing_handover(&local, &path, signer.as_bytes()).unwrap();
                assert!(path.join("validator-signing-handover").is_file());
            }
            drop(local);

            // Until it activates, a staged replacement leaves the old store and its journal alone.
            let staged = stage_with_policy(
                &source,
                genesis.clone(),
                &path,
                &root.join(format!("package-{mode}-{validator}")),
                storage,
                true,
                |c| c,
            )
            .unwrap_or_else(|error| panic!("{mode}, validator={validator}: {error:?}"));
            assert!(staged.preserves_active_store());
            let (chain, activation) = staged.into_parts();
            assert_eq!(chain.finalized_head().unwrap(), anchor);
            drop(chain);
            activation.discard_preserved_recovery().unwrap();
            let reopened = open();
            assert_eq!(reopened.finalized_head().unwrap(), previous);
            assert_eq!(reopened.database_path(), original);
            assert_eq!(
                reopened
                    .store()
                    .has_validator_signer_continuity(signer.as_bytes())
                    .unwrap(),
                validator
            );
            drop(reopened);

            // The journal is copied when the replacement is authorized. A stop before the switch
            // leaves both stores; the resumed activation copies again and finds it all in place.
            let staged = stage_with_policy(
                &source,
                genesis.clone(),
                &path,
                &root.join(format!("package-{mode}-{validator}-activated")),
                storage,
                true,
                |c| c,
            )
            .unwrap();
            let (chain, mut activation) = staged.into_parts();
            activation
                .begin_catch_up(RecoveryTarget::from_head(anchor))
                .unwrap();
            activation.authorize_preserved_replacement(&chain).unwrap();
            drop((chain, activation));
            assert!(original.is_dir());
            let mut session = ChainStore::begin_session(&path, rules, genesis.clone()).unwrap();
            let (chain, mut activation) = session
                .resume_staged_snapshot_recovery(storage)
                .unwrap()
                .expect("the authorized replacement resumes")
                .into_parts();
            drop(session);
            activation.activate_for_chain(&chain).unwrap();
            if validator {
                assert!(matches!(
                    chain.store().record_voted_work(anchor.height(), no_work()),
                    Err(VotedWorkError::ClosedHeight)
                ));
            }
            chain
                .store()
                .record_voted_work(anchor.height() + 1, no_work())
                .unwrap();
            drop(chain);

            let replaced = open();
            assert_eq!(replaced.finalized_head().unwrap(), anchor);
            assert_ne!(replaced.database_path(), original);
            assert!(!original.exists());
            assert_eq!(
                replaced
                    .store()
                    .has_validator_signer_continuity(signer.as_bytes())
                    .unwrap(),
                validator
            );
            if validator {
                assert!(matches!(
                    replaced.store().reserve_vote_body(0, vote(0x62)),
                    Err(SignerSafetyStoreError::Equivocation)
                ));
                replaced.store().reserve_vote_body(0, vote(0x61)).unwrap();
                crate::finish_signing_handover(&replaced, &path, signer.as_bytes()).unwrap();
                assert!(!path.join("validator-signing-handover").exists());
            }
            println!("{mode}, validator={validator}: carried from 0 onto 18");
        }
    }
    drop(source);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_halted_validator_store_stays_in_place() {
    use crate::chain::bootstrap::SnapshotSlotError;
    use crate::chain::engine::tests::{directory, manifest, seats};
    use tenrai_traidag_storage::TraiDagStore;

    let root = directory("halted-validator-store");
    let manifest = manifest();
    let (_, genesis) = manifest.build().unwrap();
    let chain = ChainStore::open(root.join("source"), &manifest).unwrap();
    let mut source = CutEngine::new(chain, seats()).unwrap();
    for _ in 0..4 {
        source.advance().unwrap();
    }
    let signer = seats().remove(0).seed.public_key();
    let path = root.join("halted");
    let local = ChainStore::open(&path, &manifest).unwrap();
    local
        .prepare_genesis_validator_signer_continuity(signer.as_bytes())
        .unwrap();
    local.store().halt_finality_for_test().unwrap();
    let original = local.database_path().to_path_buf();
    drop(local);

    for (label, preserve) in [("explicit", false), ("preserved", true)] {
        let attempt = stage_with_policy(
            &source,
            genesis.clone(),
            &path,
            &root.join(format!("package-{label}")),
            StorageConfig::default(),
            preserve,
            |c| c,
        );
        match attempt {
            Err(ChainStoreError::SnapshotSlot(SnapshotSlotError::ValidatorJournalHalted)) => {}
            Err(error) if preserve => println!("{label}: refused before staging: {error}"),
            other => panic!(
                "{label}: the halted store must stay: {:?}",
                other.map(|_| ())
            ),
        }
        assert!(original.is_dir());
        assert!(TraiDagStore::holds_validator_recovery_state(&original).unwrap());
    }
    drop(source);
    let _ = std::fs::remove_dir_all(&root);
}

/// Every signing lock of a carried journal binds the key on the replacement, right after the switch
/// and again once it opens anew: consensus votes, availability votes and proposals, the
/// availability view floor, and custody above the new head.
#[test]
fn every_signing_lock_of_a_carried_journal_binds_the_replacement() {
    use crate::chain::engine::tests::{directory, manifest, seats};
    use crate::chain::recovery_journal::RecoveryTarget;
    use tenrai_primitives::{Hash384, SpendLock};
    use tenrai_traidag::{
        AVAILABILITY_DESCRIPTOR_BYTES, AvailabilityBatchLimits, AvailabilityDescriptor,
        AvailabilityOutcome, AvailabilityOutcomeContext, AvailabilityVoteBody,
        AvailabilityVotePhase, ParentSet, RoundContext, RoundRecoveryState, VoteBody, VotePhase,
        WorkBody, WorkHeader,
    };
    use tenrai_traidag_storage::{
        AvailabilityProposalIntentSlot, AvailabilitySignerSafetyStoreError, SignerSafetyStoreError,
        TraiDagStore, VotedWorkError,
    };

    let hash = |marker: u8| Hash384([marker; 48]);
    let root = directory("carried-journal-locks");
    let manifest = manifest();
    let (rules, genesis) = manifest.build().unwrap();
    let chain = ChainStore::open(root.join("source"), &manifest).unwrap();
    let mut source = CutEngine::new(chain, seats()).unwrap();
    for _ in 0..18 {
        source.advance().unwrap();
    }
    let anchor = source.chain().finalized_head().unwrap();
    let chain_id = anchor.chain_id();
    let signer = seats().remove(0).seed.public_key();

    let vote = |value: u8| {
        VoteBody::new(
            chain_id,
            1,
            hash(4),
            anchor.height() + 7,
            0,
            VotePhase::Prevote,
            hash(value),
        )
    };
    let proposal_body = |value| {
        tenrai_traidag::ProposalBody::new(
            chain_id,
            1,
            hash(4),
            anchor.height() + 7,
            0,
            hash(value),
            None,
            Hash384::ZERO,
        )
        .unwrap()
    };
    let target = anchor.height() + 3;
    let rule_set = || rules.id_at(target);
    let outcome = |marker: u8| {
        let mut bytes = [0_u8; AVAILABILITY_DESCRIPTOR_BYTES];
        bytes[0..48].copy_from_slice(hash(marker).as_bytes());
        bytes[48..96].copy_from_slice(hash(marker.wrapping_add(10)).as_bytes());
        bytes[96..104].copy_from_slice(&9_u64.to_be_bytes());
        bytes[104..152].copy_from_slice(hash(marker.wrapping_add(20)).as_bytes());
        bytes[152..160].copy_from_slice(&10_u64.to_be_bytes());
        bytes[160..168].copy_from_slice(&1_u64.to_be_bytes());
        bytes[168..176].copy_from_slice(&1_u64.to_be_bytes());
        bytes[176..180].copy_from_slice(&1_u32.to_be_bytes());
        AvailabilityOutcome::new(
            AvailabilityOutcomeContext::new(
                chain_id,
                rule_set().protocol_version,
                rule_set().params_hash,
                target - 1,
                hash(5),
                hash(6),
                hash(7),
                hash(4),
                target,
            ),
            vec![AvailabilityDescriptor::from_bytes(&bytes).unwrap()],
            AvailabilityBatchLimits {
                max_entries: 4,
                max_encoded_bytes: 4,
                max_logical_mass: 4,
                max_authorizations: 4,
            },
        )
        .unwrap()
    };
    let availability_vote = |outcome: &AvailabilityOutcome, view: u64| {
        let context = outcome.context();
        AvailabilityVoteBody::new(
            context.chain_id(),
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            context.target_height(),
            view,
            AvailabilityVotePhase::Precommit,
            outcome.id(),
        )
    };
    let (signed, rival) = (outcome(7), outcome(8));
    let context = signed.context();
    let proposal = AvailabilityProposalIntentSlot::from_context(context, 40);
    let execution = rules.at(anchor.height() + 1).execution_rules();
    let work = |marker: u8| {
        let body = WorkBody::new(
            ParentSet::new(Vec::new()).unwrap(),
            Vec::new(),
            execution.work_body(),
        )
        .unwrap();
        let header = WorkHeader::new(
            execution.chain_id(),
            hash(marker),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            execution.work_mass().payload_mass(&body).unwrap(),
            SpendLock::key_mldsa65([32; 40]).unwrap(),
            [marker; 32],
            [34; 32],
        )
        .unwrap();
        (header, body)
    };
    let (done, open_work) = (work(40), work(41));

    let check = |store: &TraiDagStore| {
        assert!(matches!(
            store.reserve_proposal_body(0, proposal_body(0x62)),
            Err(tenrai_traidag_storage::ValidatorJournalError::ProposalEquivocation)
        ));
        store.reserve_proposal_body(0, proposal_body(0x61)).unwrap();
        assert!(matches!(
            store.reserve_vote_body(0, vote(0x62)),
            Err(SignerSafetyStoreError::Equivocation)
        ));
        store.reserve_vote_body(0, vote(0x61)).unwrap();
        assert!(matches!(
            store.reserve_availability_vote(rule_set(), 1, &rival, availability_vote(&rival, 40)),
            Err(AvailabilitySignerSafetyStoreError::Equivocation)
        ));
        store
            .reserve_availability_vote(rule_set(), 1, &signed, availability_vote(&signed, 40))
            .unwrap();
        assert!(matches!(
            store.reserve_availability_proposal(rule_set(), 1, proposal, b"changed"),
            Err(AvailabilitySignerSafetyStoreError::ProposalEquivocation)
        ));
        store
            .reserve_availability_proposal(rule_set(), 1, proposal, b"carried")
            .unwrap();
        assert!(matches!(
            store.reserve_availability_vote(rule_set(), 1, &signed, availability_vote(&signed, 2)),
            Err(AvailabilitySignerSafetyStoreError::StaleView)
        ));
        assert_eq!(
            store
                .voted_work(anchor.height() + 1, execution.work_body())
                .unwrap(),
            vec![open_work.clone()]
        );
        assert!(
            store
                .voted_work(10, execution.work_body())
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            store.record_voted_work(anchor.height(), [(&done.0, &done.1)]),
            Err(VotedWorkError::ClosedHeight)
        ));
        store
            .record_voted_work(anchor.height() + 1, [(&open_work.0, &open_work.1)])
            .unwrap();
    };

    let path = root.join("validator");
    for (mode, storage) in [
        ("full", StorageConfig::full(1).unwrap()),
        ("pruned", StorageConfig::pruned(1).unwrap()),
        (
            "archive",
            StorageConfig {
                mode: crate::StorageMode::Archive,
                ..StorageConfig::default()
            },
        ),
    ] {
        let path = path.join(mode);
        let open = || ChainStore::open_with_storage_mode(&path, &manifest, storage).unwrap();
        let local = open();
        let original = local.database_path().to_path_buf();
        local
            .prepare_genesis_validator_signer_continuity(signer.as_bytes())
            .unwrap();
        let store = local.store();
        store.reserve_proposal_body(0, proposal_body(0x61)).unwrap();
        store.reserve_vote_body(0, vote(0x61)).unwrap();
        store
            .reserve_availability_vote(rule_set(), 1, &signed, availability_vote(&signed, 40))
            .unwrap();
        store
            .reserve_availability_proposal(rule_set(), 1, proposal, b"carried")
            .unwrap();
        store
            .store_round_recovery(
                1,
                &RoundRecoveryState::new(
                    RoundContext::new(chain_id, rule_set().protocol_version, target),
                    context.validator_set_id(),
                    64,
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                ),
            )
            .unwrap();
        store
            .prune_availability_intents_before_view(rule_set(), 1, context, 33, 96)
            .unwrap();
        store.record_voted_work(10, [(&done.0, &done.1)]).unwrap();
        store
            .record_voted_work(anchor.height() + 1, [(&open_work.0, &open_work.1)])
            .unwrap();
        drop(local);

        let (chain, mut activation) = stage_with_policy(
            &source,
            genesis.clone(),
            &path,
            &root.join(format!("package-{mode}")),
            storage,
            true,
            |c| c,
        )
        .unwrap()
        .into_parts();
        activation
            .begin_catch_up(RecoveryTarget::from_head(anchor))
            .unwrap();
        activation.authorize_preserved_replacement(&chain).unwrap();
        activation.activate_for_chain(&chain).unwrap();
        check(chain.store());
        drop(chain);

        let replaced = open();
        assert_ne!(replaced.database_path(), original);
        let restarted = CutEngine::new(replaced, seats()).unwrap();
        check(restarted.chain().store());
        drop(restarted);
    }
    drop(source);
    let _ = std::fs::remove_dir_all(&root);
}
