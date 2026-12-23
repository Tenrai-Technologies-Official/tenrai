use super::*;
use crate::snapshot_room::SnapshotRoom;
use tenrai_primitives::params::node::DISK_HARD_FREE_BYTES;

impl ChainStoreSession {
    pub(crate) fn matches_target(&self, rules: RuleSchedule, genesis: &GenesisState) -> bool {
        self.rules == rules && self.genesis.descriptor() == genesis.descriptor()
    }

    /// Ensures peer recovery cannot replace an existing local chain database.
    pub(crate) fn require_fresh_bootstrap_target(&self) -> Result<(), ChainStoreError> {
        self.store_lock()?;
        snapshot_slot::require_fresh_bootstrap_target(&self.data_dir)?;
        Ok(())
    }

    /// Distinguishes a recoverable journal from an existing active database.
    pub(crate) fn automatic_snapshot_recovery_target(
        &self,
    ) -> Result<AutomaticSnapshotRecoveryTarget, ChainStoreError> {
        self.store_lock()?;
        if let Some(journal) = snapshot_slot::read_recovery_journal(
            &self.data_dir,
            self.genesis.descriptor(),
            self.rules,
        )? {
            if journal.preserves_active_store() && journal.preserved_activation_authorized() {
                return Ok(AutomaticSnapshotRecoveryTarget::Resume);
            }
            snapshot_slot::reject_preserved_recovery_activation(
                &self.data_dir,
                self.genesis.descriptor(),
                Some(journal),
                None,
            )?;
            if !journal.preserves_active_store() {
                return Ok(AutomaticSnapshotRecoveryTarget::Resume);
            }
            match snapshot_slot::discard_incomplete_preserved_recovery(
                &self.data_dir,
                self.genesis.descriptor(),
                self.rules,
            ) {
                Ok(true) => {}
                Ok(false) | Err(SnapshotSlotError::RecoveryInProgress) => {
                    return Ok(AutomaticSnapshotRecoveryTarget::Resume);
                }
                Err(error) => {
                    if snapshot_slot::resolve_active_store(
                        &self.data_dir,
                        self.genesis.descriptor(),
                        self.rules,
                    )
                    .is_ok()
                    {
                        return Ok(AutomaticSnapshotRecoveryTarget::ExistingRecoveryPending);
                    }
                    return Err(error.into());
                }
            }
        }
        match snapshot_slot::require_fresh_bootstrap_target(&self.data_dir) {
            Ok(()) => Ok(AutomaticSnapshotRecoveryTarget::Fresh),
            Err(SnapshotSlotError::BootstrapTargetNotFresh) => {
                Ok(AutomaticSnapshotRecoveryTarget::Existing)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Checks that an explicit recovery can reserve an inactive snapshot slot.
    pub(crate) fn require_peer_snapshot_recovery_target(&self) -> Result<(), ChainStoreError> {
        self.store_lock()?;
        snapshot_slot::require_peer_snapshot_recovery_target(
            &self.data_dir,
            self.genesis.descriptor(),
            self.rules,
        )?;
        Ok(())
    }

    /// Allows an automatic Pruned-node replacement while retaining its old active store.
    pub(crate) fn require_preserved_snapshot_recovery_target(&self) -> Result<(), ChainStoreError> {
        self.store_lock()?;
        snapshot_slot::require_preserved_recovery_target(
            &self.data_dir,
            self.genesis.descriptor(),
            self.rules,
        )?;
        Ok(())
    }

    /// Reports a preserved replacement that must resume before opening the old store.
    pub(crate) fn has_authorized_preserved_snapshot_recovery(
        &self,
    ) -> Result<bool, ChainStoreError> {
        self.store_lock()?;
        Ok(snapshot_slot::read_recovery_journal(
            &self.data_dir,
            self.genesis.descriptor(),
            self.rules,
        )?
        .is_some_and(|journal| {
            journal.preserves_active_store() && journal.preserved_activation_authorized()
        }))
    }

    /// Hands a checked download back to its download folder from a slot no journal owns, as a
    /// crash or a failed install left it. Runs before a start measures or stages anything.
    pub(crate) fn return_moved_package(&self) -> Result<bool, ChainStoreError> {
        self.store_lock()?;
        Ok(snapshot_slot::return_moved_package(&self.data_dir)?)
    }

    /// Removes an unfinished preserved replacement before a fresh handoff.
    pub(crate) fn discard_incomplete_preserved_snapshot_recovery(
        &self,
    ) -> Result<bool, ChainStoreError> {
        self.store_lock()?;
        Ok(snapshot_slot::discard_incomplete_preserved_recovery(
            &self.data_dir,
            self.genesis.descriptor(),
            self.rules,
        )?)
    }

    /// Opens the active store while keeping this session's directory lease.
    pub(crate) fn open(
        &mut self,
        storage_config: StorageConfig,
    ) -> Result<ChainStore, ChainStoreError> {
        self.activate_checked_history(storage_config)?;
        let data_dir = self.data_dir.clone();
        let rules = self.rules;
        let genesis = self.genesis.clone();
        let persistence_mask_key = self.persistence_mask_key.copy_bytes();
        let genesis_descriptor = genesis.descriptor();
        let data_directory_lock = self.store_lock()?;
        if let Err(error) = snapshot_slot::reclaim_unnamed_slots(&data_dir) {
            tracing::warn!(%error, "what a restore left behind stays on disk");
        }
        let target = snapshot_slot::resolve_active_store(&data_dir, genesis_descriptor, rules)?;
        let recovered_slot = match target {
            ActiveStoreTarget::Main => None,
            ActiveStoreTarget::Recovered(slot) => Some(slot),
        };
        let chain = ChainStore::open_from_genesis_at_path(
            &data_dir,
            target,
            rules,
            genesis,
            storage_config,
            persistence_mask_key,
            data_directory_lock,
        )?;
        if let Some(slot) = recovered_slot {
            snapshot_slot::preserve_replacement_journal(&data_dir, slot, &chain)?;
            snapshot_slot::activate_store_retirement(&data_dir, genesis_descriptor, rules, slot)?;
            snapshot_slot::finish_recovery_activation(
                &data_dir,
                genesis_descriptor,
                rules,
                slot,
                chain.finalized_head()?,
            )?;
            let _ =
                snapshot_slot::finish_store_retirement(&data_dir, genesis_descriptor, rules, slot)?;
        }
        self.finish_store_open(chain)
    }

    /// Completes journal cleanup after selector publication survived a restart.
    pub(crate) fn open_completed_snapshot_activation(
        &mut self,
        storage_config: StorageConfig,
    ) -> Result<Option<ChainStore>, ChainStoreError> {
        let Some(journal) = snapshot_slot::read_recovery_journal(
            &self.data_dir,
            self.genesis.descriptor(),
            self.rules,
        )?
        else {
            return Ok(None);
        };
        if journal.phase() != RecoveryPhase::Activating {
            return Ok(None);
        }
        match snapshot_slot::resolve_active_store(
            &self.data_dir,
            self.genesis.descriptor(),
            self.rules,
        ) {
            Ok(ActiveStoreTarget::Recovered(slot)) if slot.id() == journal.slot_id() => {
                self.open(storage_config).map(Some)
            }
            Ok(ActiveStoreTarget::Main | ActiveStoreTarget::Recovered(_)) => Ok(None),
            // Recovery selects the staged slot only when it resumes.
            Err(SnapshotSlotError::RecoveryInProgress) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Installs a verified peer snapshot while the data directory remains exclusive.
    pub(crate) fn restore_from_verified_snapshot(
        &mut self,
        storage_config: StorageConfig,
        recovery: VerifiedBootstrapRecovery,
    ) -> Result<ChainStore, ChainStoreError> {
        self.stage_verified_snapshot(storage_config, recovery)?
            .activate_at_snapshot()
    }

    /// Opens a verified peer snapshot without publishing its slot.
    pub(crate) fn stage_verified_snapshot(
        &mut self,
        storage_config: StorageConfig,
        recovery: VerifiedBootstrapRecovery,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        let persistence_mask_key = self.persistence_mask_key.copy_bytes();
        self.stage_recovered_install(storage_config, false, move |slot_path, rules, genesis| {
            let nodes = GenesisStateNodes::new(genesis.nodes().to_vec())?;
            Ok(
                TraiDagStore::restore_verified_snapshot_to_fresh_path_masked(
                    slot_path,
                    rules,
                    genesis.bundle(),
                    &nodes,
                    recovery,
                    persistence_mask_key,
                )?,
            )
        })
    }

    /// Takes a package down the path of a peer's: checked into a sink in the new slot, installed
    /// from there.
    #[cfg(test)]
    pub(crate) fn stage_snapshot_package_for_test(
        &mut self,
        storage_config: StorageConfig,
        package: &tenrai_traidag_storage::BootstrapBundlePackage,
        checkpoint: TrustedFinalizedCheckpoint,
        semantic_limits: SnapshotSemanticLimits,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        self.stage_peer_snapshot_stream_with_active_store_policy(
            storage_config,
            false,
            None,
            |sink| {
                package
                    .verify_into_sink(checkpoint, &[], semantic_limits, sink)
                    .map(|verified| (verified, None))
                    .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))
            },
        )
    }

    /// The same for a node that already holds a state, which stays selected until activation.
    #[cfg(test)]
    pub(crate) fn stage_snapshot_package_preserving_for_test(
        &mut self,
        storage_config: StorageConfig,
        package: &tenrai_traidag_storage::BootstrapBundlePackage,
        checkpoint: TrustedFinalizedCheckpoint,
        semantic_limits: SnapshotSemanticLimits,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        self.stage_peer_snapshot_stream_with_active_store_policy(
            storage_config,
            true,
            None,
            |sink| {
                package
                    .verify_into_sink(checkpoint, &[], semantic_limits, sink)
                    .map(|verified| (verified, None))
                    .map_err(|error| ChainStoreError::DataDirectory(error.to_string()))
            },
        )
    }

    /// Stages a masked local peer cache without creating a portable package copy.
    pub(crate) fn stage_local_masked_peer_snapshot_package(
        &mut self,
        storage_config: StorageConfig,
        package: LocalMaskedBootstrapBundlePackage,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        semantic_limits: SnapshotSemanticLimits,
        walked: Option<WalkedBridges>,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        self.stage_local_masked_peer_snapshot_package_with_active_store_policy(
            storage_config,
            package,
            (checkpoint, committees, semantic_limits),
            false,
            walked,
        )
    }

    /// Stages a masked local peer cache while retaining the active store until activation.
    pub(crate) fn stage_local_masked_peer_snapshot_package_preserving_active_store(
        &mut self,
        storage_config: StorageConfig,
        package: LocalMaskedBootstrapBundlePackage,
        checkpoint: TrustedFinalizedCheckpoint,
        committees: &[ActiveCommittee],
        semantic_limits: SnapshotSemanticLimits,
        walked: Option<WalkedBridges>,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        self.stage_local_masked_peer_snapshot_package_with_active_store_policy(
            storage_config,
            package,
            (checkpoint, committees, semantic_limits),
            true,
            walked,
        )
    }

    fn stage_local_masked_peer_snapshot_package_with_active_store_policy(
        &mut self,
        storage_config: StorageConfig,
        package: LocalMaskedBootstrapBundlePackage,
        trust: (
            TrustedFinalizedCheckpoint,
            &[ActiveCommittee],
            SnapshotSemanticLimits,
        ),
        preserve_active_store: bool,
        walked: Option<WalkedBridges>,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        let (checkpoint, committees, semantic_limits) = trust;
        let staged = self.stage_peer_snapshot_stream_with_active_store_policy(
            storage_config,
            preserve_active_store,
            walked,
            move |sink| {
                let local_read_failure = sink.local_read_failure();
                let verified =
                    package.verify_into_sink(checkpoint, committees, semantic_limits, sink);
                // A failure of this machine, such as a full disk, says nothing about the package:
                // it stays for the next start. Only a package that failed its checks goes.
                if local_read_failure.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(RocksSnapshotStateNodeSinkError::LocalReadFailure.into());
                }
                match verified {
                    Ok(recovery) => Ok((recovery, Some(package))),
                    Err(error) if error.is_local_failure() => Err(error.into()),
                    Err(error) => {
                        package.discard()?;
                        Err(error.into())
                    }
                }
            },
        )?;
        // The journal names the slot now. The download's binding and walk stayed for a start after
        // a crash before it.
        if let Err(error) = crate::p2p::bootstrap_client::discard_download_stages(&self.data_dir) {
            tracing::warn!(%error, "what the finished snapshot download left behind stays on disk");
        }
        Ok(staged)
    }

    fn stage_peer_snapshot_stream_with_active_store_policy(
        &mut self,
        storage_config: StorageConfig,
        preserve_active_store: bool,
        walked: Option<WalkedBridges>,
        verify: impl FnOnce(
            RocksSnapshotStateNodeSink,
        ) -> Result<
            (
                VerifiedBootstrapRecoveryStream<RocksSnapshotStateNodeSink>,
                Option<LocalMaskedBootstrapBundlePackage>,
            ),
            ChainStoreError,
        >,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        let persistence_mask_key = self.persistence_mask_key.copy_bytes();
        let data_dir = self.data_dir.clone();
        self.stage_recovered_install(
            storage_config,
            preserve_active_store,
            move |slot_path, rules, genesis| {
                let installation: Result<TraiDagStore, ChainStoreError> = (|| {
                    let sink_path = slot_path.join(SNAPSHOT_STATE_NODE_SINK_DIRECTORY);
                    let sink = RocksSnapshotStateNodeSink::create_with_mask_key(
                        &sink_path,
                        RocksSnapshotStateNodeSinkLimits::default(),
                        persistence_mask_key,
                    )?;
                    tracing::info!("checking the snapshot package and staging its state");
                    let (verified, package) = verify(sink)?;
                    let recovery = verified.into_parts();
                    let nodes = GenesisStateNodes::new(genesis.nodes().to_vec())?;
                    let restored = (|| -> Result<TraiDagStore, ChainStoreError> {
                        let state = recovery
                            .state_nodes
                            .node_bytes()?
                            .saturating_add(recovery.continuation.stored_cut_bytes());
                        let count = recovery.state_nodes.node_count()?;
                        SnapshotRoom::install(state, count, DISK_HARD_FREE_BYTES)
                            .require_on(slot_path)?;
                        let started = std::time::Instant::now();
                        tracing::info!(
                            height = recovery.head.height(),
                            "writing the checked snapshot state into the store"
                        );
                        let store =
                            TraiDagStore::restore_verified_snapshot_stream_to_fresh_path_masked(
                                slot_path,
                                rules,
                                genesis.bundle(),
                                &nodes,
                                &recovery,
                                persistence_mask_key,
                            )?;
                        tracing::info!(
                            height = recovery.head.height(),
                            seconds = started.elapsed().as_secs(),
                            "the checked snapshot state is in the store"
                        );
                        Ok(store)
                    })();
                    let sink_cleanup = recovery.state_nodes.close_and_remove();
                    match (restored, sink_cleanup) {
                        (Ok(store), Ok(())) => {
                            if let Some(package) = package {
                                let root = package.root().to_owned();
                                let manifest = package.manifest().commitment();
                                let continuation = package.continuation().commitment();
                                // Windows cannot move the directory while either reader holds the file.
                                drop(recovery.continuation);
                                drop(package);
                                snapshot_slot::move_package_into_slot(&data_dir, slot_path, &root)?;
                                store
                                    .record_imported_package(
                                        recovery.head.height(),
                                        manifest,
                                        continuation,
                                    )
                                    .map_err(|error| {
                                        ChainStoreError::DataDirectory(error.to_string())
                                    })?;
                            }
                            if let Some(walked) = walked {
                                walked.into_store(&store, rules, genesis.descriptor())?;
                            }
                            Ok(store)
                        }
                        (Ok(_), Err(error)) => Err(error.into()),
                        (Err(error), _) => Err(error),
                    }
                })();
                installation
            },
        )
    }

    /// Installs a verified local retention snapshot without releasing the lease.
    pub(crate) fn restore_from_verified_local_snapshot(
        &mut self,
        storage_config: StorageConfig,
        recovery: VerifiedLocalSnapshotRecovery,
    ) -> Result<ChainStore, ChainStoreError> {
        self.stage_verified_local_snapshot(storage_config, recovery)?
            .activate_at_snapshot()
    }

    /// Opens a locally verified retention snapshot without publishing its slot.
    pub(crate) fn stage_verified_local_snapshot(
        &mut self,
        storage_config: StorageConfig,
        recovery: VerifiedLocalSnapshotRecovery,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        let persistence_mask_key = self.persistence_mask_key.copy_bytes();
        self.stage_recovered_install(storage_config, false, move |slot_path, rules, genesis| {
            let nodes = GenesisStateNodes::new(genesis.nodes().to_vec())?;
            Ok(
                TraiDagStore::restore_verified_local_snapshot_to_fresh_path_masked(
                    slot_path,
                    rules,
                    genesis.bundle(),
                    &nodes,
                    recovery,
                    persistence_mask_key,
                )?,
            )
        })
    }

    fn stage_recovered_install(
        &mut self,
        storage_config: StorageConfig,
        preserve_active_store: bool,
        install: impl FnOnce(
            &Path,
            RuleSchedule,
            &GenesisState,
        ) -> Result<TraiDagStore, ChainStoreError>,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        require_snapshot_recovery_storage(storage_config)?;
        let data_dir = self.data_dir.clone();
        let rules = self.rules;
        let genesis = self.genesis.clone();
        let persistence_mask_key = self.persistence_mask_key.copy_bytes();
        let data_directory_lock = self.store_lock()?;
        let mut reservation = snapshot_slot::RecoveredSlotReservation::reserve(&data_dir)?;
        let result: Result<(ChainStore, RecoveredSlot), ChainStoreError> = (|| {
            let slot_path = reservation.database_path();
            let restored = install(&slot_path, rules, &genesis)?;
            let marker = restored
                .recovered_snapshot_marker()?
                .ok_or(SnapshotSlotError::MarkerMissing)?;
            drop(restored);
            let slot = RecoveredSlot::bind(reservation.id(), genesis.descriptor(), marker)?;
            let chain = ChainStore::open_from_genesis_at_path(
                &data_dir,
                ActiveStoreTarget::Recovered(slot),
                rules,
                genesis,
                storage_config,
                persistence_mask_key,
                data_directory_lock,
            )?;
            tenrai_traidag_storage::crash_point("slot-opened");
            Ok((chain, slot))
        })();
        match result {
            Ok((chain, slot)) => {
                self.stage_recovered_chain(reservation, slot, chain, preserve_active_store)
            }
            Err(error) => {
                reservation.cleanup()?;
                Err(error)
            }
        }
    }

    /// Reopens an unselected peer-snapshot slot after an interrupted recovery.
    pub(crate) fn resume_staged_snapshot_recovery(
        &mut self,
        storage_config: StorageConfig,
    ) -> Result<Option<StagedSnapshotRecovery>, ChainStoreError> {
        require_snapshot_recovery_storage(storage_config)?;
        let data_dir = self.data_dir.clone();
        let rules = self.rules;
        let genesis = self.genesis.clone();
        let Some(resumed) =
            snapshot_slot::resume_staged_recovery(&data_dir, genesis.descriptor(), rules)?
        else {
            return Ok(None);
        };
        let (journal, reservation, slot) = resumed.into_parts();
        let persistence_mask_key = self.persistence_mask_key.copy_bytes();
        let data_directory_lock = self.store_lock()?;
        let chain = ChainStore::open_from_genesis_at_path(
            &data_dir,
            ActiveStoreTarget::Recovered(slot),
            rules,
            genesis,
            storage_config,
            persistence_mask_key,
            data_directory_lock,
        )?;
        // A certified tail can be installed before the journal records its target.
        // Opening the slot with the original anchor verifies that it still contains that anchor.
        if journal.phase() == RecoveryPhase::Restoring {
            let head = chain.finalized_head()?;
            let anchor = FinalizedHead::decode_record(&journal.anchor_head_record())
                .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)?;
            if head.height() < anchor.height()
                || (head.height() == anchor.height() && head.cut_id() != anchor.cut_id())
            {
                return Err(ChainStoreError::SnapshotRecoveryTargetMismatch);
            }
        }
        let chain = self.finish_store_open(chain)?;
        Ok(Some(StagedSnapshotRecovery {
            chain,
            activation: SnapshotRecoveryActivation {
                data_dir,
                genesis: self.genesis.descriptor(),
                rules: self.rules,
                reservation,
                slot,
                journal,
            },
        }))
    }

    pub(super) fn store_lock(
        &self,
    ) -> Result<Arc<snapshot_slot::DataDirectoryLock>, ChainStoreError> {
        self.data_directory_lock
            .as_ref()
            .map(Arc::clone)
            .ok_or(ChainStoreError::SessionStoreOpened)
    }

    fn stage_recovered_chain(
        &mut self,
        mut reservation: snapshot_slot::RecoveredSlotReservation,
        slot: RecoveredSlot,
        chain: ChainStore,
        preserve_active_store: bool,
    ) -> Result<StagedSnapshotRecovery, ChainStoreError> {
        let (genesis, rules) = (self.genesis.descriptor(), self.rules);
        let signer_head =
            match snapshot_slot::replacement_journal_head(&self.data_dir, genesis, slot) {
                Ok(head) => head,
                Err(error) => {
                    drop(chain);
                    reservation.cleanup()?;
                    return Err(error.into());
                }
            };
        let mut journal = match if preserve_active_store {
            snapshot_slot::new_preserved_recovery_journal(
                slot.id(),
                genesis,
                rules,
                slot.recovery_head_record(),
                slot.manifest_commitment(),
            )
        } else {
            snapshot_slot::new_recovery_journal(
                slot.id(),
                genesis,
                rules,
                slot.recovery_head_record(),
                slot.manifest_commitment(),
            )
        } {
            Ok(journal) => journal,
            Err(error) => {
                reservation.cleanup()?;
                return Err(error.into());
            }
        };
        if let Some(head) = signer_head {
            let anchor = chain.finalized_head()?;
            // A journal below the anchor moves whole onto the replacement when it activates. One
            // at or above it waits until the replacement reaches its head, at most an epoch on.
            if head.height() >= anchor.height() {
                let permitted_span = rules.at(head.height()).epoch_rules().cuts_per_epoch();
                if head
                    .height()
                    .checked_sub(anchor.height())
                    .is_none_or(|span| span > permitted_span)
                    || (head.height() == anchor.height() && head.encode() != anchor.encode())
                {
                    drop(chain);
                    reservation.cleanup()?;
                    return Err(SnapshotSlotError::ValidatorJournalPreservationRequired.into());
                }
                journal = journal
                    .catching_up(RecoveryTarget::new(head.height(), head.cut_id()))
                    .map_err(|_| ChainStoreError::SnapshotRecoveryTargetMismatch)?;
            }
        }
        if let Err(error) =
            snapshot_slot::write_recovery_journal(&self.data_dir, genesis, rules, journal)
        {
            // The replacement may already be visible.
            reservation.retain_for_recovery();
            return Err(error.into());
        }
        reservation.retain_for_recovery();
        tenrai_traidag_storage::crash_point("journal-written");
        if let Err(error) = snapshot_slot::settle_package_return(&self.data_dir, slot.id()) {
            tracing::warn!(%error, "the note to hand the snapshot package back stays until the next start");
        }
        let chain = self.finish_store_open(chain)?;
        Ok(StagedSnapshotRecovery {
            chain,
            activation: SnapshotRecoveryActivation {
                data_dir: self.data_dir.clone(),
                genesis,
                rules,
                reservation,
                slot,
                journal,
            },
        })
    }

    fn finish_store_open(&mut self, chain: ChainStore) -> Result<ChainStore, ChainStoreError> {
        self.data_directory_lock
            .take()
            .ok_or(ChainStoreError::SessionStoreOpened)?;
        Ok(chain)
    }
}

pub(super) fn require_snapshot_recovery_storage(
    storage_config: StorageConfig,
) -> Result<(), ChainStoreError> {
    // The recovery marker preserves the missing-history boundary independently
    // of the retention policy selected for subsequent operation.
    storage_config.validate()?;
    Ok(())
}

pub(super) fn validate_opening_genesis(
    rules: RuleSchedule,
    genesis: &GenesisState,
) -> Result<(Option<TrustedFinalizedCheckpoint>, ResolvedFinalizedState), ChainStoreError> {
    require_mainnet_genesis_anchor(genesis.descriptor())?;
    let trusted_checkpoint = require_mainnet_finalized_checkpoint(rules, genesis.descriptor())?;
    let genesis_state = genesis.bundle().resolved_state(rules.genesis())?;
    Ok((trusted_checkpoint, genesis_state))
}

pub(super) fn storage_status(
    store: &TraiDagStore,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    config: StorageConfig,
    recovery_snapshot_anchor: Option<FinalizedHead>,
) -> Result<StorageStatus, ArchiveHistoryError> {
    match config.mode {
        StorageMode::Full => Ok(StorageStatus {
            mode: StorageMode::Full,
            body_history_floor: 0,
            archive_capable: false,
        }),
        StorageMode::Archive => match recovery_snapshot_anchor {
            Some(anchor) => verify_recovered_archive_history(store, rules, genesis, anchor),
            None => verify_archive_history(store, rules, genesis),
        },
        StorageMode::Pruned => Ok(StorageStatus {
            mode: StorageMode::Pruned,
            body_history_floor: 0,
            archive_capable: false,
        }),
    }
}

/// An archive keeps every finalized state and every cut; full and pruned nodes the recent ones.
pub(super) fn keep_state_history(
    store: &TraiDagStore,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    config: StorageConfig,
) -> Result<(), StateHistoryError> {
    if config.mode == StorageMode::Archive {
        return Ok(());
    }
    store.retire_old_cuts()?;
    store.keep_recent_state_history(genesis, rules)
}

/// The job that expires old releases between installs instead of the installs, for a node that
/// keeps recent history: it takes their deletes off the cut's install. A measurement of the
/// installs doing it themselves sets `TENRAI_STATE_EXPIRY_INLINE`.
pub(super) fn deferred_expiry(
    store: &TraiDagStore,
    config: StorageConfig,
) -> Option<Arc<DeferredExpiryJob>> {
    (config.mode != StorageMode::Archive
        && tenrai_traidag_storage::measurement("TENRAI_STATE_EXPIRY_INLINE").is_none())
    .then(|| Arc::new(store.defer_state_expiry()))
}

pub(super) fn effective_body_history_floor(
    recovery_anchor: Option<u64>,
    retained_floor: u64,
    serving_anchor_floor: u64,
) -> u64 {
    let recovery_floor = recovery_anchor
        .map(|height| height.saturating_add(1))
        .unwrap_or(0);
    let serving_floor = if serving_anchor_floor != 0 {
        serving_anchor_floor.saturating_add(1)
    } else {
        0
    };
    recovery_floor.max(retained_floor).max(serving_floor)
}

pub(super) fn effective_sync_history_anchor_floor(
    recovery_anchor: Option<u64>,
    retained_floor: u64,
    serving_anchor_floor: u64,
) -> u64 {
    recovery_anchor
        .unwrap_or_default()
        .max(retained_floor.saturating_sub(1))
        .max(serving_anchor_floor)
}

pub(super) fn verify_archive_history(
    store: &TraiDagStore,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
) -> Result<StorageStatus, ArchiveHistoryError> {
    store
        .verify_archive_checkpoint(genesis, rules)
        .map_err(|source| ArchiveHistoryError::Checkpoint { source })?;
    store
        .verify_archive_history(genesis, rules)
        .map_err(|source| ArchiveHistoryError::History { source })?;

    Ok(StorageStatus {
        mode: StorageMode::Archive,
        body_history_floor: 0,
        archive_capable: true,
    })
}

fn verify_recovered_archive_history(
    store: &TraiDagStore,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    anchor: FinalizedHead,
) -> Result<StorageStatus, ArchiveHistoryError> {
    store
        .verify_archive_history_from(genesis, rules, anchor)
        .map_err(|source| ArchiveHistoryError::History { source })?;

    Ok(StorageStatus {
        mode: StorageMode::Archive,
        body_history_floor: anchor.height().saturating_add(1),
        archive_capable: false,
    })
}
