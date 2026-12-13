use super::*;

impl NodeHost {
    pub fn new(engine: SharedCutEngine) -> Self {
        Self::with_optional_disk_pressure(engine, None)
    }

    /// Shares a local storage guard between every optional-ingress path.
    pub fn with_disk_pressure(engine: SharedCutEngine, monitor: DiskPressureMonitor) -> Self {
        Self::with_optional_disk_pressure(engine, Some(monitor))
    }

    fn with_optional_disk_pressure(
        engine: SharedCutEngine,
        disk_pressure: Option<DiskPressureMonitor>,
    ) -> Self {
        let rules = engine
            .read()
            .map(|engine| engine.chain().rules())
            .unwrap_or_else(|poisoned| poisoned.into_inner().chain().rules());
        let consensus_limits = ConsensusWireLimits::for_rules(rules);
        let availability_limits = AvailabilityWireLimits::for_rules(rules);
        let (chain, served) = engine
            .read()
            .map(|engine| (engine.chain().clone(), engine.served()))
            .unwrap_or_else(|poisoned| {
                let engine = poisoned.into_inner();
                (engine.chain().clone(), engine.served())
            });
        let validator_addresses = Arc::new(crate::p2p::validator_address::AddressBook::new(
            chain.genesis().chain_id(),
        ));
        let snapshot_bridges = SnapshotBridgeHub::open(&chain).map(Arc::new);
        Self {
            engine,
            chain,
            served,
            kept_checks: Arc::default(),
            last_status: Arc::default(),
            metrics: crate::p2p::metrics::SwarmMetrics::new(),
            network: Default::default(),
            work: broadcast::channel(EVENT_CHANNEL_CAPACITY).0,
            cuts: broadcast::channel(EVENT_CHANNEL_CAPACITY).0,
            transactions: broadcast::channel(EVENT_CHANNEL_CAPACITY).0,
            displaced_transactions: broadcast::channel(EVENT_CHANNEL_CAPACITY).0,
            wanted_work: broadcast::channel(WANTED_WORK_CHANNEL_CAPACITY).0,
            swarm_peer: Arc::default(),
            history_recovery: broadcast::channel(HISTORY_RECOVERY_CHANNEL_CAPACITY).0,
            last_history_recovery: Arc::default(),
            consensus: ConsensusChannels::new(consensus_limits),
            own_votes: Arc::default(),
            availability: AvailabilityChannels::new(availability_limits),
            submissions: Arc::default(),
            timings: Arc::default(),
            disk_pressure,
            unsynced_mining: Arc::default(),
            mining_synced_at: Arc::default(),
            verified_sync_height: Arc::default(),
            sync_prefixes: Arc::default(),
            #[cfg(test)]
            test_status_claim: Arc::default(),
            #[cfg(test)]
            test_history_work_paused: Arc::default(),
            #[cfg(test)]
            test_verified_backlog: Arc::default(),
            #[cfg(test)]
            test_private_lies: Arc::default(),
            #[cfg(test)]
            test_private_offers: Arc::default(),
            history_check: Arc::default(),
            validator_addresses,
            overlay_hints: Default::default(),
            rules_notices: Arc::default(),
            equivocations: Arc::default(),
            snapshot_bridges,
            bridge_signer: Arc::default(),
            holdings: Arc::default(),
            abstentions: Arc::default(),
            abstained: Arc::default(),
            member_finalized: Arc::default(),
            stopping: Arc::default(),
        }
    }

    /// Mark channel closures as expected and stop state walks before the runtime waits for them.
    pub fn note_stopping(&self) {
        self.stopping
            .store(true, std::sync::atomic::Ordering::Release);
        self.chain.stop_whole_state_walks();
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Bridges between epoch ends; none on a chain this build holds no genesis root for.
    pub(crate) fn snapshot_bridges(&self) -> Option<&SnapshotBridgeHub> {
        self.snapshot_bridges.as_deref()
    }

    /// Lets the validator key that votes in finality sign snapshot bridges as well.
    pub(crate) fn set_snapshot_bridge_signer(&self, seed: MlDsa65KeygenSeed) {
        *self
            .bridge_signer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(seed);
    }

    /// Signs the bridge range `body` with this node's seats in `committee`; none without one.
    pub(crate) fn sign_snapshot_bridge(
        &self,
        body: SnapshotBridgeBody,
        committee: &ActiveCommittee,
    ) -> Result<Vec<SnapshotBridgeSignature>, HostError> {
        let mut signatures = self.read(|engine| engine.sign_snapshot_bridge(body, committee))??;
        let signer = self.bridge_signer.lock().map_err(|_| HostError::Poisoned)?;
        signatures.extend(sign_snapshot_bridge_with(
            &self.chain,
            signer.as_ref(),
            body,
            committee,
        )?);
        signatures.sort_by_key(SnapshotBridgeSignature::signer_index);
        signatures.dedup_by_key(|signature| signature.signer_index());
        Ok(signatures)
    }

    /// Only an already verified certificate calls this; HELLO claims never reach this state.
    pub(in crate::p2p) fn note_verified_sync_height(&self, height: u64) {
        self.verified_sync_height
            .fetch_max(height, Ordering::AcqRel);
    }
    pub(crate) fn verified_sync_height(&self) -> Option<u64> {
        let height = self.verified_sync_height.load(Ordering::Acquire);
        (height > 0).then_some(height)
    }
    /// A verified successor is final even while its body is fetched or another source takes over.
    pub(crate) fn sync_continues_after(&self, head_height: u64) -> bool {
        self.verified_sync_height()
            .is_some_and(|verified| verified > head_height)
    }

    pub(crate) fn report_history_check(
        &self,
        report: crate::p2p::history_check::HistoryCheckReport,
    ) {
        if let Ok(mut current) = self.history_check.lock() {
            *current = Some(report);
        }
    }

    pub(crate) fn history_check(&self) -> Option<crate::p2p::history_check::HistoryCheckReport> {
        self.history_check.lock().ok().and_then(|current| *current)
    }

    /// Keeps a double signature the local finality round saw until a fee key reports it.
    pub fn report_equivocation(&self, evidence: EquivocationEvidence) -> bool {
        self.equivocations.report(evidence)
    }

    /// The oldest double signature that still waits to be reported.
    pub fn pending_equivocation(&self) -> Option<EquivocationEvidence> {
        self.equivocations.next()
    }

    /// Drops a proof once it was reported or can no longer count.
    pub fn settle_equivocation(&self, evidence: &EquivocationEvidence) {
        self.equivocations.settle(evidence);
    }

    /// Finalized coins of `lock` from the address index, largest first. The index can trail
    /// the finalized head, so a coin may already be spent.
    pub fn fee_reserve_candidates(&self, lock: SpendLock) -> Result<Vec<UtxoRecord>, HostError> {
        let mut coins = self
            .chain
            .store()
            .lock_utxos(lock, None, FEE_RESERVE_CANDIDATES)
            .map_err(|_| HostError::AddressIndex)?
            .items;
        coins.sort_by(|left, right| {
            right
                .amount()
                .cmp(&left.amount())
                .then_with(|| left.outpoint().cmp(&right.outpoint()))
        });
        Ok(coins)
    }

    /// Rules the network follows that this release does not know. Once set, the node no longer
    /// follows the chain and needs an update.
    pub fn update_required(&self) -> Option<NewerRules> {
        self.rules_notices.in_use()
    }

    /// The latest rules peers announce that this release does not know.
    pub fn update_announced(&self) -> Option<NewerRules> {
        self.rules_notices.announced()
    }

    pub(crate) fn rules_announcement(&self) -> RulesAnnouncement {
        self.chain
            .rules()
            .announcement(self.chain.genesis().genesis_id())
    }

    /// A peer with another history of rules is on another chain. One on a later release is
    /// noted, since this node will need that release.
    pub(crate) fn check_peer_rules(&self, peer: RulesAnnouncement) -> Result<(), HostError> {
        let genesis_id = self.chain.genesis().genesis_id();
        match self.chain.rules().relation(genesis_id, peer) {
            RulesRelation::Same | RulesRelation::Behind => Ok(()),
            RulesRelation::Ahead => {
                self.rules_notices.peer_announced(NewerRules {
                    height: peer.last_height,
                    protocol_version: peer.last_version,
                });
                Ok(())
            }
            RulesRelation::Conflicting => Err(HostError::ConflictingRules),
        }
    }

    /// Cuts from the height of rules this release does not know are refused without replay.
    pub(super) fn refuse_newer_rules(
        &self,
        announcement: &CutAnnouncement,
    ) -> Result<(), HostError> {
        match self.rules_notices.in_use() {
            Some(newer) if announcement.candidate.commitment().height() >= newer.height => {
                Err(newer_rules_error(newer))
            }
            _ => Ok(()),
        }
    }

    /// A cut refused for its rules shows the network moved on when the committee this node knows
    /// certified it.
    pub(super) fn recognize_newer_rules(
        &self,
        error: &HostError,
        announcement: &CutAnnouncement,
    ) -> Option<HostError> {
        if !matches!(
            error,
            HostError::Engine(CutEngineError::Follow(
                FollowError::Protocol | FollowError::Parameters
            ))
        ) {
            return None;
        }
        let Ok(Some(newer)) = self.read(|engine| engine.newer_rules(announcement).ok().flatten())
        else {
            return None;
        };
        self.rules_notices.network_moved_on(newer);
        Some(newer_rules_error(newer))
    }

    pub(crate) fn overlay_hints(&self) -> crate::p2p::overlay_hints::OverlayHintsCell {
        self.overlay_hints.clone()
    }

    pub(crate) fn validator_addresses(&self) -> Arc<crate::p2p::validator_address::AddressBook> {
        Arc::clone(&self.validator_addresses)
    }

    pub(crate) fn holdings(&self) -> Arc<Mutex<crate::chain::holdings::HoldingsBook>> {
        Arc::clone(&self.holdings)
    }

    /// Signs that this validator will not propose at `heights`, with the key it votes with.
    pub(crate) fn sign_abstention(
        &self,
        committee: &ActiveCommittee,
        heights: std::ops::RangeInclusive<u64>,
    ) -> Option<crate::p2p::abstention::ProposerAbstention> {
        let signer = self.bridge_signer.lock().ok()?;
        let seed = signer.as_ref()?;
        let public_key = *seed.public_key().as_bytes();
        let index = committee
            .active()
            .iter()
            .position(|validator| validator.consensus_public_key == public_key)?;
        let mut randomness = [0_u8; tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut randomness).ok()?;
        // Persist the abstention before sending it to prevent a conflicting proposal.
        self.holdings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .abstain(heights.clone());
        crate::p2p::abstention::ProposerAbstention::sign(
            committee,
            self.chain.genesis().chain_id(),
            self.chain.rules().id_at(*heights.start()).protocol_version,
            heights,
            u32::try_from(index).ok()?,
            seed,
            randomness,
        )
        .ok()
    }

    /// Takes a member's checked word that it will not propose at these heights.
    pub(crate) fn note_abstention(
        &self,
        validator_set_id: Hash384,
        member: Hash384,
        heights: std::ops::RangeInclusive<u64>,
    ) {
        // Read the head before taking the hints lock. Preserve promises while the head is busy.
        let certified_height = self.try_head().ok().map(|head| head.height());
        let stored = self
            .abstentions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .note(validator_set_id, member, heights, certified_height);
        if stored {
            self.abstained.notify_one();
        }
    }

    /// Called only with the successor committee reconstructed from local certified state.
    pub(crate) fn set_abstention_committee(&self, committee: &ActiveCommittee) {
        self.abstentions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .set_committee(committee);
    }

    /// Whether `member` signed that it will not propose at `height`.
    pub(crate) fn abstained_at(
        &self,
        validator_set_id: Hash384,
        member: Hash384,
        height: u64,
    ) -> bool {
        self.abstentions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains(validator_set_id, member, height)
    }

    pub(crate) fn abstentions_changed(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.abstained)
    }

    /// Takes a member's report of its height and of the blocks that entered its pool.
    pub(crate) fn note_holdings(
        &self,
        member: Hash384,
        report: &crate::p2p::codec::HoldingsReport,
    ) {
        let rose = self
            .holdings
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .note(
                member,
                report.finalized_height,
                report.swarm_peer,
                &report.ids,
                std::time::Instant::now(),
            );
        if rose {
            self.member_finalized.notify_one();
        }
    }

    /// Notified when a member reports that its store installed a higher height.
    pub(crate) fn member_finalized(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.member_finalized)
    }

    pub(crate) fn pauses_optional_background_work(&self) -> bool {
        self.disk_pressure
            .as_ref()
            .is_some_and(DiskPressureMonitor::pauses_optional_background_work)
    }

    pub(crate) fn export_short_of_room(&self) -> bool {
        self.disk_pressure
            .as_ref()
            .is_some_and(DiskPressureMonitor::export_short_of_room)
    }

    /// Requires enough local storage before starting a canonical-state commit.
    pub(crate) fn require_durable_commit_headroom(&self) -> Result<(), HostError> {
        self.disk_pressure
            .as_ref()
            .is_none_or(DiskPressureMonitor::allows_durable_commit)
            .then_some(())
            .ok_or(HostError::StoragePressure)
    }

    pub(crate) fn require_optional_ingress(&self) -> Result<(), HostError> {
        self.disk_pressure
            .as_ref()
            .is_none_or(DiskPressureMonitor::allows_optional_ingress)
            .then_some(())
            .ok_or(HostError::StoragePressure)
    }

    /// Refuses local validator actions until restored signer safety is resolved.
    pub fn require_validator_safety_state(&self) -> Result<(), HostError> {
        self.read(|engine| engine.chain().require_validator_safety_state())?
            .map_err(HostError::from)
    }

    pub fn submissions(&self) -> Arc<crate::api::submissions::Submissions> {
        Arc::clone(&self.submissions)
    }

    /// Mining control hands out work although the node is not synchronized.
    pub fn allow_unsynced_mining(&self, allowed: bool) {
        self.unsynced_mining.store(allowed, Ordering::Relaxed);
    }

    pub(crate) fn mines_when_not_synced(&self) -> bool {
        self.unsynced_mining.load(Ordering::Relaxed)
    }

    /// Records the current sync check and returns the age of the last synchronized check.
    pub(crate) fn synced_ago(&self, synced: bool) -> Option<Duration> {
        let mut last = self.mining_synced_at.lock().ok()?;
        if synced {
            *last = Some(Instant::now());
        }
        last.map(|at| at.elapsed())
    }

    /// How long the steps of the cuts this node produced or followed took.
    pub fn cut_timings(&self) -> Arc<crate::p2p::timings::CutTimings> {
        Arc::clone(&self.timings)
    }

    /// Services share the same engine as the P2P host.
    pub(crate) fn shared_engine(&self) -> SharedCutEngine {
        Arc::clone(&self.engine)
    }

    /// Shared template book for requests outside the engine lock.
    pub(crate) fn template_book(&self) -> Result<crate::chain::mempool::TemplateBook, HostError> {
        self.read(|engine| engine.mempool().template_book())
    }

    #[track_caller]
    pub(super) fn read<T>(&self, with: impl FnOnce(&CutEngine) -> T) -> Result<T, HostError> {
        let (at, asked) = (std::panic::Location::caller(), Instant::now());
        let engine = self.engine.read().map_err(|_| HostError::Poisoned)?;
        let granted = Instant::now();
        let result = with(&engine);
        drop(engine);
        note_engine_lock(at, asked, granted);
        Ok(result)
    }

    #[track_caller]
    pub(super) fn write<T>(&self, with: impl FnOnce(&mut CutEngine) -> T) -> Result<T, HostError> {
        let (at, asked) = (std::panic::Location::caller(), Instant::now());
        let mut engine = self.engine.write().map_err(|_| HostError::Poisoned)?;
        let granted = Instant::now();
        let result = with(&mut engine);
        drop(engine);
        note_engine_lock(at, asked, granted);
        Ok(result)
    }

    /// `write` ahead of every other taker of the engine lock, for a cut install.
    #[track_caller]
    pub(super) fn write_first<T>(
        &self,
        with: impl FnOnce(&mut CutEngine) -> T,
    ) -> Result<T, HostError> {
        let (at, asked) = (std::panic::Location::caller(), Instant::now());
        let mut engine = self.engine.write_first().map_err(|_| HostError::Poisoned)?;
        let granted = Instant::now();
        let result = with(&mut engine);
        drop(engine);
        note_engine_lock(at, asked, granted);
        Ok(result)
    }

    #[track_caller]
    pub(super) fn try_read<T>(&self, with: impl FnOnce(&CutEngine) -> T) -> Result<T, HostError> {
        let at = std::panic::Location::caller();
        let engine = self.engine.try_read().map_err(lock_error)?;
        let granted = Instant::now();
        let result = with(&engine);
        drop(engine);
        note_engine_lock(at, granted, granted);
        Ok(result)
    }

    #[track_caller]
    pub(super) fn try_write<T>(
        &self,
        with: impl FnOnce(&mut CutEngine) -> T,
    ) -> Result<T, HostError> {
        let at = std::panic::Location::caller();
        let mut engine = self.engine.try_write().map_err(lock_error)?;
        let granted = Instant::now();
        let result = with(&mut engine);
        drop(engine);
        note_engine_lock(at, granted, granted);
        Ok(result)
    }

    #[track_caller]
    pub(super) fn read_by<T>(
        &self,
        deadline: Instant,
        with: impl FnOnce(&CutEngine) -> T,
    ) -> Result<T, HostError> {
        let (at, asked) = (std::panic::Location::caller(), Instant::now());
        loop {
            match self.engine.try_read() {
                Ok(engine) => {
                    let granted = Instant::now();
                    let result = with(&engine);
                    drop(engine);
                    note_engine_lock(at, asked, granted);
                    return Ok(result);
                }
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(LOCK_POLL);
                }
                Err(error) => return Err(lock_error(error)),
            }
        }
    }

    #[track_caller]
    pub(super) fn write_by<T>(
        &self,
        deadline: Instant,
        with: impl FnOnce(&mut CutEngine) -> T,
    ) -> Result<T, HostError> {
        let (at, asked) = (std::panic::Location::caller(), Instant::now());
        loop {
            match self.engine.try_write() {
                Ok(mut engine) => {
                    let granted = Instant::now();
                    let result = with(&mut engine);
                    drop(engine);
                    note_engine_lock(at, asked, granted);
                    return Ok(result);
                }
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(LOCK_POLL);
                }
                Err(error) => return Err(lock_error(error)),
            }
        }
    }

    /// `write_by`, giving up at once while a cut install waits for the engine or holds it, so
    /// that work which can wait does not stand in line behind it.
    #[track_caller]
    pub(super) fn optional_write_before_install<T>(
        &self,
        deadline: Instant,
        with: impl FnOnce(&mut CutEngine) -> T,
    ) -> Result<T, HostError> {
        let (at, asked) = (std::panic::Location::caller(), Instant::now());
        loop {
            if self.engine.installing() {
                return Err(HostError::Busy);
            }
            match self.engine.try_write() {
                Ok(mut engine) => {
                    let granted = Instant::now();
                    self.require_optional_ingress()?;
                    let result = with(&mut engine);
                    drop(engine);
                    note_engine_lock(at, asked, granted);
                    return Ok(result);
                }
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(LOCK_POLL);
                }
                Err(error) => return Err(lock_error(error)),
            }
        }
    }

    /// Whether a cut install waits for the engine or holds it.
    pub(crate) fn installing(&self) -> bool {
        self.engine.installing()
    }

    #[track_caller]
    pub(super) fn optional_write_by<T>(
        &self,
        deadline: Instant,
        with: impl FnOnce(&mut CutEngine) -> T,
    ) -> Result<T, HostError> {
        self.write_by(deadline, |engine| {
            self.require_optional_ingress()?;
            Ok(with(engine))
        })?
    }

    #[track_caller]
    pub(super) fn optional_write<T>(
        &self,
        with: impl FnOnce(&mut CutEngine) -> T,
    ) -> Result<T, HostError> {
        let (at, asked) = (std::panic::Location::caller(), Instant::now());
        let mut engine = self.engine.write().map_err(|_| HostError::Poisoned)?;
        let granted = Instant::now();
        self.require_optional_ingress()?;
        let result = with(&mut engine);
        drop(engine);
        note_engine_lock(at, asked, granted);
        Ok(result)
    }
}
