use super::intent::{HeartbeatJournal, IntentOperation, JournalError, JournalStore, ReserveIntent};
use crate::config::ValidatorHeartbeatFiles;
use anyhow::{Context, Result, anyhow, bail};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_node::{
    EquivocationStatus, EquivocationStatusError, HostError, MempoolError, NodeHost,
    ValidatorHeartbeatSnapshot, ValidatorHeartbeatSnapshotError,
};
use tenrai_primitives::{Address, Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_traidag::UtxoRecord;
use tenrai_wallet::{
    HeartbeatFeeCoin, Rules, SpendError, plan_evidence, plan_heartbeat, sign_evidence_with_key,
    sign_heartbeat_with_keys,
};
use tenrai_wire::{
    AnchorInput, EquivocationEvidence, OperationAuthorityTarget, OutPoint, WireTransaction,
    verify_input_authorizations, verify_operation_authorizations,
};
use tokio::{
    sync::broadcast::error::RecvError,
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};
use tracing::{debug, info, warn};

mod intents;

const RETRY_INTERVAL: Duration = Duration::from_secs(2);
const SUBMIT_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// Below this many heartbeats at the current fee the fee address is reported as running low: on
/// mainnet, with one heartbeat an epoch, about three months to add coins before the validator lapses.
const LOW_RESERVE_HEARTBEATS: u128 = 90;

/// The heartbeats `held` still pays at `fee` after the one planned now, while that is fewer than
/// [`LOW_RESERVE_HEARTBEATS`].
fn heartbeats_left_when_low(held: u128, fee: u128) -> Option<u128> {
    let left = held.saturating_sub(fee) / fee.max(1);
    (left < LOW_RESERVE_HEARTBEATS).then_some(left)
}

/// Publishes the validator's heartbeats and reports double signatures the local finality
/// round saw. Both are paid from one reserve coin of the heartbeat fee key.
pub(crate) struct ValidatorHeartbeatService {
    node: NodeHost,
    settings: ValidatorHeartbeatFiles,
    consensus_key: MlDsa65KeygenSeed,
    fee_key: MlDsa65KeygenSeed,
    consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    fee_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    fee_lock: SpendLock,
    fee_address: String,
    journal_store: JournalStore,
    journal: Option<HeartbeatJournal>,
    last_submit_at: Option<Instant>,
    last_plan_height: Option<u64>,
    unfunded_noted: bool,
    fee_cap_noted: bool,
    ineligible_noted: bool,
}

enum Planned {
    Heartbeat,
    Evidence {
        evidence: EquivocationEvidence,
        offender: Hash384,
    },
}

impl ValidatorHeartbeatService {
    pub(crate) fn new(
        node: NodeHost,
        data_dir: PathBuf,
        settings: ValidatorHeartbeatFiles,
        consensus_key: MlDsa65KeygenSeed,
        fee_key: MlDsa65KeygenSeed,
    ) -> Result<Self> {
        node.require_validator_safety_state()
            .context("validator signer safety is not restored")?;
        let consensus_public_key = consensus_key.public_key().to_bytes();
        let fee_public_key = fee_key.public_key().to_bytes();
        if fee_public_key == consensus_public_key {
            bail!("the heartbeat fee key must differ from the validator consensus key");
        }
        let network = node
            .rules()
            .context("cannot read the node rules")?
            .network()
            .address_network();
        let fee_lock = SpendLock::for_mldsa65(&fee_public_key);
        let journal_store = JournalStore::new(&data_dir);
        let journal = journal_store
            .load()
            .context("cannot load the validator heartbeat journal")?;
        Ok(Self {
            node,
            settings,
            consensus_key,
            fee_key,
            consensus_public_key,
            fee_public_key,
            fee_lock,
            fee_address: Address::new(fee_lock).to_text(network),
            journal_store,
            journal,
            last_submit_at: None,
            last_plan_height: None,
            unfunded_noted: false,
            fee_cap_noted: false,
            ineligible_noted: false,
        })
    }

    pub(crate) fn spawn(self) -> Result<JoinHandle<Result<()>>> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| anyhow!("validator heartbeat service needs a Tokio runtime"))?;
        Ok(runtime.spawn(self.run()))
    }

    /// Validates the local heartbeat journal without submitting a transaction.
    pub(crate) fn initialize(&mut self) -> Result<()> {
        let reserves = self.requested_reserves();
        let Some(snapshot) = self.snapshot(&reserves)? else {
            return Ok(());
        };
        if !self.ensure_journal(&snapshot)? {
            return Ok(());
        }
        if let Some(intent) = self.journal()?.pending() {
            intent
                .validate(&snapshot, &self.consensus_public_key, &self.fee_public_key)
                .context("validator heartbeat journal contains an invalid pending intent")?;
        }
        Ok(())
    }

    async fn run(mut self) -> Result<()> {
        let mut cuts = self.node.subscribe_cuts();
        let mut retry = interval(RETRY_INTERVAL);
        retry.set_missed_tick_behavior(MissedTickBehavior::Skip);
        retry.tick().await;
        self.drive()?;
        loop {
            tokio::select! {
                update = cuts.recv() => match update {
                    Ok(_) | Err(RecvError::Lagged(_)) => self.drive()?,
                    Err(RecvError::Closed) => return Err(anyhow!("validator heartbeat cut feed closed")),
                },
                _ = retry.tick() => self.drive()?,
            }
        }
    }

    fn drive(&mut self) -> Result<()> {
        let reserves = self.requested_reserves();
        let Some(snapshot) = self.snapshot(&reserves)? else {
            return Ok(());
        };
        if !self.ensure_journal(&snapshot)? {
            return Ok(());
        }
        if self.journal()?.is_suspended() {
            let reserve = self.journal()?.reserve();
            if self.settings.fee_reserve_outpoint.is_none()
                && !self.replace_reserve(&snapshot, reserve, 0)?
            {
                self.note_unfunded(None);
            }
            return Ok(());
        }
        if let Some(intent) = self.journal()?.pending().cloned()
            && self.reconcile_pending(&snapshot, &intent)?
        {
            return Ok(());
        }
        if self.last_plan_height == Some(snapshot.finalized_head().height()) {
            return Ok(());
        }
        let planned = if self.heartbeat_due(&snapshot) {
            Planned::Heartbeat
        } else if let Some((evidence, offender)) = self.reportable_equivocation() {
            Planned::Evidence { evidence, offender }
        } else {
            return Ok(());
        };
        self.last_plan_height = Some(snapshot.finalized_head().height());
        self.plan_and_submit(&snapshot, planned)
    }

    fn plan_and_submit(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        planned: Planned,
    ) -> Result<()> {
        let reserve = self.journal()?.reserve();
        let Some(record) = snapshot.fee_reserve(reserve) else {
            if self.settings.fee_reserve_outpoint.is_some() {
                debug!(validator = %self.settings.validator_id.to_hex(), "waiting for the configured heartbeat fee reserve");
            } else if !self.replace_reserve(snapshot, reserve, 0)? {
                self.note_unfunded(None);
            }
            return Ok(());
        };
        if record.lock() != self.fee_lock {
            self.suspend_reserve(
                snapshot,
                reserve,
                "configured heartbeat fee reserve has the wrong spend lock",
            )?;
            return Ok(());
        }

        let rules = Rules::from_profile(snapshot.profile(), snapshot.finalized_head().height())
            .context("cannot derive local transaction rules for validator heartbeat")?;
        let fee_rate = self
            .settings
            .fee_rate_per_mass
            .unwrap_or(rules.minimum_fee_per_mass());
        let fee_coin = HeartbeatFeeCoin {
            outpoint: record.outpoint(),
            amount: record.amount(),
        };
        let plan = match &planned {
            Planned::Heartbeat => plan_heartbeat(
                &rules,
                fee_coin,
                &self.fee_key,
                fee_rate,
                self.settings.validator_id,
                snapshot.validator().consensus_key_version(),
                snapshot.validator().last_heartbeat_epoch(),
            ),
            Planned::Evidence { evidence, .. } => {
                plan_evidence(&rules, fee_coin, &self.fee_key, fee_rate, evidence.clone())
            }
        };
        let plan = match plan {
            Ok(plan) => plan,
            Err(error) => {
                if self.settings.fee_reserve_outpoint.is_some()
                    || !self.replace_reserve(snapshot, reserve, record.amount())?
                {
                    self.note_unfunded(Some(&error));
                }
                return Ok(());
            }
        };
        let label = match planned {
            Planned::Heartbeat => "validator heartbeat",
            Planned::Evidence { .. } => "equivocation report",
        };
        if plan.fee > self.settings.max_fee_atoms {
            if !self.fee_cap_noted {
                self.fee_cap_noted = true;
                warn!(
                    validator = %self.settings.validator_id.to_hex(),
                    fee = plan.fee,
                    maximum = self.settings.max_fee_atoms,
                    "{label} exceeds configured fee cap"
                );
            }
            return Ok(());
        }
        if matches!(planned, Planned::Heartbeat) {
            self.note_low_reserve(plan.fee);
        }
        let signed = match &planned {
            Planned::Heartbeat => {
                sign_heartbeat_with_keys(&rules, &plan, &self.fee_key, &self.consensus_key)
            }
            Planned::Evidence { .. } => sign_evidence_with_key(&rules, &plan, &self.fee_key),
        }
        .with_context(|| format!("cannot sign {label}"))?;
        let intent = ReserveIntent::from_signed(
            snapshot.finalized_head().chain_id(),
            self.settings.validator_id,
            self.consensus_public_key,
            self.fee_public_key,
            reserve,
            signed,
        )
        .with_context(|| format!("cannot encode {label} intent"))?;
        intent
            .validate(snapshot, &self.consensus_public_key, &self.fee_public_key)
            .with_context(|| format!("new {label} intent did not validate"))?;
        if let Planned::Evidence { offender, .. } = planned {
            warn!(
                offender = %offender.to_hex(),
                transaction = %intent.transaction_id().to_hex(),
                "reporting a validator that signed two different votes for one slot"
            );
        }
        self.journal_mut()?.set_pending(snapshot, intent);
        self.save_journal("cannot persist the fee reserve intent before submission")?;
        self.unfunded_noted = false;
        self.fee_cap_noted = false;
        self.last_submit_at = None;
        self.submit_pending()?;
        Ok(())
    }

    fn heartbeat_due(&mut self, snapshot: &ValidatorHeartbeatSnapshot) -> bool {
        if !snapshot.validator().is_eligible() {
            if !self.ineligible_noted {
                self.ineligible_noted = true;
                info!(validator = %self.settings.validator_id.to_hex(), "validator no longer accepts heartbeats");
            }
            return false;
        }
        self.ineligible_noted = false;
        snapshot.execution_epoch() > snapshot.validator().last_heartbeat_epoch()
    }

    /// The oldest held double-signature proof that would still slash its validator.
    fn reportable_equivocation(&self) -> Option<(EquivocationEvidence, Hash384)> {
        while let Some(evidence) = self.node.pending_equivocation() {
            match self.node.equivocation_status(&evidence) {
                Ok(EquivocationStatus::Reportable { validator_id }) => {
                    return Some((evidence, validator_id));
                }
                Ok(EquivocationStatus::Settled) => {
                    debug!("a held double-signature proof no longer changes anything");
                    self.node.settle_equivocation(&evidence);
                }
                Err(HostError::EquivocationStatus(EquivocationStatusError::Evidence(error))) => {
                    warn!(%error, "dropping a double-signature proof that does not verify");
                    self.node.settle_equivocation(&evidence);
                }
                Err(error) => {
                    debug!(%error, "cannot check a held double-signature proof yet");
                    return None;
                }
            }
        }
        None
    }

    fn requested_reserves(&self) -> Vec<OutPoint> {
        let Some(journal) = self.journal.as_ref() else {
            return self.settings.fee_reserve_outpoint.into_iter().collect();
        };
        let reserve = journal.reserve();
        let mut reserves = vec![reserve];
        if let Some(intent) = journal.pending()
            && intent.successor() != reserve
        {
            reserves.push(intent.successor());
        }
        reserves
    }

    fn snapshot(&self, reserves: &[OutPoint]) -> Result<Option<ValidatorHeartbeatSnapshot>> {
        match self.node.validator_heartbeat_snapshot(
            self.settings.validator_id,
            &self.consensus_public_key,
            reserves,
        ) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(HostError::HeartbeatSnapshot(
                ValidatorHeartbeatSnapshotError::ValidatorMissing,
            )) => {
                debug!(validator = %self.settings.validator_id.to_hex(), "waiting for validator registration");
                Ok(None)
            }
            Err(error) => Err(error).context("cannot read validator heartbeat snapshot"),
        }
    }

    fn ensure_journal(&mut self, snapshot: &ValidatorHeartbeatSnapshot) -> Result<bool> {
        if let Some(journal) = self.journal.as_ref()
            && journal.configured_reserve() != self.settings.fee_reserve_outpoint
            && journal.pending().is_none()
        {
            info!(validator = %self.settings.validator_id.to_hex(), "the heartbeat fee reserve setting changed; starting from the new one");
            self.journal = None;
        }
        if let Some(journal) = self.journal.as_ref() {
            return match journal.validate(
                snapshot,
                self.settings.validator_id,
                &self.consensus_public_key,
                &self.fee_public_key,
                self.settings.fee_reserve_outpoint,
            ) {
                Ok(()) => Ok(true),
                Err(JournalError::Behind) => {
                    debug!("waiting for local finalized state to reach the heartbeat journal");
                    Ok(false)
                }
                Err(error) => Err(error).context("validator heartbeat journal is unsafe to use"),
            };
        }
        let reserve = match self.settings.fee_reserve_outpoint {
            Some(reserve) => reserve,
            None => {
                let Some(coin) = self.largest_fee_coin(|_| true) else {
                    self.note_unfunded(None);
                    return Ok(false);
                };
                self.note_reserve(&coin);
                coin.outpoint()
            }
        };
        let journal = HeartbeatJournal::new(
            snapshot,
            self.settings.validator_id,
            self.consensus_public_key,
            self.fee_public_key,
            self.settings.fee_reserve_outpoint,
            reserve,
        );
        self.journal_store
            .save(&journal)
            .context("cannot persist validator heartbeat reserve")?;
        self.journal = Some(journal);
        // The next snapshot will include the selected fee coin.
        Ok(self.settings.fee_reserve_outpoint.is_some())
    }

    /// Without a configured reserve, moves to the largest coin of the fee address that is not
    /// `current` and holds more than `more_than`. The address index can trail the finalized
    /// head, so a coin it lists may already be spent; the next pass then looks again.
    fn replace_reserve(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        current: OutPoint,
        more_than: u128,
    ) -> Result<bool> {
        if self.settings.fee_reserve_outpoint.is_some() {
            return Ok(false);
        }
        let Some(coin) =
            self.largest_fee_coin(|coin| coin.outpoint() != current && coin.amount() > more_than)
        else {
            return Ok(false);
        };
        self.note_reserve(&coin);
        self.make_reserve_available(snapshot, coin.outpoint())?;
        Ok(true)
    }

    fn largest_fee_coin(&self, usable: impl Fn(&UtxoRecord) -> bool) -> Option<UtxoRecord> {
        match self.node.fee_reserve_candidates(self.fee_lock) {
            Ok(coins) => coins.into_iter().find(|coin| usable(coin)),
            Err(error) => {
                debug!(%error, "cannot read the heartbeat fee address yet");
                None
            }
        }
    }

    fn note_reserve(&mut self, coin: &UtxoRecord) {
        self.unfunded_noted = false;
        info!(
            validator = %self.settings.validator_id.to_hex(),
            transaction = %coin.outpoint().transaction_id.to_hex(),
            output = coin.outpoint().output_index,
            amount = coin.amount(),
            "heartbeat fee reserve selected"
        );
    }

    /// Once a heartbeat, while every coin of the fee address together pays fewer than
    /// [`LOW_RESERVE_HEARTBEATS`] more at `fee`.
    fn note_low_reserve(&self, fee: u128) {
        let Ok(coins) = self.node.fee_reserve_candidates(self.fee_lock) else {
            return;
        };
        let held = coins
            .iter()
            .fold(0_u128, |total, coin| total.saturating_add(coin.amount()));
        if let Some(left) = heartbeats_left_when_low(held, fee) {
            warn!(
                validator = %self.settings.validator_id.to_hex(),
                address = %self.fee_address,
                held,
                fee,
                heartbeats_left = left,
                "the heartbeat fee address runs low; send coins to it"
            );
        }
    }

    fn note_unfunded(&mut self, error: Option<&SpendError>) {
        if self.unfunded_noted {
            return;
        }
        self.unfunded_noted = true;
        match error {
            Some(error) => warn!(
                %error,
                validator = %self.settings.validator_id.to_hex(),
                address = %self.fee_address,
                "cannot fund validator heartbeat"
            ),
            None => warn!(
                validator = %self.settings.validator_id.to_hex(),
                address = %self.fee_address,
                "cannot fund validator heartbeat: the fee address has no coins"
            ),
        }
    }
}

#[cfg(test)]
mod service_tests;
