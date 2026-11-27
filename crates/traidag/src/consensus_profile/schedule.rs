use super::{ConsensusProfile, RuleSetId};
use crate::{
    ATTENDANCE_SLOTS_PER_EPOCH, CommitteeLimits, DayAnchor, EpochRules, EpochSnapshotOrigin,
    ExecutionRules, FinalizedHead, GenesisDescriptor, Network, ResolvedFinalizedState,
    TransactionEra,
};
use std::sync::{Mutex, PoisonError};
use tenrai_primitives::{
    Hash384,
    params::consensus::{ConsensusParams, ScheduledUpgrade},
    sha384_domain_hash,
};
use thiserror::Error;

pub const RULE_SCHEDULE_DOMAIN: &[u8] = b"TRAI_RULE_SCHEDULE_V1";
pub const UPGRADE_CONTROLLER_SEGMENT_DOMAIN: &[u8] = b"TRAI_UPGRADE_CONTROLLER_SEGMENT_V1";
pub const UPGRADE_REGISTRATION_PROFILE_DOMAIN: &[u8] = b"TRAI_UPGRADE_REGISTRATION_PROFILE_V1";

/// A rule set that takes over at its activation height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Upgrade {
    height: u64,
    profile: ConsensusProfile,
    id: RuleSetId,
}

impl Upgrade {
    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn profile(self) -> ConsensusProfile {
        self.profile
    }

    pub const fn id(self) -> RuleSetId {
        self.id
    }
}

/// Peer advertisement of the schedule digest and its last rule set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RulesAnnouncement {
    pub digest: Hash384,
    pub last_height: u64,
    pub last_version: u16,
}

/// Compatibility of a peer's announced schedule with the local schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RulesRelation {
    Same,
    /// The peer's release stops at an earlier rule set of this schedule.
    Behind,
    /// The peer knows rule sets past the last one here.
    Ahead,
    /// The peer's rules for this chain differ from these.
    Conflicting,
}

/// The rules of every height: the genesis profile, then each upgrade from its activation height.
/// The rule sets live as long as the process, so a schedule is a small reference passed around
/// like a profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleSchedule {
    /// The genesis rules at height zero, then the upgrades in order.
    sets: &'static [Upgrade],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RuleScheduleError {
    #[error("an upgrade must activate after genesis")]
    GenesisHeight,
    #[error("upgrade heights must increase")]
    Order,
    #[error("an upgrade cannot change the network, the chain or its work identifiers")]
    Identity,
    #[error("each upgrade must raise the protocol version")]
    ProtocolVersion,
    #[error("an upgrade cannot change whether validator attendance is enabled")]
    AttendanceMode,
    #[error("the upgrade height leaves no room for the days after it")]
    HeightRange,
    #[error("an upgrade cannot lower what a cut registers, executes or queues")]
    LowersLimits,
    #[error(
        "private transfers start on a public network only with its genesis, and stay as they are"
    )]
    Tsp2ActivationUnavailable,
    #[error("only development chains take upgrades or a genesis parameter set from their manifest")]
    ManifestUpgrades,
    #[error(transparent)]
    Profile(#[from] super::ConsensusProfileError),
}

impl RuleSchedule {
    /// Test chains only: the genesis rules of `network` and the upgrades of its manifest, with
    /// days, and so epochs, emission steps and stake pools, of `cuts_per_day` cuts.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_network_with_day_for_test(
        network: Network,
        identity: super::NetworkIdentity,
        committee: CommitteeLimits,
        genesis_params: ConsensusParams,
        cuts_per_day: u64,
        manifest_upgrades: &[ScheduledUpgrade],
    ) -> Result<Self, RuleScheduleError> {
        if network != Network::Development
            && (!manifest_upgrades.is_empty() || genesis_params != network.params())
        {
            return Err(RuleScheduleError::ManifestUpgrades);
        }
        let upgrades = manifest_upgrades
            .iter()
            .map(|upgrade| {
                ConsensusProfile::upgrade_with_day_for_test(
                    network,
                    identity,
                    upgrade.params(),
                    upgrade.rule_set(),
                    upgrade.protocol_version(),
                    cuts_per_day,
                )
                .map(|profile| (upgrade.height(), profile))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(
            ConsensusProfile::genesis_with_day_for_test(
                network,
                identity,
                committee,
                genesis_params,
                cuts_per_day,
            )?,
            upgrades,
        )
    }

    /// A chain without upgrades.
    pub fn genesis_only(genesis: ConsensusProfile) -> Self {
        Self {
            sets: kept(
                &KEPT_SETS,
                vec![Upgrade {
                    height: 0,
                    profile: genesis,
                    id: genesis.id(),
                }],
            ),
        }
    }

    /// Each upgrade is a height and the profile that applies from it, built from the identity of
    /// the chain. The schedule gives it the day the chain is in, a difficulty segment of its own
    /// and the transactions of the rule sets before it.
    pub fn new(
        genesis: ConsensusProfile,
        upgrades: impl IntoIterator<Item = (u64, ConsensusProfile)>,
    ) -> Result<Self, RuleScheduleError> {
        let mut sets = vec![(0, genesis)];
        for (height, profile) in upgrades {
            let before = sets[sets.len() - 1];
            sets.push((height, successor(genesis, before, height, profile)?));
        }
        if sets.len() == 1 {
            return Ok(Self::genesis_only(genesis));
        }

        let days = kept(&KEPT_DAYS, day_anchors(&sets));
        let eras = kept(
            &KEPT_ERAS,
            sets.iter().map(|(_, profile)| era(*profile)).collect(),
        );
        let sets = sets
            .into_iter()
            .enumerate()
            .map(|(index, (height, profile))| {
                let profile = profile.in_schedule(profile.days().own(), days, &eras[..index]);
                Upgrade {
                    height,
                    profile,
                    id: profile.id(),
                }
            })
            .collect();
        Ok(Self {
            sets: kept(&KEPT_SETS, sets),
        })
    }

    /// The rules of a chain: its genesis rule set and the upgrades its network schedules, then,
    /// on development chains only, those its genesis manifest names.
    pub fn for_network(
        network: Network,
        identity: super::NetworkIdentity,
        committee: CommitteeLimits,
        manifest_upgrades: &[ScheduledUpgrade],
    ) -> Result<Self, RuleScheduleError> {
        Self::for_network_from(
            network,
            identity,
            committee,
            network.params(),
            manifest_upgrades,
        )
    }

    /// [`Self::for_network`] with the genesis under `genesis_params`, which only a development chain
    /// may choose.
    pub fn for_network_from(
        network: Network,
        identity: super::NetworkIdentity,
        committee: CommitteeLimits,
        genesis_params: ConsensusParams,
        manifest_upgrades: &[ScheduledUpgrade],
    ) -> Result<Self, RuleScheduleError> {
        if network != Network::Development
            && (!manifest_upgrades.is_empty() || genesis_params != network.params())
        {
            return Err(RuleScheduleError::ManifestUpgrades);
        }
        let genesis = ConsensusProfile::genesis_with(network, identity, committee, genesis_params)?;
        let upgrades = network
            .upgrades()
            .iter()
            .chain(manifest_upgrades)
            .map(|upgrade| {
                ConsensusProfile::upgrade_for(
                    network,
                    identity,
                    upgrade.params(),
                    upgrade.rule_set(),
                    upgrade.protocol_version(),
                )
                .map(|profile| (upgrade.height(), profile))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(genesis, upgrades)
    }

    pub const fn genesis(&self) -> ConsensusProfile {
        self.sets[0].profile
    }

    pub fn upgrades(&self) -> &'static [Upgrade] {
        &self.sets[1..]
    }

    pub const fn network(&self) -> Network {
        self.genesis().execution_rules().network()
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.genesis().execution_rules().chain_id()
    }

    /// The epoch calendar of the chain; every rule set of the schedule carries all of it.
    pub fn epochs(&self) -> EpochRules {
        self.genesis().epoch_rules()
    }

    fn active_at(&self, height: u64) -> &'static Upgrade {
        self.sets
            .iter()
            .rev()
            .find(|set| set.height <= height)
            .unwrap_or(&self.sets[0])
    }

    /// The profile of the cut at `height`.
    pub fn at(&self, height: u64) -> ConsensusProfile {
        self.active_at(height).profile
    }

    /// The first height whose rules run private transfers; they stay from there on.
    pub fn private_transfers_from(&self) -> Option<u64> {
        self.sets
            .iter()
            .find(|set| set.profile.tsp2_parameters().private_profile().is_some())
            .map(|set| set.height)
    }

    pub fn id_at(&self, height: u64) -> RuleSetId {
        self.active_at(height).id
    }

    /// The upgrade that activates exactly at `height`.
    pub fn upgrade_at(&self, height: u64) -> Option<Upgrade> {
        self.upgrades()
            .iter()
            .copied()
            .find(|upgrade| upgrade.height == height)
    }

    /// The first upgrade after `height`.
    pub fn next_after(&self, height: u64) -> Option<Upgrade> {
        self.upgrades()
            .iter()
            .copied()
            .find(|upgrade| upgrade.height > height)
    }

    /// Whether a cut at `height` that names these rules is the one this schedule expects.
    pub fn expects(&self, height: u64, rules: RuleSetId) -> bool {
        self.id_at(height) == rules
    }

    /// The profile a finalized head was produced under, if it carries the rules of its height.
    pub fn of_head(&self, head: FinalizedHead) -> Option<ConsensusProfile> {
        (head.chain_id() == self.chain_id() && self.expects(head.height(), head.rules()))
            .then(|| self.at(head.height()))
    }

    /// The same for a head together with the state it commits to.
    pub fn of_state(&self, state: ResolvedFinalizedState) -> Option<ConsensusProfile> {
        self.of_head(state.head())
            .filter(|_| state.state().rules() == state.head().rules())
    }

    /// The rules a committee was frozen under: those of the cut after its source state. It stays
    /// in office under them when later rules size committees differently.
    pub fn at_snapshot(&self, origin: EpochSnapshotOrigin) -> ConsensusProfile {
        match origin {
            EpochSnapshotOrigin::Genesis => self.genesis(),
            EpochSnapshotOrigin::Finalized { height, .. } => self.at(height.saturating_add(1)),
        }
    }

    /// Whether this schedule begins with the rules `genesis` was built under.
    pub fn starts_from(&self, genesis: GenesisDescriptor) -> bool {
        let genesis_id = self.sets[0].id;
        genesis.network() == self.network()
            && genesis.chain_id() == self.chain_id()
            && genesis.protocol_version() == genesis_id.protocol_version
            && genesis.params_hash() == genesis_id.params_hash
    }

    /// Checks stored work that does not say which cut took it: it has to be valid under the
    /// rules of some height of this chain. Returns the last refusal when none accepts it.
    pub fn under_any<T, E>(
        &self,
        mut check: impl FnMut(ExecutionRules) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut result = check(self.genesis().execution_rules());
        for upgrade in self.upgrades() {
            if result.is_ok() {
                break;
            }
            result = check(upgrade.profile.execution_rules());
        }
        result
    }

    /// The rule set that takes the most work: the last one, since an upgrade cannot lower what a
    /// block, a transaction or a cut may hold. It sizes what is read before a height is known.
    pub fn widest(&self) -> ConsensusProfile {
        self.sets[self.sets.len() - 1].profile
    }

    /// Limits every committee of this chain fits, whichever rule set froze it.
    pub fn widest_committee_limits(&self) -> CommitteeLimits {
        CommitteeLimits {
            max_active_validators: self
                .largest(|profile| profile.committee_limits().max_active_validators),
            required_coverage_bps: self
                .profiles()
                .map(|profile| profile.committee_limits().required_coverage_bps)
                .min()
                .expect("a schedule has its genesis profile"),
        }
    }

    /// Every profile in the schedule, for bounds that must hold under all of them.
    pub fn profiles(&self) -> impl Iterator<Item = ConsensusProfile> + 'static {
        self.sets.iter().map(|set| set.profile)
    }

    /// The largest value any rule set gives a limit, for decoders that run before a height is known.
    pub fn largest<T: Ord>(&self, limit: impl Fn(ConsensusProfile) -> T) -> T {
        self.profiles()
            .map(limit)
            .max()
            .expect("a schedule has its genesis profile")
    }

    /// Binds the genesis and every known upgrade, so nodes can compare what they know.
    pub fn digest(&self, genesis_id: Hash384) -> Hash384 {
        digest_of(genesis_id, self.upgrades())
    }

    pub fn announcement(&self, genesis_id: Hash384) -> RulesAnnouncement {
        let last = self.sets[self.sets.len() - 1];
        RulesAnnouncement {
            digest: self.digest(genesis_id),
            last_height: last.height,
            last_version: last.id.protocol_version,
        }
    }

    /// A peer whose last rule set is one of these, reached the same way, runs an older release;
    /// one with a later protocol version runs a newer one.
    pub fn relation(&self, genesis_id: Hash384, peer: RulesAnnouncement) -> RulesRelation {
        let own = self.announcement(genesis_id);
        if peer == own {
            return RulesRelation::Same;
        }
        if peer.last_version > own.last_version {
            return RulesRelation::Ahead;
        }
        let shared = self.sets.iter().position(|set| {
            set.height == peer.last_height && set.id.protocol_version == peer.last_version
        });
        match shared {
            Some(index) if digest_of(genesis_id, &self.sets[1..=index]) == peer.digest => {
                RulesRelation::Behind
            }
            _ => RulesRelation::Conflicting,
        }
    }
}

fn digest_of(genesis_id: Hash384, upgrades: &[Upgrade]) -> Hash384 {
    let mut bytes = Vec::with_capacity(48 + upgrades.len() * 58);
    bytes.extend_from_slice(genesis_id.as_bytes());
    for upgrade in upgrades {
        bytes.extend_from_slice(&upgrade.height.to_be_bytes());
        bytes.extend_from_slice(&upgrade.id.protocol_version.to_be_bytes());
        bytes.extend_from_slice(upgrade.id.params_hash.as_bytes());
    }
    sha384_domain_hash(RULE_SCHEDULE_DOMAIN, &[&bytes])
}

/// A single profile stands for a chain without upgrades. Tests only: production code names the
/// height it means.
#[cfg(any(test, feature = "test-support"))]
impl From<ConsensusProfile> for RuleSchedule {
    fn from(genesis: ConsensusProfile) -> Self {
        Self::genesis_only(genesis)
    }
}

fn successor(
    genesis: ConsensusProfile,
    before: (u64, ConsensusProfile),
    height: u64,
    profile: ConsensusProfile,
) -> Result<ConsensusProfile, RuleScheduleError> {
    let (before_height, before) = before;
    if height == 0 {
        return Err(RuleScheduleError::GenesisHeight);
    }
    if height <= before_height {
        return Err(RuleScheduleError::Order);
    }
    let (old, new) = (before.execution_rules(), profile.execution_rules());
    if old.network() != new.network()
        || old.chain_id() != new.chain_id()
        || old.work_profile_id() != new.work_profile_id()
        || profile.controller_segment_id() != genesis.controller_segment_id()
        || profile.admission().profile_id() != genesis.admission().profile_id()
    {
        return Err(RuleScheduleError::Identity);
    }
    if new.protocol_version() <= old.protocol_version() {
        return Err(RuleScheduleError::ProtocolVersion);
    }
    validate_attendance_mode(
        before.epoch_rules().cuts_per_epoch(),
        profile.epoch_rules().cuts_per_epoch(),
    )?;
    validate_tsp2_transition(before, profile)?;
    if lowers_limits(before, profile) {
        return Err(RuleScheduleError::LowersLimits);
    }

    // Finish the current day at its old boundary. Apply the new length afterward.
    let (first_height, first_day) = before
        .days()
        .own()
        .next_start(height)
        .ok_or(RuleScheduleError::HeightRange)?;
    let own = DayAnchor::new(
        first_height,
        first_day,
        profile.epoch_rules().cuts_per_epoch(),
    );
    let at = height.to_be_bytes();
    let segment = sha384_domain_hash(
        UPGRADE_CONTROLLER_SEGMENT_DOMAIN,
        &[before.controller_segment_id().as_bytes(), &at],
    );
    let registration = sha384_domain_hash(
        UPGRADE_REGISTRATION_PROFILE_DOMAIN,
        &[before.admission().profile_id().as_bytes(), &at],
    );
    Ok(profile
        .with_work_identity(segment, registration)
        .in_schedule(own, &[], &[]))
}

/// Private transfers start on a public network only with its genesis, on a development chain also by
/// an upgrade, and once on they stay as they are.
fn validate_tsp2_transition(
    before: ConsensusProfile,
    after: ConsensusProfile,
) -> Result<(), RuleScheduleError> {
    let (old, new) = (before.tsp2_parameters(), after.tsp2_parameters());
    if old.private_profile().is_none()
        && new.private_profile().is_some()
        && after.execution_rules().network() != Network::Development
    {
        return Err(RuleScheduleError::Tsp2ActivationUnavailable);
    }
    if old.private_profile().is_some() && old.private_profile() != new.private_profile() {
        return Err(RuleScheduleError::Tsp2ActivationUnavailable);
    }
    Ok(())
}

fn validate_attendance_mode(
    before_cuts_per_epoch: u64,
    after_cuts_per_epoch: u64,
) -> Result<(), RuleScheduleError> {
    let minimum = ATTENDANCE_SLOTS_PER_EPOCH as u64;
    if (before_cuts_per_epoch >= minimum) != (after_cuts_per_epoch >= minimum) {
        return Err(RuleScheduleError::AttendanceMode);
    }
    Ok(())
}

/// Work registered, queued or waiting for its reward under the rules before has to fit the new
/// ones as it is, and history stays readable with the bounds of the last rule set. Lowering a
/// limit needs a rule for what no longer fits, which an upgrade that wants it has to bring.
fn lowers_limits(before: ConsensusProfile, after: ConsensusProfile) -> bool {
    let (body, wider_body) = (
        before.execution_rules().work_body(),
        after.execution_rules().work_body(),
    );
    let (transaction, wider_transaction) = (body.transaction_limits, wider_body.transaction_limits);
    let shrinks_blocks = wider_body.max_body_bytes < body.max_body_bytes
        || wider_body.max_transactions < body.max_transactions
        || wider_body.max_authorizations < body.max_authorizations
        || wider_body.max_transparent_payload_bytes < body.max_transparent_payload_bytes
        || after.execution_rules().work_mass().max_payload_mass
            < before.execution_rules().work_mass().max_payload_mass
        || wider_transaction.max_wire_bytes < transaction.max_wire_bytes
        || wider_transaction.max_inputs < transaction.max_inputs
        || wider_transaction.max_outputs < transaction.max_outputs
        || wider_transaction.max_operation_bytes < transaction.max_operation_bytes
        || wider_transaction.max_witnesses < transaction.max_witnesses
        || wider_transaction.max_signature_checks < transaction.max_signature_checks;
    if shrinks_blocks {
        return true;
    }
    let (was, now) = (
        before.admission().registration_limits(),
        after.admission().registration_limits(),
    );
    let (ran, runs) = (before.execution_limits(), after.execution_limits());
    let (held, holds) = (before.queue_limits(), after.queue_limits());
    let (kept, keeps) = (
        before.epoch_snapshot_limits(),
        after.epoch_snapshot_limits(),
    );
    now.blocks < was.blocks
        || now.encoded_bytes < was.encoded_bytes
        || now.logical_mass < was.logical_mass
        || now.authorizations < was.authorizations
        || runs.max_blocks < ran.max_blocks
        || runs.max_encoded_bytes < ran.max_encoded_bytes
        || runs.max_logical_mass < ran.max_logical_mass
        || runs.max_authorizations < ran.max_authorizations
        || holds.max_entries < held.max_entries
        || holds.max_encoded_bytes < held.max_encoded_bytes
        || keeps.max_validator_records() < kept.max_validator_records()
        || keeps.max_stake_positions() < kept.max_stake_positions()
        || keeps.max_positions_per_validator() < kept.max_positions_per_validator()
        || keeps.max_nodes_per_map() < kept.max_nodes_per_map()
        || keeps.max_stake_releases_per_cut() < kept.max_stake_releases_per_cut()
}

/// One anchor per day start; rules replaced before their first day began leave none.
fn day_anchors(sets: &[(u64, ConsensusProfile)]) -> Vec<DayAnchor> {
    let mut anchors: Vec<DayAnchor> = Vec::with_capacity(sets.len());
    for (_, profile) in sets {
        let own = profile.days().own();
        match anchors.last_mut() {
            Some(last) if last.first_height() == own.first_height() => *last = own,
            _ => anchors.push(own),
        }
    }
    anchors
}

fn era(profile: ConsensusProfile) -> TransactionEra {
    let rules = profile.execution_rules();
    TransactionEra::new(rules.protocol_version(), rules.ledger().hash())
}

static KEPT_SETS: Mutex<Vec<&'static [Upgrade]>> = Mutex::new(Vec::new());
static KEPT_DAYS: Mutex<Vec<&'static [DayAnchor]>> = Mutex::new(Vec::new());
static KEPT_ERAS: Mutex<Vec<&'static [TransactionEra]>> = Mutex::new(Vec::new());

/// Keeps `items` for the life of the process. A schedule built again shares the first copy, so
/// reopening a chain does not grow what is kept.
fn kept<T: PartialEq>(store: &Mutex<Vec<&'static [T]>>, items: Vec<T>) -> &'static [T] {
    let mut store = store.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = store.iter().find(|found| **found == items.as_slice()) {
        return found;
    }
    let items: &'static [T] = Box::leak(items.into_boxed_slice());
    store.push(items);
    items
}

#[cfg(test)]
#[path = "schedule_tests.rs"]
mod tests;
