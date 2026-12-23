//! Admit private items against their finalized anchor and prepare them for the next cut.
//! Run proof verification through the shared gate outside the engine and reservation locks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use tenrai_primitives::{Hash384, SpendLock};
use tenrai_traidag::ordered_index::OrderedIndexNodeReader;
use tenrai_traidag::patricia::NodeReader;
use tenrai_traidag::tsp2::{
    Tsp2RegistrationFrame,
    chain::{Tsp2ArtifactError, Tsp2ChainState, Tsp2CutOutcome, Tsp2ParsedArtifact},
    class_admission::{Tsp2FinalizedInputs, tsp2_enter_circuit, tsp2_exit_circuit},
    class_frame::{Tsp2EnterFrame, Tsp2ExitFrame},
    cut_items::{Tsp2CutItems, Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId},
    private_pool::{Tsp2PoolError, Tsp2PoolLimits, Tsp2PrivatePool},
    profile::{TSP2_MAX_REGISTRATIONS_PER_CUT, TSP2_MAX_TRANSFERS_PER_CUT, Tsp2Profile},
};
use tenrai_traidag::{
    ExecutedPrefix, KeyRegistry, OutPoint, PaymentRules, PrivateCutInputs, RuleSetId, UtxoMap,
};
use tenrai_traidag_storage::{
    FinalizedStateLocator, Tsp2NoteRowRecord, Tsp2NullifierRow, Tsp2RecordRowRecord,
};
use tenrai_tsp2_verifier::{Tsp2Circuit, Tsp2Verifier};

use super::engine::{CutEngine, CutEngineError};

mod pool;
use pool::*;
mod admission;
pub(crate) use admission::{PrivateAdmissionClass, classify_item};

/// The pool of one node: the statements of 16 cuts at the cut limit, 40 s at 2.5 s per cut, and
/// registrations.
const POOL_LIMITS: Tsp2PoolLimits = Tsp2PoolLimits {
    max_statements: 64,
    max_bytes: 80 << 20,
    max_registrations: 256,
};
/// Verified transfer proofs a node remembers, so a resubmitted one costs no second verification.
const PROOF_CACHE_ENTRIES: usize = 64;
/// The items of the cuts a sync queue holds and of a few proposals this node waits for; the rest
/// are noted again when their cut is replayed or proposed.
const MAX_WANTED_ITEMS: usize = 256;

/// A private statement this node ran or pools.
pub(crate) struct PrivateStatementRecord {
    pub(crate) id: Tsp2StatementId,
    /// The finalized cut that ran it, by height and ID; none while it waits in the pool.
    pub(crate) cut: Option<(u64, Hash384)>,
    /// Its canonical bytes; none where the node no longer keeps them.
    pub(crate) bytes: Option<Vec<u8>>,
}

/// The private side of one engine; build copies share it.
#[derive(Clone)]
pub(crate) struct PrivateStage {
    pool: Arc<Mutex<Tsp2PrivatePool>>,
    head: Arc<Mutex<tenrai_traidag::FinalizedHead>>,
    verification: Arc<tenrai_traidag::tsp2::Tsp2AdmissionVerifier>,
    slots: Arc<VerificationSlots>,
    #[cfg(test)]
    hooks: Arc<admission::tests::AdmissionTestHooks>,
    verifiers: Arc<Vec<(Tsp2Circuit, Tsp2Verifier)>>,
    /// Items a proposal or certified cut named that this node lacks, with the height they
    /// were named at; the relay fetches them from peers.
    wanted: Arc<Mutex<BTreeMap<Tsp2ItemId, u64>>>,
}

impl PrivateStage {
    pub(crate) fn new(head: tenrai_traidag::FinalizedHead) -> Result<Self, CutEngineError> {
        let verifiers = Tsp2Circuit::ALL
            .iter()
            .map(|circuit| {
                Tsp2Verifier::pinned(*circuit)
                    .map(|verifier| (*circuit, verifier))
                    .map_err(|error| CutEngineError::PrivateStatement(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            head: Arc::new(Mutex::new(head)),
            verification: Arc::new(tenrai_traidag::tsp2::Tsp2AdmissionVerifier::new(
                PROOF_CACHE_ENTRIES,
            )),
            slots: Arc::default(),
            #[cfg(test)]
            hooks: Arc::default(),
            pool: Arc::new(Mutex::new(Tsp2PrivatePool::new(
                POOL_LIMITS,
                PROOF_CACHE_ENTRIES,
            ))),
            verifiers: Arc::new(verifiers),
            wanted: Arc::default(),
        })
    }

    /// Notes the items a cut at `height` names that this node does not hold.
    pub(crate) fn want(&self, items: &Tsp2CutItems, height: u64) {
        let mut wanted = self
            .wanted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for item in items.ids() {
            if wanted.len() < MAX_WANTED_ITEMS || wanted.contains_key(&item) {
                wanted.insert(item, height);
            }
        }
    }

    /// The height of the cut that named this item, while this node waits for it.
    fn wanted_at(&self, item: Tsp2ItemId) -> Option<u64> {
        let wanted = self
            .wanted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        wanted.get(&item).copied()
    }

    /// What this node waits for, the items of the nearest cut first.
    fn relay_view(&self, inventory: Vec<Tsp2ItemId>, next_height: u64) -> PrivateRelayView {
        let wanted = self
            .wanted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut named: Vec<(u64, Tsp2ItemId)> = wanted
            .iter()
            .map(|(item, height)| (*height, *item))
            .collect();
        drop(wanted);
        named.sort_unstable();
        PrivateRelayView {
            inventory,
            due: named
                .iter()
                .filter(|(height, _)| *height <= next_height)
                .map(|(_, item)| *item)
                .collect(),
            wanted: named.into_iter().map(|(_, item)| item).collect(),
        }
    }

    fn received(&self, item: Tsp2ItemId) {
        let mut wanted = self
            .wanted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        wanted.remove(&item);
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Tsp2PrivatePool> {
        self.pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The pool unless a cut build or a proof check holds it.
    fn try_lock(&self) -> Option<MutexGuard<'_, Tsp2PrivatePool>> {
        match self.pool.try_lock() {
            Ok(pool) => Some(pool),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    fn verifier(&self, circuit: Tsp2Circuit) -> &Tsp2Verifier {
        &self
            .verifiers
            .iter()
            .find(|(known, _)| *known == circuit)
            .expect("every circuit has its pinned verifier")
            .1
    }

    /// Takes out of the pool what the installed cut executed or made unexecutable: its
    /// statements, every pooled statement spending a nullifier or transparent output it consumed,
    /// the registrations of the owners it registered, whatever expired before `next_height`, and
    /// what was made under other rules than the next cut runs.
    pub(crate) fn after_install(
        &self,
        outcome: Option<&Tsp2CutOutcome>,
        applied_inputs: &BTreeSet<OutPoint>,
        next_height: u64,
        next_rules: RuleSetId,
        head: tenrai_traidag::FinalizedHead,
    ) {
        *self
            .head
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = head;
        let mut pool = self.lock();
        if let Some(outcome) = outcome {
            for digest in outcome.executed() {
                pool.remove(*digest);
            }
            pool.remove_spent(outcome.nullifiers().iter().copied());
            pool.remove_spending(
                outcome
                    .enters()
                    .iter()
                    .flat_map(|enter| enter.inputs.clone()),
            );
            pool.remove_spending(
                outcome
                    .registration_funding()
                    .iter()
                    .flat_map(|funding| funding.inputs().iter().copied()),
            );
            pool.remove_registered(outcome.records().iter().map(|record| record.owner));
        }
        pool.remove_spending(applied_inputs.iter().copied());
        pool.remove_expired(next_height);
        pool.remove_other_rules(next_rules);
        drop(pool);
        // Release requested items once their cut no longer waits to execute.
        let mut wanted = self
            .wanted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        wanted.retain(|_, height| *height >= next_height);
    }
}

/// Result of a nonblocking relay tick. A busy pool or store is retried on a
/// later tick so cut processing cannot block the swarm.
pub(crate) enum PrivateRelayTurn {
    /// The rules run no private transfers: nothing to relay.
    Inactive,
    /// A cut build or a proof check holds the pool, or the check of a cut the store.
    PoolBusy,
    View(PrivateRelayView),
}

/// Local inventory and missing private items for one relay tick.
pub(crate) struct PrivateRelayView {
    /// Everything the pool holds, to announce.
    pub(crate) inventory: Vec<Tsp2ItemId>,
    /// What a proposal or certified cut named that this node lacks, the nearest cut first.
    pub(crate) wanted: Vec<Tsp2ItemId>,
    /// Those of them the next cut names.
    pub(crate) due: Vec<Tsp2ItemId>,
}

/// How one item a peer sent fared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrivateItemAdmission {
    /// It is in the pool now.
    Admitted,
    /// Stale or unwanted here, which says nothing about the peer that still held it.
    Ignored,
    /// A cut further ahead names it and this node's head cannot check it yet; it comes back when
    /// that cut is due.
    Early,
    /// Another check held the verifier or the pool, or the head moved meanwhile; it may come again.
    Busy,
    /// Malformed, not the item it was sent as, or its proof or signature fails.
    Invalid,
}

/// Which private items a cut takes.
#[derive(Clone, Copy)]
pub(crate) enum PrivateChoice<'a> {
    /// The proposer selects them from its pool.
    Select,
    /// The proposer selects them from what a quorum that can vote holds, which the function tells
    /// for the items of its pool, so that the votes on the cut do not wait for items that only reach
    /// the voters over long links. `None` from it, too few members reporting, leaves the whole pool.
    SelectHeld(&'a dyn Fn(&[Hash384]) -> Option<BTreeSet<Hash384>>),
    /// A voter or follower takes exactly what the proposal or the certified cut names.
    Named(&'a Tsp2CutItems),
}

/// What names an item in the holdings reports, which carry plain hashes.
pub(crate) const fn item_digest(id: Tsp2ItemId) -> Hash384 {
    match id {
        Tsp2ItemId::Statement(statement) => statement.digest,
        Tsp2ItemId::Registration(id) => id,
    }
}

impl PrivateChoice<'_> {
    /// Whether the choice names private items, which a cut without private rules cannot run.
    pub(crate) fn names_items(self) -> bool {
        matches!(self, Self::Named(items) if !items.is_empty())
    }
}

/// The private inputs of the cut at `height` on top of `predecessor`: none but the activation
/// when the predecessor has no TSP-2 state yet. Otherwise what `choice` says: the named items, or
/// the oldest pooled statements that fit the cut, ENTERs only while every input is still unspent
/// after the cut's transparent work, and the oldest registrations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn private_cut_inputs<'a, R>(
    pool: &'a Tsp2PrivatePool,
    predecessor: Option<&'a Tsp2ChainState>,
    height: u64,
    rules: RuleSetId,
    payments: PaymentRules,
    executed: &ExecutedPrefix,
    reader: &R,
    choice: PrivateChoice<'_>,
) -> Result<PrivateCutInputs<'a>, CutEngineError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    let Some(state) = predecessor else {
        if choice.names_items() {
            return Err(refused(
                "the cut that starts private transfers runs no private item",
            ));
        }
        return Ok(PrivateCutInputs {
            predecessor: None,
            transfers: Vec::new(),
            enters: Vec::new(),
            exits: Vec::new(),
            registrations: Vec::new(),
        });
    };
    if state.head().rules() != rules {
        if choice.names_items() {
            return Err(refused("a cut that changes the rules runs no private item"));
        }
        return Ok(PrivateCutInputs {
            predecessor: Some(state),
            transfers: Vec::new(),
            enters: Vec::new(),
            exits: Vec::new(),
            registrations: Vec::new(),
        });
    }
    if let PrivateChoice::Named(items) = choice {
        let named = pool.named_items(items)?;
        if named
            .registrations
            .iter()
            .any(|registration| !registration.runs_with(payments))
        {
            return Err(refused(
                "named registration funding belongs to other ledger rules",
            ));
        }
        return Ok(PrivateCutInputs {
            predecessor: Some(state),
            transfers: named.statements.transfers,
            enters: named.statements.enters,
            exits: named.statements.exits,
            registrations: named.registrations,
        });
    }
    let unspent = executed
        .unspent_after(reader, pool.enter_inputs())
        .map_err(|error| CutEngineError::PrivateStatement(error.to_string()))?;
    let held = match choice {
        PrivateChoice::SelectHeld(quorum) => {
            let candidates: Vec<Hash384> = pool.inventory().into_iter().map(item_digest).collect();
            quorum(&candidates)
        }
        _ => None,
    };
    let eligible = |digest: Hash384| held.as_ref().is_none_or(|held| held.contains(&digest));
    let selection = pool.select_statements_for_cut(
        height,
        TSP2_MAX_TRANSFERS_PER_CUT as usize,
        state,
        reader,
        |outpoint| unspent.contains(&outpoint),
        eligible,
    )?;
    let registrations = pool.select_registrations(
        TSP2_MAX_REGISTRATIONS_PER_CUT as usize,
        height,
        payments,
        state,
        reader,
        eligible,
        |outpoint| unspent.contains(&outpoint),
    )?;
    Ok(PrivateCutInputs {
        predecessor: Some(state),
        transfers: selection.transfers,
        enters: selection.enters,
        exits: selection.exits,
        registrations,
    })
}

#[derive(Default)]
struct VerificationSlots {
    ordinary: Mutex<()>,
    due: Mutex<()>,
}

impl VerificationSlots {
    fn acquire(&self, due: bool) -> Result<MutexGuard<'_, ()>, CutEngineError> {
        let slot = if due { &self.due } else { &self.ordinary };
        match slot.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => Err(CutEngineError::PrivateAdmissionBusy),
        }
    }
}
