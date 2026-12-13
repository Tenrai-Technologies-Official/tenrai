use super::feed::{Feed, LockChange};
use crate::chain::bootstrap::ChainStore;
use crate::p2p::host::NodeHost;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tenrai_client_api::{
    AddressChange, AtomAmount, Hash384Hex, OutPointDto, SocketEvent, UtxoRecord as UtxoRecordDto,
    UtxoSource as UtxoSourceDto,
};
use tenrai_primitives::{Address, Hash384, SpendLock};

use tenrai_traidag::{
    FinalizedHead, OutPoint, UtxoMap, UtxoRecord, UtxoSource,
    patricia::{Child, WalkError, WalkLimits, maps::UTXO_MAP, visit_leaves},
};
use tenrai_traidag_storage::{
    FinalizedStateLocator, FinalizedTransactionOutcome, LockEventKind, LockIndexError,
    LockIndexHead, LockIndexUpdate,
};
use thiserror::Error;
use tokio::{sync::broadcast::error::RecvError, time::sleep};

const MAX_DIFF_NODES: usize = 8_000_000;
/// The index holds every unspent output, so only the disk bounds it; this only guards the walk.
const MAX_SEED_LEAVES: usize = 1 << 40;
const SEED_CHUNK: usize = 16_384;
const LOCATION_PAGE: usize = 256;
const RETRY: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub(crate) enum IndexError {
    #[error("the node engine is unavailable")]
    Engine,
    #[error("local storage is under pressure")]
    StoragePressure,
    #[error("finalized state for height {0} is not retained")]
    StateMissing(u64),
    #[error("{0}")]
    Storage(String),
    #[error(transparent)]
    LockIndex(#[from] LockIndexError),
}

fn storage(error: impl std::fmt::Display) -> IndexError {
    IndexError::Storage(error.to_string())
}

/// Keeps the address index one step behind finality, off the consensus path.
pub(crate) async fn run(node: NodeHost, feed: Arc<Feed>) {
    let events = {
        let shared = node.shared_engine();
        let Ok(engine) = shared.read() else {
            return;
        };
        engine.subscribe_events().ok().map(|(_, events)| events)
    };
    let Some(mut events) = events else {
        return;
    };
    loop {
        if !node.pauses_optional_background_work() {
            let worker_node = node.clone();
            let worker_feed = Arc::clone(&feed);
            if let Ok(Err(error)) =
                tokio::task::spawn_blocking(move || catch_up(&worker_node, &worker_feed)).await
                && !matches!(error, IndexError::StoragePressure)
            {
                tracing::warn!(%error, "address index is behind");
            }
        }
        tokio::select! {
            event = events.recv() => {
                if matches!(event, Err(RecvError::Closed)) {
                    return;
                }
            }
            _ = sleep(RETRY) => {}
        }
    }
}

pub(super) fn catch_up(node: &NodeHost, feed: &Feed) -> Result<(), IndexError> {
    require_storage_headroom(node)?;
    let chain = {
        let shared = node.shared_engine();
        let engine = shared.read().map_err(|_| IndexError::Engine)?;
        engine.chain().clone()
    };
    let head = chain.finalized_head().map_err(storage)?;
    let store = chain.store();
    // Resume indexing from retained state or rebuild the index at the head.
    let mut current = match resume_head(&chain, head) {
        Ok(Some(current)) => current,
        Ok(None) => {
            feed.invalidate_address_index();
            require_storage_headroom(node)?;
            store.reset_lock_index()?;
            seed(node, &chain)?
        }
        Err(error) => {
            feed.invalidate_address_index();
            return Err(error);
        }
    };
    feed.set_address_index_height(current.height);
    while current.height < head.height() {
        let height = current.height.saturating_add(1);
        let before = FinalizedStateLocator::new(current.height, current.cut_id, current.state_root);
        let (next, update) = match cut_update(&chain, before) {
            Ok(update) => update,
            // The state was retired during the read. The next run starts at the head.
            Err(_) if current.height < store.state_history_floor() => {
                feed.invalidate_address_index();
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        require_storage_headroom(node)?;
        match store.apply_lock_index(next, &update) {
            Ok(()) => {}
            Err(LockIndexError::BalanceUnderflow | LockIndexError::BalanceOverflow) => {
                feed.invalidate_address_index();
                require_storage_headroom(node)?;
                store.reset_lock_index()?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
        store.release_index_hold_through(height);
        feed.push_changes(height, lock_changes(&update));
        publish(&chain, feed, height, &update);
        current = next;
        feed.set_address_index_height(current.height);
    }
    Ok(())
}

fn require_storage_headroom(node: &NodeHost) -> Result<(), IndexError> {
    (!node.pauses_optional_background_work())
        .then_some(())
        .ok_or(IndexError::StoragePressure)
}

fn resume_head(
    chain: &ChainStore,
    head: FinalizedHead,
) -> Result<Option<LockIndexHead>, IndexError> {
    let store = chain.store();
    let Some(index) = store.lock_index_head()? else {
        return Ok(None);
    };
    let floor = store.state_history_floor();
    if floor == u64::MAX {
        return Err(storage("state history floor unavailable"));
    }
    if index.height < floor || index.height > head.height() {
        return Ok(None);
    }
    let expected = if index.height == head.height() {
        FinalizedStateLocator::new(head.height(), head.cut_id(), head.state_root())
    } else {
        match locator(chain, index.height) {
            Ok(locator) => locator,
            Err(IndexError::StateMissing(_)) => return Ok(None),
            Err(error) => return Err(error),
        }
    };
    Ok(
        (index.cut_id == expected.cut_id() && index.state_root == expected.state_root())
            .then_some(index),
    )
}

fn locator(chain: &ChainStore, height: u64) -> Result<FinalizedStateLocator, IndexError> {
    if height == 0 {
        let genesis = chain.genesis().finalized_head();
        return Ok(FinalizedStateLocator::new(
            0,
            genesis.cut_id(),
            genesis.state_root(),
        ));
    }
    chain
        .store()
        .finalized_locator_at(chain.genesis(), chain.rules(), height)
        .map_err(storage)?
        .ok_or(IndexError::StateMissing(height))
}

pub(crate) fn seed(node: &NodeHost, chain: &ChainStore) -> Result<LockIndexHead, IndexError> {
    let store = chain.store();
    let view = store
        .finalized_state(chain.genesis(), chain.rules())
        .map_err(storage)?;
    let locator = view.locator();
    let kept = store.pin_state_history(locator.height()).map_err(storage)?;
    let head = LockIndexHead {
        height: locator.height(),
        cut_id: locator.cut_id(),
        state_root: locator.state_root(),
    };
    let utxo = view.state().utxo();
    let mut chunk = Vec::with_capacity(SEED_CHUNK);
    store
        .visit_whole_map_leaves(
            UTXO_MAP,
            Child::new(utxo.root(), utxo.subtotal()),
            WalkLimits::new(MAX_SEED_LEAVES.saturating_mul(4), MAX_SEED_LEAVES),
            kept,
            |_, value| {
                chunk.push(UtxoRecord::decode(value.bytes()).map_err(storage)?);
                if chunk.len() == SEED_CHUNK {
                    require_storage_headroom(node)?;
                    store.seed_lock_index(head, &chunk, false)?;
                    chunk.clear();
                }
                Ok::<(), IndexError>(())
            },
        )
        .map_err(|error| match error {
            WalkError::Visitor(error) => error,
            WalkError::Map(error) => storage(error),
        })?;
    require_storage_headroom(node)?;
    store.seed_lock_index(head, &chunk, true)?;
    store.release_index_hold_through(head.height);
    Ok(head)
}

fn cut_update(
    chain: &ChainStore,
    before: FinalizedStateLocator,
) -> Result<(LockIndexHead, LockIndexUpdate), IndexError> {
    let store = chain.store();
    let height = before.height().saturating_add(1);
    let after = locator(chain, height)?;
    let before_root = store
        .finalized_state_at(chain.genesis(), chain.rules(), before)
        .map_err(storage)?
        .state()
        .utxo()
        .root();
    let view = store
        .finalized_state_at(chain.genesis(), chain.rules(), after)
        .map_err(storage)?;
    // The nodes the install wrote and replaced are held while the index keeps up with it.
    let reader = store.held_state_nodes(height);
    let changes = UtxoMap::from_root(view.state().utxo().root())
        .changes_since(&reader, before_root, MAX_DIFF_NODES)
        .map_err(storage)?;
    let spenders = spenders_at(chain, height)?;
    let (from_memory, from_store) = reader.reads();
    tracing::debug!(
        height,
        held = reader.holds_the_cut(),
        from_memory,
        from_store,
        spent = changes.spent.len(),
        created = changes.created.len(),
        "address index read a cut"
    );
    let update = LockIndexUpdate {
        spent: changes
            .spent
            .into_iter()
            .map(|record| (record, spenders.get(&record.outpoint()).copied()))
            .collect(),
        created: changes.created,
    };
    Ok((
        LockIndexHead {
            height,
            cut_id: after.cut_id(),
            state_root: after.state_root(),
        },
        update,
    ))
}

/// Maps each input consumed at `height` to the applied transaction that consumed it. The install
/// holds the transparent ones while the index keeps up; otherwise the cut's blocks are read again.
fn spenders_at(chain: &ChainStore, height: u64) -> Result<BTreeMap<OutPoint, Hash384>, IndexError> {
    let store = chain.store();
    let held = store.held_cut_spenders(height);
    let mut spenders = BTreeMap::new();
    for facts in store
        .private_funding_at_height(height, chain.rules())
        .map_err(storage)?
    {
        let transaction = facts.transaction();
        for input in transaction.body().inputs() {
            spenders.insert(*input, transaction.body().transaction_id());
        }
    }
    match held {
        Some(held) => spenders.extend(held.iter().map(|(input, spender)| (*input, *spender))),
        None => spenders.extend(transparent_spenders_at(chain, height)?),
    }
    Ok(spenders)
}

/// The same for the transparent inputs, read from the cut's transaction records and blocks.
pub(super) fn transparent_spenders_at(
    chain: &ChainStore,
    height: u64,
) -> Result<BTreeMap<OutPoint, Hash384>, IndexError> {
    let store = chain.store();
    let mut applied = BTreeMap::<Hash384, BTreeSet<Hash384>>::new();
    let mut after = None;
    loop {
        let page = store
            .finalized_transaction_locations_at_height(height, after, LOCATION_PAGE)
            .map_err(storage)?;
        for record in page.records() {
            if record.outcome() == FinalizedTransactionOutcome::Applied {
                applied
                    .entry(record.location().work_id())
                    .or_default()
                    .insert(record.transaction_id());
            }
        }
        match page.next_after() {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    let mut spenders = BTreeMap::new();
    for (work_id, transactions) in applied {
        let Some((_, body, _)) = store
            .retained_work(chain.rules(), work_id)
            .map_err(storage)?
        else {
            continue;
        };
        for transaction in body.transactions() {
            let id = transaction.transaction_id();
            if transactions.contains(&id) {
                for input in transaction.body().inputs() {
                    spenders.insert(*input, id);
                }
            }
        }
    }
    Ok(spenders)
}

/// Ordered by address, then kind and outpoint, so every page boundary is stable.
fn lock_changes(update: &LockIndexUpdate) -> Vec<LockChange> {
    let mut changes = update
        .created
        .iter()
        .map(|record| LockChange {
            kind: LockEventKind::Received,
            record: *record,
            spender: None,
        })
        .chain(update.spent.iter().map(|(record, spender)| LockChange {
            kind: LockEventKind::Spent,
            record: *record,
            spender: *spender,
        }))
        .collect::<Vec<_>>();
    changes.sort_by_key(|change| (change.record.lock(), change.kind, change.record.outpoint()));
    changes
}

/// A cut's changes from the address index, or recomputed from the states before and after it,
/// which full and pruned nodes keep only for recent cuts; height 0 lists the genesis outputs.
pub(super) fn changes_at(chain: &ChainStore, height: u64) -> Result<Vec<LockChange>, IndexError> {
    if let Some(events) = chain.store().lock_changes_at(height)? {
        let mut changes = events
            .into_iter()
            .map(|event| LockChange {
                kind: event.kind,
                record: event.record,
                spender: event.spender,
            })
            .collect::<Vec<_>>();
        changes.sort_by_key(|change| (change.record.lock(), change.kind, change.record.outpoint()));
        return Ok(changes);
    }
    if height == 0 {
        return genesis_changes(chain);
    }
    let (_, update) = cut_update(chain, locator(chain, height - 1)?)?;
    Ok(lock_changes(&update))
}

fn genesis_changes(chain: &ChainStore) -> Result<Vec<LockChange>, IndexError> {
    let view = chain
        .store()
        .finalized_state_at(chain.genesis(), chain.rules(), locator(chain, 0)?)
        .map_err(storage)?;
    let utxo = view.state().utxo();
    let reader = view.state_nodes();
    let mut created = Vec::new();
    visit_leaves(
        UTXO_MAP,
        &reader,
        Child::new(utxo.root(), utxo.subtotal()),
        WalkLimits::new(MAX_SEED_LEAVES.saturating_mul(4), MAX_SEED_LEAVES),
        |_, value| {
            created.push(UtxoRecord::decode(value.bytes()).map_err(storage)?);
            Ok::<(), IndexError>(())
        },
    )
    .map_err(|error| match error {
        WalkError::Visitor(error) => error,
        WalkError::Map(error) => storage(error),
    })?;
    Ok(lock_changes(&LockIndexUpdate {
        spent: Vec::new(),
        created,
    }))
}

fn publish(chain: &ChainStore, feed: &Feed, height: u64, update: &LockIndexUpdate) {
    if !feed.has_watchers() {
        return;
    }
    let mut changed = BTreeMap::<SpendLock, (Vec<UtxoRecordDto>, Vec<OutPointDto>)>::new();
    for record in &update.created {
        if feed.is_watched(record.lock()) {
            changed
                .entry(record.lock())
                .or_default()
                .0
                .push(utxo_dto(record));
        }
    }
    for (record, _) in &update.spent {
        if feed.is_watched(record.lock()) {
            changed
                .entry(record.lock())
                .or_default()
                .1
                .push(outpoint_dto(record.outpoint()));
        }
    }
    let network = feed.address_network();
    for (lock, (received, spent)) in changed {
        let Ok((_, balance)) = chain.store().lock_balance(lock) else {
            continue;
        };
        feed.publish(SocketEvent::AddressChanged(AddressChange {
            address: Address::new(lock).to_text(network),
            finalized_height: height,
            received,
            spent,
            balance: AtomAmount::new(balance.atoms),
            utxos: balance.utxos,
        }));
    }
}

pub(crate) fn outpoint_dto(outpoint: OutPoint) -> OutPointDto {
    OutPointDto {
        transaction_id: Hash384Hex::new(outpoint.transaction_id),
        output_index: outpoint.output_index,
    }
}

pub(crate) fn utxo_dto(record: &UtxoRecord) -> UtxoRecordDto {
    UtxoRecordDto {
        outpoint: outpoint_dto(record.outpoint()),
        amount: AtomAmount::new(record.amount()),
        created_finalized_height: record.created_finalized_height(),
        source: source_dto(record.source()),
    }
}

pub(crate) const fn source_dto(source: UtxoSource) -> UtxoSourceDto {
    match source {
        UtxoSource::Regular => UtxoSourceDto::Regular,
        UtxoSource::Genesis => UtxoSourceDto::Genesis,
        UtxoSource::WorkReward => UtxoSourceDto::WorkReward,
        UtxoSource::StakeReward => UtxoSourceDto::StakeReward,
        UtxoSource::PrivateExit => UtxoSourceDto::PrivateExit,
    }
}
