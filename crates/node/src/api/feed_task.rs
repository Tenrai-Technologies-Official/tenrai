use super::{
    block_routes::stored_summary,
    feed::{Feed, now_millis},
    live::{self, saturating_u32},
    pending::{Outcome, PendingTracker, removal},
    snapshot,
};
use crate::chain::{
    bootstrap::ChainStore,
    events::NodeEvent,
    follow::RawWorkPayload,
    transaction_status::{TerminalStatuses, finalized_status},
};
use crate::p2p::host::NodeHost;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tenrai_client_api::{
    AtomAmount, BlockSummary, CutFinalizedEvent, CutSummary, FinalizedCut, Hash384Hex, MempoolInfo,
    MempoolRemovalReason, MinerTag, SocketEvent, SyncStatus, TransactionLifecycle,
    TransactionSummary, WorkTally,
};
use tenrai_primitives::{Address, Hash384};
use tenrai_traidag::{FinalizedAnchorDescriptor, miner_tag};
use tenrai_traidag_storage::CutRegistrationRecord;
use tokio::{
    sync::broadcast::{self, error::RecvError},
    time::{MissedTickBehavior, interval},
};

const BACKFILL_CUTS: u64 = 32;
const TRANSACTIONS_PER_CUT: usize = 256;
const TICK: Duration = Duration::from_secs(1);
const PENDING_TICK: Duration = Duration::from_millis(50);

pub(crate) async fn run(node: NodeHost, feed: Arc<Feed>) {
    let Some(mut cuts) = subscribe(&node) else {
        tracing::warn!("node API could not subscribe to finalized cuts");
        return;
    };
    let Ok(chain) = node.chain_store() else {
        tracing::warn!("node API could not open the chain store");
        return;
    };
    let mut work = node.subscribe_work();
    let mut transactions = node.subscribe_transactions();
    refresh(&node, &feed).await;
    backfill(&node, &feed).await;

    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut pending_tick = interval(PENDING_TICK);
    pending_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut pending = PendingTracker::default();
    let mut last_sync = None;
    let mut last_mempool = None;
    loop {
        tokio::select! {
            event = cuts.recv() => match event {
                Ok(NodeEvent::CutFinalized(event)) => {
                    on_cut(&node, &chain, &feed, event, &mut pending).await;
                }
                Ok(_) => {}
                Err(RecvError::Lagged(_)) => {
                    refresh(&node, &feed).await;
                    count_work(&node, &feed).await;
                }
                Err(RecvError::Closed) => return,
            },
            raw = work.recv() => match raw {
                Ok(raw) => on_block(&feed, &raw),
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
            id = transactions.recv() => match id {
                Ok(id) => {
                    on_transaction(&feed, id);
                    if feed.wants_pending() {
                        pending.queue(id);
                    }
                }
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
            _ = tick.tick() => on_tick(&node, &feed, &mut last_sync, &mut last_mempool),
            _ = pending_tick.tick() => pending.scan(&node, &feed),
        }
    }
}

fn subscribe(node: &NodeHost) -> Option<broadcast::Receiver<NodeEvent>> {
    let shared = node.shared_engine();
    let engine = shared.read().ok()?;
    engine.subscribe_events().ok().map(|(_, events)| events)
}

fn chain_and_anchor(node: &NodeHost) -> Option<(ChainStore, Option<FinalizedAnchorDescriptor>)> {
    let shared = node.shared_engine();
    let engine = shared.read().ok()?;
    Some((engine.chain().clone(), engine.work_anchor()))
}

async fn refresh(node: &NodeHost, feed: &Arc<Feed>) {
    let node = node.clone();
    let feed = Arc::clone(feed);
    let _ = tokio::task::spawn_blocking(move || {
        let Some((chain, anchor)) = chain_and_anchor(&node) else {
            return;
        };
        let previous = feed.snapshot();
        match snapshot::build_with_previous(&chain, anchor, previous.as_deref()) {
            Ok(snapshot) => feed.store_snapshot(snapshot),
            Err(error) => tracing::warn!(%error, "node API could not rebuild its chain snapshot"),
        }
    })
    .await;
}

async fn backfill(node: &NodeHost, feed: &Arc<Feed>) {
    let node = node.clone();
    let feed = Arc::clone(feed);
    let _ = tokio::task::spawn_blocking(move || {
        let Some((chain, _)) = chain_and_anchor(&node) else {
            return;
        };
        let Ok(head) = chain.finalized_head() else {
            return;
        };
        feed.replace_work(stored_work(&chain, head.height()));
        let first = head
            .height()
            .saturating_sub(BACKFILL_CUTS.saturating_sub(1))
            .max(1);
        for summary in (first..=head.height()).filter_map(|height| stored_summary(&chain, height)) {
            let hashes = registered_hashes(&chain, summary.cut, summary.registered_blocks);
            feed.push_cut(summary, hashes);
        }
    })
    .await;
}

/// After missed cuts the tally has a gap, so it is read again from storage.
async fn count_work(node: &NodeHost, feed: &Arc<Feed>) {
    let node = node.clone();
    let feed = Arc::clone(feed);
    let _ = tokio::task::spawn_blocking(move || {
        let Some((chain, _)) = chain_and_anchor(&node) else {
            return;
        };
        if let Ok(head) = chain.finalized_head() {
            feed.replace_work(stored_work(&chain, head.height()));
        }
    })
    .await;
}

fn stored_work(chain: &ChainStore, newest: u64) -> WorkTally {
    WorkTally::from_newest((1..=newest).rev().map_while(|height| {
        chain
            .store()
            .historical_cut(chain.genesis(), chain.rules(), height)
            .ok()
            .flatten()
            .map(|cut| (height, saturating_u32(cut.registrations.len())))
    }))
}

pub(super) fn registered_hashes(chain: &ChainStore, cut: FinalizedCut, count: u32) -> Option<f64> {
    if count == 0 {
        return Some(0.0);
    }
    let id = Hash384::from(cut.cut_id);
    let raw = chain.store().raw_registration_record(id).ok()??;
    let limits = chain
        .rules()
        .at(cut.height)
        .admission()
        .registration_limits();
    let record = CutRegistrationRecord::decode(&raw, limits, limits.blocks).ok()?;
    if record.finalized_cut_id() != id
        || record.finalized_height() != cut.height
        || record.entries().len() != count as usize
    {
        return None;
    }
    let anchors = record.entries().iter().map(|entry| {
        let work = entry.registered();
        (work.anchor_height(), work.work_ref())
    });
    anchor_hashes(anchors, |height| {
        let (_, anchor) = chain
            .store()
            .finalized_anchor_at(chain.genesis(), chain.rules(), height)
            .ok()?;
        Some((anchor.work_ref(), anchor.daa_target().to_be_bytes()))
    })
}

// Several mining anchors can contribute to one cut. Resolve each distinct anchor once.
pub(super) fn anchor_hashes(
    registrations: impl Iterator<Item = (u64, Hash384)>,
    mut resolve: impl FnMut(u64) -> Option<(Hash384, [u8; 32])>,
) -> Option<f64> {
    let mut groups = BTreeMap::new();
    for (height, work_ref) in registrations {
        *groups.entry((height, work_ref)).or_insert(0_u32) += 1;
    }
    let mut hashes = 0.0;
    for ((height, work_ref), count) in groups {
        let (reference, target) = resolve(height)?;
        if reference != work_ref {
            return None;
        }
        hashes += f64::from(count) * snapshot::expected_hashes(target);
    }
    Some(hashes)
}

/// Stored commit time, so it survives a restart.
async fn on_cut(
    node: &NodeHost,
    chain: &ChainStore,
    feed: &Arc<Feed>,
    event: CutFinalizedEvent,
    pending: &mut PendingTracker,
) {
    let now = now_millis();
    let (store, height) = (chain.clone(), event.cut.height);
    let (committed, hashes) = tokio::task::spawn_blocking(move || {
        let committed = store
            .store()
            .cut_summary(height)
            .ok()
            .flatten()
            .map(|summary| summary.finalized_at_millis())
            .unwrap_or(now);
        (
            committed,
            registered_hashes(&store, event.cut, event.registered_work),
        )
    })
    .await
    .unwrap_or((now, None));
    let rewards = event.rewards.iter().fold(0_u128, |total, reward| {
        total.saturating_add(reward.amount.atoms())
    });
    let summary = CutSummary {
        cut: event.cut,
        registered_blocks: event.registered_work,
        executed_blocks: event.executed_work,
        rewards: Some(AtomAmount::new(rewards)),
        stake_rewards: event.stake_rewards,
        finalized_at_millis: Some(committed),
    };
    feed.push_cut(summary.clone(), hashes);
    feed.push_rewards(event.cut.height, event.rewards);
    refresh(node, feed).await;
    feed.publish(SocketEvent::CutFinalized(summary));
    let store = chain.clone();
    let target = Arc::clone(feed);
    let tracking = !pending.is_idle();
    let finalized = tokio::task::spawn_blocking(move || {
        record_finalized(&store, &target, height, committed, tracking)
    })
    .await
    .unwrap_or_default();
    if tracking {
        settle_pending(node, chain, feed, pending, &finalized).await;
    }
}

async fn settle_pending(
    node: &NodeHost,
    chain: &ChainStore,
    feed: &Feed,
    pending: &mut PendingTracker,
    finalized: &[Outcome],
) {
    let unresolved = pending.settle(node, feed, finalized);
    if unresolved.is_empty() {
        return;
    }
    let store = chain.clone();
    let to_lookup = unresolved.clone();
    let checked = tokio::task::spawn_blocking(move || {
        let mut statuses = TerminalStatuses::new(&store);
        let mut results = Vec::with_capacity(to_lookup.len());
        let mut retry = Vec::new();
        for id in to_lookup {
            match statuses.read(id) {
                Ok(status) => {
                    let outcome = status.as_ref().and_then(removal)
                        .map(|(reason, height)| (id, reason, height));
                    results.push((id, outcome));
                }
                Err(error) => {
                    if retry.is_empty() {
                        tracing::warn!(%error, "node API could not read a finalized transaction status");
                    }
                    retry.push(id);
                }
            }
        }
        (results, retry)
    })
    .await;
    match checked {
        Ok((outcomes, retry)) => {
            pending.settle_durable(node, feed, outcomes);
            pending.retry(retry);
        }
        Err(_) => pending.retry(unresolved),
    }
}

// Build the recent list and pending notifications from the same storage pages.
pub(super) fn record_finalized(
    chain: &ChainStore,
    feed: &Feed,
    height: u64,
    now: u64,
    tracking: bool,
) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    match chain
        .store()
        .private_funding_at_height(height, chain.rules())
    {
        Ok(funding) => {
            for facts in funding {
                let id = facts.transaction().body().transaction_id();
                feed.push_transaction(TransactionSummary {
                    transaction_id: Hash384Hex::new(id),
                    lifecycle: TransactionLifecycle::Finalized,
                    failure: None,
                    finalized_height: Some(height),
                    block_id: None,
                    seen_at_millis: now,
                });
                if tracking {
                    outcomes.push((id, MempoolRemovalReason::Finalized, Some(height)));
                }
            }
        }
        Err(error) => tracing::warn!(height, %error, "could not read finalized funding"),
    }
    let mut after = None;
    loop {
        let page = match chain.store().finalized_transaction_locations_at_height(
            height,
            after,
            TRANSACTIONS_PER_CUT,
        ) {
            Ok(page) => page,
            Err(error) => {
                tracing::warn!(height, %error, "could not read finalized transactions");
                return outcomes;
            }
        };
        for record in page.records() {
            let status = finalized_status(*record, None);
            if tracking && let Some((reason, height)) = removal(&status) {
                outcomes.push((record.transaction_id(), reason, height));
            }
            feed.push_transaction(TransactionSummary {
                transaction_id: status.transaction_id,
                lifecycle: status.lifecycle,
                failure: status.failure,
                finalized_height: Some(height),
                block_id: Some(Hash384Hex::new(record.location().work_id())),
                seen_at_millis: now,
            });
        }
        match page.next_after() {
            Some(next) => after = Some(next),
            None => return outcomes,
        }
    }
}

fn on_block(feed: &Feed, raw: &RawWorkPayload) {
    let now = now_millis();
    feed.with_meter(|meter| meter.record_received(now));
    let summary = BlockSummary {
        block_id: Hash384Hex::new(raw.header.block_id()),
        parents: raw
            .body
            .parents()
            .ids()
            .iter()
            .copied()
            .map(Hash384Hex::new)
            .collect(),
        transactions: live::saturating_u32(raw.body.transactions().len()),
        reward_address: Address::new(raw.header.reward_lock()).to_text(feed.address_network()),
        miner_tag: miner_tag(&raw.header.extranonce()).and_then(|tag| MinerTag::new(tag).ok()),
        seen_at_millis: now,
    };
    feed.push_block(summary.clone());
    feed.publish(SocketEvent::BlockAccepted(summary));
}

fn on_transaction(feed: &Feed, id: Hash384) {
    let now = now_millis();
    feed.with_meter(|meter| meter.record_transaction(now));
    feed.push_transaction(TransactionSummary {
        transaction_id: Hash384Hex::new(id),
        lifecycle: TransactionLifecycle::Processing,
        failure: None,
        finalized_height: None,
        block_id: None,
        seen_at_millis: now,
    });
}

fn on_tick(
    node: &NodeHost,
    feed: &Feed,
    last_sync: &mut Option<SyncStatus>,
    last_mempool: &mut Option<MempoolInfo>,
) {
    feed.publish(SocketEvent::Rates(feed.rates()));
    if let Some(snapshot) = feed.snapshot() {
        let sync = live::sync_status(node, snapshot.head.height());
        if last_sync.as_ref() != Some(&sync) {
            *last_sync = Some(sync.clone());
            feed.publish(SocketEvent::Sync(sync));
        }
    }
    let shared = node.shared_engine();
    let info = match shared.try_read() {
        Ok(engine) => live::mempool_info(&engine),
        Err(_) => return,
    };
    if last_mempool.as_ref() != Some(&info) {
        *last_mempool = Some(info.clone());
        feed.publish(SocketEvent::Mempool(info));
    }
}
