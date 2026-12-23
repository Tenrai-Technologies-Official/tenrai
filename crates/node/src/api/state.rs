use super::{
    error::Failure,
    feed::Feed,
    request_limit::{RequestRateLimiter, StreamLease, StreamLimiter},
    snapshot::ChainSnapshot,
};
use crate::chain::{
    api_limits::{RpcAdmission, RpcLane},
    bootstrap::ChainStore,
    engine::{CutEngine, note_engine_lock},
    transaction_status::{TerminalStatuses, finalized_status_from_store},
    transaction_status_events::{
        TransactionStatusSubscription, TransactionStatusSubscriptionError,
    },
};
use crate::p2p::host::NodeHost;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, TryLockError},
    time::{Duration, Instant},
};
use tenrai_client_api::TransactionStatus;
use tenrai_primitives::Hash384;
use tokio::sync::OwnedSemaphorePermit;

const ENGINE_WAIT: Duration = Duration::from_millis(250);
const ENGINE_RETRY: Duration = Duration::from_millis(2);

/// Shared by every route; cloning it is cheap.
#[derive(Clone)]
pub(crate) struct ApiState {
    pub(crate) node: NodeHost,
    pub(crate) identity: Arc<String>,
    pub(crate) admission: RpcAdmission,
    pub(crate) request_limiter: RequestRateLimiter,
    pub(crate) private_limiter: RequestRateLimiter,
    pub(crate) stream_limiter: StreamLimiter,
    pub(crate) feed: Arc<Feed>,
    pub(crate) chain: ChainStore,
    pub(crate) uptime: Arc<std::sync::Mutex<super::uptime::UptimeWindow>>,
    pub(crate) templates: crate::chain::mempool::TemplateBook,
}

impl ApiState {
    pub(crate) async fn admit(&self, lane: RpcLane) -> Result<OwnedSemaphorePermit, Failure> {
        self.admission.acquire(lane).await.ok_or_else(Failure::busy)
    }

    pub(crate) fn admit_now(&self, lane: RpcLane) -> Result<OwnedSemaphorePermit, Failure> {
        self.admission
            .try_acquire(lane)
            .map_err(|_| Failure::busy())
    }

    pub(crate) fn admit_stream(&self, client: IpAddr) -> Result<StreamLease, Failure> {
        self.stream_limiter
            .try_acquire(client)
            .ok_or_else(Failure::rate_limited)
    }

    pub(crate) fn snapshot(&self) -> Result<Arc<ChainSnapshot>, Failure> {
        self.feed.snapshot().ok_or(Failure::unavailable(
            "the node is still loading its chain view",
        ))
    }

    /// Resolves terminal records off-lock; a local snapshot remains advisory.
    pub(crate) async fn transaction_status(
        &self,
        transaction_id: Hash384,
    ) -> Result<Option<TransactionStatus>, Failure> {
        let mut statuses = self
            .transaction_statuses(BTreeSet::from([transaction_id]))
            .await?;
        Ok(statuses.remove(&transaction_id))
    }

    /// Resolves a bounded batch without holding the engine lock across RocksDB. A busy engine holds
    /// back only what it alone knows: what the store holds final is answered without it.
    pub(crate) async fn transaction_statuses(
        &self,
        transaction_ids: BTreeSet<Hash384>,
    ) -> Result<BTreeMap<Hash384, TransactionStatus>, Failure> {
        let ids = transaction_ids.into_iter().collect::<Vec<_>>();
        let asked = ids.len();
        let local = self
            .with_engine(|engine| {
                Ok(ids
                    .iter()
                    .filter_map(|id| {
                        engine
                            .local_transaction_status(*id)
                            .map(|status| (*id, status))
                    })
                    .collect::<BTreeMap<_, _>>())
            })
            .await;
        let finalized = self
            .query(move |chain| {
                let mut finalized = BTreeMap::new();
                let mut statuses = TerminalStatuses::new(&chain);
                for id in ids {
                    let status = statuses.read(id).map_err(|_| {
                        Failure::unavailable("the transaction index is unavailable")
                    })?;
                    if let Some(status) = status {
                        finalized.insert(id, status);
                    }
                }
                Ok(finalized)
            })
            .await?;
        let mut statuses = match local {
            Ok(statuses) => statuses,
            Err(failure) if failure == Failure::busy() && finalized.len() == asked => {
                BTreeMap::new()
            }
            Err(failure) => return Err(failure),
        };
        statuses.extend(finalized);
        Ok(statuses)
    }

    /// Reads a terminal status under the storage budget, never the engine lock.
    pub(crate) async fn finalized_transaction_status(
        &self,
        transaction_id: Hash384,
    ) -> Result<Option<TransactionStatus>, Failure> {
        self.query(move |chain| {
            let status = finalized_status_from_store(&chain, transaction_id)
                .map_err(|_| Failure::unavailable("the transaction index is unavailable"))?;
            Ok(status)
        })
        .await
    }

    /// Joins a local watch after taking a durable status snapshot.
    pub(crate) async fn subscribe_transaction_status(
        &self,
        transaction_id: Hash384,
    ) -> Result<TransactionStatusSubscription, Failure> {
        let durable = self.finalized_transaction_status(transaction_id).await?;
        let subscription = self
            .with_engine_mut(|engine| {
                Ok(engine.subscribe_transaction_status(transaction_id, durable))
            })
            .await?;
        match subscription {
            Ok(subscription) => {
                self.reconcile_transaction_watch(transaction_id).await?;
                Ok(subscription)
            }
            Err(TransactionStatusSubscriptionError::NotFound) => {
                // A cut can commit between the durable read and local snapshot.
                let durable = self.finalized_transaction_status(transaction_id).await?;
                let subscription = self
                    .with_engine_mut(|engine| {
                        engine
                            .subscribe_transaction_status(transaction_id, durable)
                            .map_err(subscription_failure)
                    })
                    .await?;
                self.reconcile_transaction_watch(transaction_id).await?;
                Ok(subscription)
            }
            Err(error) => Err(subscription_failure(error)),
        }
    }

    async fn reconcile_transaction_watch(&self, transaction_id: Hash384) -> Result<(), Failure> {
        let durable = self.finalized_transaction_status(transaction_id).await?;
        self.with_engine_mut(|engine| {
            engine.reconcile_durable_transaction_status(durable);
            Ok(())
        })
        .await
    }

    /// Submissions hold the engine often, so reads wait briefly.
    /// A node that keeps only part of the history cannot tell an old transaction from none.
    pub(crate) fn unknown_transaction(&self) -> Failure {
        let partial = self
            .chain
            .storage_status()
            .is_ok_and(|status| status.body_history_floor > 0);
        if partial {
            Failure::not_held("this node knows no such transaction, but it keeps no older history")
        } else {
            Failure::not_found("the transaction is unknown to this node")
        }
    }

    pub(crate) async fn with_engine<T>(
        &self,
        read: impl FnOnce(&CutEngine) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        self.with_engine_within(ENGINE_WAIT, read).await
    }

    pub(crate) async fn with_engine_within<T>(
        &self,
        wait: Duration,
        read: impl FnOnce(&CutEngine) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let shared = self.node.shared_engine();
        let asked = Instant::now();
        let deadline = asked + wait;
        loop {
            match shared.try_read() {
                Ok(engine) => {
                    let granted = Instant::now();
                    let result = read(&engine);
                    drop(engine);
                    note_engine_lock(std::panic::Location::caller(), asked, granted);
                    return result;
                }
                Err(TryLockError::Poisoned(_)) => return Err(Failure::internal()),
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                    return Err(Failure::busy());
                }
                Err(TryLockError::WouldBlock) => {}
            }
            tokio::time::sleep(ENGINE_RETRY).await;
        }
    }

    /// A transaction watch changes the engine; it waits as briefly as a read.
    async fn with_engine_mut<T>(
        &self,
        change: impl FnOnce(&mut CutEngine) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let shared = self.node.shared_engine();
        let asked = Instant::now();
        let deadline = asked + ENGINE_WAIT;
        loop {
            match shared.try_write() {
                Ok(mut engine) => {
                    let granted = Instant::now();
                    let result = change(&mut engine);
                    drop(engine);
                    note_engine_lock(std::panic::Location::caller(), asked, granted);
                    return result;
                }
                Err(TryLockError::Poisoned(_)) => return Err(Failure::internal()),
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                    return Err(Failure::busy());
                }
                Err(TryLockError::WouldBlock) => {}
            }
            tokio::time::sleep(ENGINE_RETRY).await;
        }
    }

    /// Runs a storage read on the blocking pool under the state-query budget.
    pub(crate) async fn query<T>(
        &self,
        read: impl FnOnce(ChainStore) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure>
    where
        T: Send + 'static,
    {
        self.query_in(RpcLane::StateQuery, read).await
    }

    /// A persisted index is readable only after the indexer checks its anchor.
    pub(crate) async fn address_query<T>(
        &self,
        read: impl FnOnce(ChainStore) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure>
    where
        T: Send + 'static,
    {
        if self.feed.address_index_height().is_none() {
            return Err(self.feed.address_index_missing());
        }
        self.query(read).await
    }

    /// Runs an expensive staking-state read under its own small budget.
    pub(crate) async fn stake_query<T>(
        &self,
        read: impl FnOnce(ChainStore) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure>
    where
        T: Send + 'static,
    {
        self.query_in(RpcLane::StakeQuery, read).await
    }

    /// Generates authenticated state proofs under a small dedicated budget.
    pub(crate) async fn proof_query<T>(
        &self,
        read: impl FnOnce(ChainStore) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure>
    where
        T: Send + 'static,
    {
        self.query_in(RpcLane::ProofQuery, read).await
    }

    async fn query_in<T>(
        &self,
        lane: RpcLane,
        read: impl FnOnce(ChainStore) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Failure>
    where
        T: Send + 'static,
    {
        let permit = self.admit(lane).await?;
        let chain = self.chain.clone();
        let response_lease = super::bulk_response::work_lease();
        let body_lease = super::signing::request_work_lease();
        tokio::task::spawn_blocking(move || {
            let _response_lease = response_lease;
            let _body_lease = body_lease;
            let _permit = permit;
            read(chain)
        })
        .await
        .map_err(|_| Failure::internal())?
    }
}

fn subscription_failure(error: TransactionStatusSubscriptionError) -> Failure {
    match error {
        TransactionStatusSubscriptionError::NotFound => {
            Failure::not_found("the transaction is unknown to this node")
        }
        TransactionStatusSubscriptionError::AtCapacity => {
            Failure::unavailable("transaction watches are at capacity")
        }
    }
}
