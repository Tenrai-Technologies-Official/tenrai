use crate::{chain::bootstrap::ChainStore, p2p::host::NodeHost};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tokio::sync::Notify;

const MAX_TRACKED: usize = 64;
const OBSERVE_FOR: Duration = Duration::from_secs(600);
const POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
pub(crate) enum MiningBusyReason {
    LaneTimeout,
    EngineDeadline,
    StaleAdmission,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum CandidateValidation {
    #[default]
    HeaderDecoded,
    WorkVerified,
    BodyAuthorized,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CandidateProgress {
    pub(crate) window_end: Option<u64>,
    pub(crate) validation: CandidateValidation,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct MiningBusyCounts {
    lane_timeout: u64,
    engine_deadline: u64,
    stale_admission: u64,
    tracking_limit: u64,
}

#[derive(Debug)]
struct Candidate {
    first: Instant,
    progress: CandidateProgress,
    busy_attempts: u64,
    acknowledgement: Option<&'static str>,
}

#[derive(Debug, Default)]
struct State {
    candidates: BTreeMap<Hash384, Candidate>,
    counts: MiningBusyCounts,
}

#[derive(Debug, Default)]
pub(crate) struct MiningDiagnostics {
    state: Mutex<State>,
    active: AtomicBool,
    added: Notify,
}

impl MiningDiagnostics {
    pub(crate) fn busy(
        &self,
        reason: MiningBusyReason,
        block_id: Option<Hash384>,
        progress: CandidateProgress,
        elapsed: Duration,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let count = match reason {
            MiningBusyReason::LaneTimeout => &mut state.counts.lane_timeout,
            MiningBusyReason::EngineDeadline => &mut state.counts.engine_deadline,
            MiningBusyReason::StaleAdmission => &mut state.counts.stale_admission,
        };
        *count = count.saturating_add(1);
        let Some(block_id) = block_id else {
            return;
        };
        let full = state.candidates.len() >= MAX_TRACKED;
        match state.candidates.entry(block_id) {
            Entry::Occupied(mut held) => {
                let held = held.get_mut();
                held.busy_attempts = held.busy_attempts.saturating_add(1);
                held.update_progress(progress);
            }
            Entry::Vacant(_) if full => {
                state.counts.tracking_limit = state.counts.tracking_limit.saturating_add(1);
            }
            Entry::Vacant(slot) => {
                slot.insert(Candidate {
                    first: Instant::now(),
                    progress,
                    busy_attempts: 1,
                    acknowledgement: None,
                });
                self.active.store(true, Ordering::Release);
                drop(state);
                self.added.notify_one();
                tracing::info!(
                    block_id = %block_id.to_hex(),
                    ?reason,
                    validation = ?progress.validation,
                    window_end = ?progress.window_end,
                    attempt_ms = elapsed.as_millis(),
                    "mining candidate awaits retry"
                );
            }
        }
    }

    pub(crate) fn acknowledged(
        &self,
        block_id: Hash384,
        progress: CandidateProgress,
        outcome: &'static str,
    ) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(held) = state.candidates.get_mut(&block_id) else {
            return;
        };
        held.update_progress(progress);
        if held.acknowledgement.is_none() {
            held.acknowledgement = Some(outcome);
            let busy_attempts = held.busy_attempts;
            drop(state);
            tracing::info!(%outcome, block_id = %block_id.to_hex(), busy_attempts, "mining candidate retry acknowledged");
        }
    }

    pub(super) fn log_busy(&self) {
        let counts = self.take_counts();
        if counts != MiningBusyCounts::default() {
            tracing::warn!(
                lane_timeouts = counts.lane_timeout,
                engine_deadlines = counts.engine_deadline,
                stale_admissions = counts.stale_admission,
                attempts_over_tracking_limit = counts.tracking_limit,
                "mining candidate admission busy"
            );
        }
    }

    fn take_counts(&self) -> MiningBusyCounts {
        self.state
            .lock()
            .map(|mut state| std::mem::take(&mut state.counts))
            .unwrap_or_default()
    }

    fn ready(&self, height: Option<u64>, now: Instant) -> Vec<(Hash384, Candidate, bool)> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        let due = state
            .candidates
            .extract_if(.., |_, entry| {
                window_closed(height, entry.progress.window_end)
                    || now.saturating_duration_since(entry.first) >= OBSERVE_FOR
            })
            .map(|(id, entry)| {
                let closed = window_closed(height, entry.progress.window_end);
                (id, entry, closed)
            })
            .collect();
        self.active
            .store(!state.candidates.is_empty(), Ordering::Release);
        due
    }

    fn settle(&self, chain: &ChainStore) {
        let height = chain.try_finalized_head().ok().map(|head| head.height());
        for (block_id, entry, closed) in self.ready(height, Instant::now()) {
            let (outcome, registered_height) = match chain
                .store()
                .work_registration_height(block_id)
            {
                Ok(Some(height)) => ("registered", Some(height)),
                Ok(None) if closed => ("window_closed", None),
                Ok(None) => ("observation_ended", None),
                Err(error) => {
                    tracing::debug!(%error, block_id = %block_id.to_hex(), "candidate registration could not be read");
                    ("registration_unavailable", None)
                }
            };
            tracing::info!(
                block_id = %block_id.to_hex(),
                outcome,
                finalized_height = ?height,
                registered_height = ?registered_height,
                window_end = ?entry.progress.window_end,
                validation = ?entry.progress.validation,
                busy_attempts = entry.busy_attempts,
                acknowledgement = ?entry.acknowledgement,
                "mining candidate observation finished"
            );
        }
    }
}

impl Candidate {
    fn update_progress(&mut self, progress: CandidateProgress) {
        self.progress.window_end = progress.window_end.or(self.progress.window_end);
        self.progress.validation = self.progress.validation.max(progress.validation);
    }
}

fn window_closed(height: Option<u64>, end: Option<u64>) -> bool {
    height.zip(end).is_some_and(|(height, end)| height >= end)
}

pub(crate) async fn watch_mining_candidates(node: NodeHost) {
    let Ok(chain) = node.chain_store() else {
        return;
    };
    let submissions = node.submissions();
    loop {
        if !submissions.mining.active.load(Ordering::Acquire) {
            submissions.mining.added.notified().await;
            continue;
        }
        let chain = chain.clone();
        let submissions = submissions.clone();
        if tokio::task::spawn_blocking(move || submissions.mining.settle(&chain))
            .await
            .is_err()
        {
            return;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn mining_candidate_reports_a_lane_timeout_and_an_engine_deadline_separately() {
        use crate::api::{build_state, pool_routes::mining_candidate};
        use crate::chain::{
            api_limits::{RpcLane, RpcLimits},
            engine::{
                EngineLock,
                tests::{directory, engine, mine},
            },
        };
        use crate::p2p::host::HostError;
        use axum::{Json, extract::State as AxumState, http::StatusCode, response::IntoResponse};
        use std::sync::Arc;
        use tenrai_auth::{MlDsa65KeygenSeed, api_envelope::ResponseSigner};

        let path = directory("mining-candidate-busy");
        let mut engine = engine(&path);
        engine.advance().unwrap();
        let block_id = mine(&mut engine, 2);
        let work = engine.pool().get(block_id).unwrap();
        let header = work.header.clone();
        let body = work.body.clone();
        let request = || {
            let fields = serde_json::json!({
                "header_hex": hex::encode(header.encode()),
                "body_hex": hex::encode(body.encode()),
            });
            Json(serde_json::from_value(fields).unwrap())
        };
        let shared = Arc::new(EngineLock::new(engine));
        let node = NodeHost::new(shared.clone());
        let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([7; 32])));
        let (state, _, _) = build_state(
            node.clone(),
            signer,
            RpcLimits {
                mining_slots: 1,
                ..RpcLimits::default()
            },
        )
        .unwrap();

        let permit = state.admission.try_acquire(RpcLane::Mining).unwrap();
        let Err(failure) = mining_candidate(AxumState(state.clone()), request()).await else {
            panic!("a saturated mining lane should refuse the candidate");
        };
        assert_eq!(
            failure.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        drop(permit);
        {
            let _guard = shared.write().unwrap();
            let error = node.submit_mined_work(header.clone(), body.clone(), Instant::now());
            assert!(matches!(error, Err(HostError::Busy)));
        }
        assert!(mining_candidate(AxumState(state), request()).await.is_ok());

        let submissions = node.submissions();
        let tracking = &submissions.mining;
        let counts = tracking.take_counts();
        assert_eq!(counts.lane_timeout, 1);
        assert_eq!(counts.engine_deadline, 1);
        assert_eq!(counts.stale_admission, 0);
        let records = tracking.ready(None, Instant::now() + OBSERVE_FOR);
        let [(id, entry, false)] = records.as_slice() else {
            panic!("expected one candidate across both retries");
        };
        assert_eq!(*id, block_id);
        assert_eq!(entry.busy_attempts, 2);
        assert_eq!(entry.acknowledgement, Some("known"));
        shared.write().unwrap().advance().unwrap();
        let chain = node.chain_store().unwrap();
        assert_eq!(
            chain.store().work_registration_height(block_id).unwrap(),
            Some(2)
        );

        drop((chain, node, shared));
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn busy_counts_distinguish_reasons_and_limit_distinct_candidates() {
        let tracking = MiningDiagnostics::default();
        let progress = CandidateProgress::default();
        tracking.busy(
            MiningBusyReason::LaneTimeout,
            None,
            progress,
            Duration::ZERO,
        );
        for n in 0..MAX_TRACKED as u8 {
            tracking.busy(
                MiningBusyReason::EngineDeadline,
                Some(Hash384([n; 48])),
                progress,
                Duration::ZERO,
            );
        }
        for block_id in [Hash384::ZERO, Hash384([u8::MAX; 48])] {
            tracking.busy(
                MiningBusyReason::StaleAdmission,
                Some(block_id),
                progress,
                Duration::ZERO,
            );
        }

        assert_eq!(
            tracking.take_counts(),
            MiningBusyCounts {
                lane_timeout: 1,
                engine_deadline: MAX_TRACKED as u64,
                stale_admission: 2,
                tracking_limit: 1,
            }
        );
        assert_eq!(tracking.take_counts(), MiningBusyCounts::default());
        let state = tracking.state.lock().unwrap();
        assert_eq!(state.candidates.len(), MAX_TRACKED);
        assert_eq!(state.candidates[&Hash384::ZERO].busy_attempts, 2);
    }

    #[test]
    fn retry_progress_stays_with_the_id_until_its_registration_window_closes() {
        let tracking = MiningDiagnostics::default();
        let candidate = Hash384([1; 48]);
        let unknown = Hash384([2; 48]);
        for id in [candidate, unknown] {
            tracking.busy(
                MiningBusyReason::LaneTimeout,
                Some(id),
                CandidateProgress::default(),
                Duration::ZERO,
            );
        }
        tracking.acknowledged(
            candidate,
            CandidateProgress {
                window_end: Some(96),
                validation: CandidateValidation::BodyAuthorized,
            },
            "accepted",
        );
        tracking.busy(
            MiningBusyReason::EngineDeadline,
            Some(candidate),
            CandidateProgress::default(),
            Duration::ZERO,
        );

        let now = Instant::now();
        assert!(tracking.ready(Some(95), now).is_empty());
        let result = tracking.ready(Some(96), now);
        let [(id, entry, closed)] = result.as_slice() else {
            panic!("expected one timed-out candidate with a known registration window");
        };
        assert_eq!(*id, candidate);
        assert!(*closed);
        assert_eq!(
            entry.progress.validation,
            CandidateValidation::BodyAuthorized
        );
        assert_eq!(entry.acknowledgement, Some("accepted"));
        assert_eq!(entry.busy_attempts, 2);

        let result = tracking.ready(None, now + OBSERVE_FOR);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, unknown);
        assert!(!result[0].2);
        assert!(!tracking.active.load(Ordering::Acquire));
    }
}
