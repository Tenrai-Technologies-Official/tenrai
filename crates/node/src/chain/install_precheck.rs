use super::bootstrap::ChainStore;
use super::engine::AvailabilityPlan;
use super::follow::RawWorkPayload;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;
use tenrai_traidag::{
    AvailabilityQueue, AvailabilityTransition, CutCandidate, FinalizedHead, OutPoint,
    WorkRegistration,
};
use tenrai_traidag_storage::{CertifiedCutInstallError, PrecheckedAvailability, StateWrite};

/// Precompute the install check while votes arrive. Reuse it only for the same
/// candidate and predecessor.
pub(crate) struct InstallPrecheck {
    chain: ChainStore,
    height: u64,
    head: Vec<u8>,
    after: Vec<u8>,
    state_nodes: Arc<[StateWrite]>,
    next_outputs: Vec<OutPoint>,
    availability: Option<AvailabilityPrecheck>,
}

/// Reuse checked availability records only for the exact candidate and predecessor.
pub(super) struct AvailabilityPrecheck {
    predecessor: FinalizedHead,
    candidate: CutCandidate,
    availability_queue: AvailabilityQueue,
    registered: Vec<(WorkRegistration, RawWorkPayload)>,
    transition: AvailabilityTransition,
    admitted: Vec<RawWorkPayload>,
    requires_artifacts: bool,
    checked: Arc<Mutex<Option<PrecheckedAvailability>>>,
}

impl AvailabilityPrecheck {
    pub(super) fn new(
        predecessor: FinalizedHead,
        candidate: CutCandidate,
        availability_queue: AvailabilityQueue,
        registered: Vec<(WorkRegistration, RawWorkPayload)>,
        availability: &AvailabilityPlan,
        checked: Arc<Mutex<Option<PrecheckedAvailability>>>,
    ) -> Self {
        Self {
            predecessor,
            candidate,
            availability_queue,
            registered,
            transition: availability.transition.clone(),
            admitted: availability.admitted_work(),
            requires_artifacts: availability.requires_artifacts(),
            checked,
        }
    }
}

impl InstallPrecheck {
    pub(super) fn new(
        chain: ChainStore,
        height: u64,
        head: Vec<u8>,
        after: Vec<u8>,
        state_nodes: Arc<[StateWrite]>,
        next_outputs: Vec<OutPoint>,
        availability: Option<AvailabilityPrecheck>,
    ) -> Self {
        Self {
            chain,
            height,
            head,
            after,
            state_nodes,
            next_outputs,
            availability,
        }
    }

    pub(crate) const fn height(&self) -> u64 {
        self.height
    }

    /// `true` once the result waits for the install; `false` when the head moved on.
    pub(crate) fn run(mut self) -> Result<bool, CertifiedCutInstallError> {
        let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
            tenrai_traidag::read_purpose::ReadPurpose::Precheck,
        );
        let _reading = self.chain.store().reading_for_a_cut();
        let checked = self.chain.store().precheck_install_state(
            &self.head,
            &self.after,
            self.state_nodes.clone(),
        )?;
        if checked {
            if let Some(availability) = self.availability.take() {
                self.precheck_availability(availability);
            }
            self.load_next_prefix_paths();
        }
        Ok(checked)
    }

    fn precheck_availability(&self, availability: AvailabilityPrecheck) {
        let started = Instant::now();
        let rules = self.chain.rules();
        let checked = super::engine::availability_parts::availability_parts(
            rules,
            availability.candidate,
            &availability.registered,
            availability.transition,
            &availability.admitted,
            availability.requires_artifacts,
        )
        .map_err(|error| error.to_string())
        .and_then(|parts| {
            self.chain
                .store()
                .precheck_availability(
                    self.chain.genesis(),
                    rules,
                    availability.predecessor,
                    availability.candidate,
                    &availability.availability_queue,
                    parts,
                )
                .map_err(|error| error.to_string())
        });
        match checked {
            Ok(Some(prechecked)) => {
                *availability
                    .checked
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(prechecked);
                tracing::debug!(
                    height = self.height,
                    millis = started.elapsed().as_millis(),
                    "cut availability checked ahead"
                );
            }
            Ok(None) => {}
            Err(error) => tracing::debug!(
                height = self.height,
                %error,
                "cut availability could not be checked ahead"
            ),
        }
    }

    /// The paths the next cut's prefix reads, loaded from the current state. The parts of them
    /// this cut does not rewrite are the slow disk reads the prefix would otherwise wait for
    /// after the install. Only reads: what the prefix computes does not depend on the cache.
    fn load_next_prefix_paths(&self) {
        if self.next_outputs.is_empty() {
            return;
        }
        let started = Instant::now();
        let Ok(view) = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), self.chain.rules())
        else {
            return;
        };
        super::engine::warm_paths::warm_spent_outputs(
            &view.state_nodes(),
            view.state(),
            self.next_outputs.clone(),
        );
        tracing::debug!(
            height = self.height.saturating_add(1),
            outputs = self.next_outputs.len(),
            millis = started.elapsed().as_millis(),
            "next cut prefix paths loaded ahead"
        );
    }
}
