use super::{AttachedFinalityService, FinalityError, Pacemaker};
use crate::p2p::{availability::AvailabilityMessage, consensus::ConsensusMessage};
use std::collections::BTreeSet;
use tenrai_primitives::Hash384;

/// How many messages of the next height wait for the cut this node is still installing.
const MAX_EARLY_MESSAGES: usize = 128;

/// Buffer the next height's messages and next view's availability messages
/// once the overlay has acknowledged them.
#[derive(Default)]
pub(super) struct EarlyMessages {
    consensus: Vec<ConsensusMessage>,
    availability: Vec<(Hash384, AvailabilityMessage)>,
    availability_ids: BTreeSet<Hash384>,
    /// Where the held messages were last sorted; none of them is due before the round moves on.
    sorted_at: Option<(u64, u64)>,
}

pub(super) fn is_next(height: u64, open: u64) -> bool {
    open != 0 && height == open.saturating_add(1)
}

impl EarlyMessages {
    pub(super) fn hold_consensus(&mut self, message: ConsensusMessage) -> bool {
        if self.consensus.len() < MAX_EARLY_MESSAGES {
            self.consensus.push(message);
            return true;
        }
        false
    }

    pub(super) fn hold_availability(&mut self, message: AvailabilityMessage) -> bool {
        let id = message.id();
        if self.availability_ids.contains(&id) {
            return true;
        }
        if self.availability.len() < MAX_EARLY_MESSAGES {
            self.availability_ids.insert(id);
            self.availability.push((id, message));
            return true;
        }
        false
    }

    /// The messages of the open height and view; later ones keep waiting, older ones are dropped.
    fn take(
        &mut self,
        (open, view): (u64, u64),
    ) -> (Vec<ConsensusMessage>, Vec<AvailabilityMessage>) {
        self.sorted_at = Some((open, view));
        let consensus = split(&mut self.consensus, open, |message| message.position().1);
        let availability = split(&mut self.availability, (open, view), |(_, message)| {
            (message.target_height(), message.view().unwrap_or(view))
        })
        .into_iter()
        .map(|(_, message)| message)
        .collect();
        self.availability_ids = self.availability.iter().map(|(id, _)| *id).collect();
        (consensus, availability)
    }

    fn is_due(&self, position: (u64, u64)) -> bool {
        (!self.consensus.is_empty() || !self.availability.is_empty())
            && self.sorted_at != Some(position)
    }
}

pub(super) fn split<M, P: Ord>(held: &mut Vec<M>, open: P, position: impl Fn(&M) -> P) -> Vec<M> {
    let (ready, later) = std::mem::take(held)
        .into_iter()
        .filter(|message| position(message) >= open)
        .partition(|message| position(message) == open);
    *held = later;
    ready
}

impl AttachedFinalityService {
    /// Hands the held messages of the height that is open now to the rounds.
    pub(super) fn admit_early(
        &mut self,
        pacemaker: &mut Pacemaker,
        storage_paused: &mut bool,
    ) -> Result<(), FinalityError> {
        let position = self.actor.position();
        if !self.early.is_due(position) {
            return Ok(());
        }
        let (consensus, availability) = self.early.take(position);
        for message in availability {
            if let Err(error) = self.availability.admit(&mut self.actor, message, true) {
                tracing::debug!(%error, "a held availability message was rejected");
            }
        }
        if consensus.is_empty() {
            return Ok(());
        }
        for message in consensus {
            let admitted = self.actor.admit(message);
            self.report_equivocations();
            match admitted {
                Ok(()) => {}
                Err(error) if error.requires_finality_halt() => return Err(error),
                Err(error) => tracing::debug!(%error, "a held consensus message was rejected"),
            }
        }
        self.drive_if_storage_ready(pacemaker, storage_paused)?;
        self.report_equivocations();
        Ok(())
    }
}
