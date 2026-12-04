//! Mining policy for pending transactions. The receiving node has the first slot.
//! Relayed transactions rotate through committee members after a delay. Nodes outside
//! the committee can mine from the whole queue.

use super::*;
use tenrai_primitives::lock::MLDSA65_PUBLIC_KEY_BYTES;
use tenrai_traidag::RuleSetId;

/// One seat of a committee of `members` validators.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TemplateSlot {
    index: u64,
    members: u64,
}

impl TemplateSlot {
    pub(crate) fn new(index: usize, members: usize) -> Option<Self> {
        (index < members).then_some(Self {
            index: index as u64,
            members: members as u64,
        })
    }

    /// Whether `id`, `past` beyond its relayed `wait`, is this seat's to mine first.
    pub(crate) fn owns(self, id: &Hash384, past: Duration, wait: Duration) -> bool {
        let moved = past.as_millis() / wait.as_millis().max(1);
        let named = u64::from_be_bytes(id.as_bytes()[..8].try_into().expect("eight bytes"));
        let seat = (u128::from(named % self.members) + moved) % u128::from(self.members);
        seat == u128::from(self.index)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct TemplateSlotContext {
    pub(crate) epoch_state_root: Hash384,
    pub(crate) successor_epoch: u64,
    pub(crate) rules: RuleSetId,
}

/// The validator this node mines for and its last verified seat.
#[derive(Default)]
pub(super) struct SlotState {
    member: Option<Box<[u8; MLDSA65_PUBLIC_KEY_BYTES]>>,
    seat: Option<(TemplateSlotContext, Option<TemplateSlot>)>,
}

/// Where a candidate of one fee level goes in a template's draw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Tier {
    /// Submitted here and young, or waited and of this node's seat (or of any, without a seat).
    Own,
    /// Waited, and of another seat: taken when the own ones run out.
    Other,
    /// Relayed and young: still the node's it was submitted to.
    Young,
}

pub(super) fn tier(
    arrival: Arrival,
    id: &Hash384,
    (now, wait): (Instant, Duration),
    slot: Option<TemplateSlot>,
) -> Tier {
    let age = now.saturating_duration_since(arrival.at);
    if age < wait {
        return if arrival.submitted_here {
            Tier::Own
        } else {
            Tier::Young
        };
    }
    match slot {
        Some(slot) if !slot.owns(id, age - wait, wait) => Tier::Other,
        _ => Tier::Own,
    }
}

impl Mempool {
    /// The validator whose seat decides which waiting transactions this node's templates take
    /// first; none for a node that does not validate.
    pub fn set_template_member(&self, key: Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]>) {
        if let Ok(mut templates) = self.templates.lock() {
            templates.slots = SlotState {
                member: key.map(Box::new),
                seat: None,
            };
        }
    }

    /// Reuse a seat only while the authenticated committee inputs match.
    pub(crate) fn template_slot<E>(
        &self,
        context: TemplateSlotContext,
        find: impl FnOnce(&[u8; MLDSA65_PUBLIC_KEY_BYTES]) -> Result<Option<TemplateSlot>, E>,
    ) -> Result<Option<TemplateSlot>, E> {
        let member = {
            let Ok(templates) = self.templates.lock() else {
                return Ok(None);
            };
            if let Some((at, seat)) = templates.slots.seat
                && at == context
            {
                return Ok(seat);
            }
            let Some(member) = templates.slots.member.clone() else {
                return Ok(None);
            };
            member
        };
        let seat = find(&member)?;
        if let Ok(mut templates) = self.templates.lock()
            && templates.slots.member.as_deref() == Some(member.as_ref())
        {
            templates.slots.seat = Some((context, seat));
        }
        Ok(seat)
    }
}
