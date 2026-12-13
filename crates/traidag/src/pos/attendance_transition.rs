use super::{
    ATTENDANCE_SLOTS_PER_EPOCH, AttendanceClaim, AttendanceError, AttendanceState,
    AttendanceWindow, EpochRules, MAX_ATTENDANCE_MEMBERS, attendance_slot_at_finalized_height,
};
use crate::{
    ActiveCommittee, Certificate, CertificateError, CommitteeError, ResolvedFinalizedState,
    VoteBody, VotePhase, patricia::NodeReader, state::StagedNodeReader,
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Inputs used to carry finalized certificate participation into the next state.
pub struct AttendanceTransitionInput<'a, R> {
    pub predecessor: ResolvedFinalizedState,
    /// Precommits of the predecessor cut that the new cut carries, from members the
    /// predecessor's slot has not credited yet. They come with the cut, so every node credits
    /// the same members, whichever precommits its own certificate of that height holds.
    pub parent_precommits: Option<&'a Certificate>,
    pub outgoing_committee: &'a ActiveCommittee,
    pub incoming_committee: &'a ActiveCommittee,
    pub epoch_rules: EpochRules,
    pub reader: &'a R,
}

/// Authenticated attendance state prepared for the successor cut.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttendanceTransition {
    successor: AttendanceState,
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AttendanceTransitionError {
    #[error("the predecessor height overflowed")]
    HeightOverflow,
    #[error("the predecessor head does not bind the outgoing committee")]
    OutgoingCommittee,
    #[error("a same-epoch transition changes the committee")]
    SameEpochCommittee,
    #[error("only the genesis predecessor may initialize attendance")]
    InitialState,
    #[error("the genesis predecessor must not have a prior certificate")]
    GenesisCertificate,
    #[error("parent precommits credit nobody where attendance is off")]
    DisabledPrecommits,
    #[error("parent precommits name a member its slot has already credited")]
    AlreadyCredited,
    #[error("the active attendance window does not bind the outgoing committee")]
    ActiveWindow,
    #[error("attendance is disabled for this profile but committed state is not empty")]
    DisabledState,
    #[error("two attendance updates use one state-node identifier for different bytes")]
    StateNodeConflict,
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    #[error(transparent)]
    Committee(#[from] CommitteeError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CommitteeBinding {
    validator_set_id: Hash384,
    members_root: Hash384,
    member_count: u16,
    member_ids: [Hash384; MAX_ATTENDANCE_MEMBERS],
}

impl CommitteeBinding {
    fn from_committee(committee: &ActiveCommittee) -> Result<Self, AttendanceTransitionError> {
        let count = committee.active().len();
        if count > MAX_ATTENDANCE_MEMBERS {
            return Err(AttendanceError::MemberLimit.into());
        }

        let mut member_ids = [Hash384::ZERO; MAX_ATTENDANCE_MEMBERS];
        for (slot, member) in member_ids.iter_mut().zip(committee.active()) {
            *slot = member.validator_id;
        }
        Ok(Self {
            validator_set_id: committee.validator_set_id(),
            members_root: committee.members_root()?,
            member_count: u16::try_from(count).expect("attendance member limit fits u16"),
            member_ids,
        })
    }

    fn window(&self, epoch: u64) -> Result<AttendanceWindow, AttendanceError> {
        AttendanceWindow::new(
            epoch,
            self.validator_set_id,
            self.members_root,
            self.member_count,
        )
    }

    fn matches_window(&self, window: &AttendanceWindow, epoch: u64) -> bool {
        window.matches_committee(
            epoch,
            self.validator_set_id,
            self.members_root,
            self.member_count,
        )
    }
}

impl AttendanceTransition {
    /// Applies the predecessor certificate before its successor cut is built.
    pub fn prepare<R: NodeReader>(
        input: AttendanceTransitionInput<'_, R>,
    ) -> Result<Self, AttendanceTransitionError> {
        let predecessor_attendance =
            AttendanceState::from_root(input.predecessor.state().attendance_root());
        let records = predecessor_attendance.load(input.reader)?;
        if input.epoch_rules.cuts_per_epoch() < ATTENDANCE_SLOTS_PER_EPOCH as u64 {
            if records.active_window().is_some() || records.latest_closed_epoch().is_some() {
                return Err(AttendanceTransitionError::DisabledState);
            }
            if input.parent_precommits.is_some() {
                return Err(AttendanceTransitionError::DisabledPrecommits);
            }
            return Ok(Self {
                successor: predecessor_attendance,
                nodes: BTreeMap::new(),
            });
        }

        let outgoing = CommitteeBinding::from_committee(input.outgoing_committee)?;
        let incoming = CommitteeBinding::from_committee(input.incoming_committee)?;
        let predecessor_head = input.predecessor.head();
        if predecessor_head.validator_set_id() != outgoing.validator_set_id {
            return Err(AttendanceTransitionError::OutgoingCommittee);
        }

        let successor_height = predecessor_head
            .height()
            .checked_add(1)
            .ok_or(AttendanceTransitionError::HeightOverflow)?;
        let predecessor_slot =
            attendance_slot_at_finalized_height(input.epoch_rules, predecessor_head.height())?;
        let successor_epoch = input
            .epoch_rules
            .epoch_at_finalized_height(successor_height);
        let changes_epoch = predecessor_slot.epoch() != successor_epoch;
        if !changes_epoch && outgoing != incoming {
            return Err(AttendanceTransitionError::SameEpochCommittee);
        }

        let Some(active) = records.active_window() else {
            if predecessor_head.height() != 0 {
                return Err(AttendanceTransitionError::InitialState);
            }
            if input.parent_precommits.is_some() {
                return Err(AttendanceTransitionError::GenesisCertificate);
            }
            let update =
                predecessor_attendance.store(input.reader, incoming.window(successor_epoch)?)?;
            return Self::from_update(predecessor_attendance, update);
        };

        if !outgoing.matches_window(active, predecessor_slot.epoch()) {
            return Err(AttendanceTransitionError::ActiveWindow);
        }
        let mut claimed = active.clone();
        if let Some(precommits) = input.parent_precommits {
            verify_parent_precommits(precommits, predecessor_head, input.outgoing_committee)?;
            for signature in precommits.signatures() {
                let member_index =
                    u8::try_from(signature.signer_index).map_err(|_| AttendanceError::Member)?;
                if claimed.claim(member_index, predecessor_slot.slot())?
                    == AttendanceClaim::Duplicate
                {
                    return Err(AttendanceTransitionError::AlreadyCredited);
                }
            }
        }
        let claim_update = predecessor_attendance.store(input.reader, claimed)?;
        let after_claim = predecessor_attendance.apply(&claim_update)?;
        let mut nodes = BTreeMap::new();
        merge_nodes(&mut nodes, claim_update.nodes())?;

        if !changes_epoch {
            return Ok(Self {
                successor: after_claim,
                nodes,
            });
        }

        let staged_reader = StagedNodeReader::new(input.reader, &nodes);
        let close_update = after_claim.close(
            &staged_reader,
            outgoing.member_ids,
            incoming.window(successor_epoch)?,
        )?;
        let successor = after_claim.apply(&close_update)?;
        merge_nodes(&mut nodes, close_update.nodes())?;
        Ok(Self { successor, nodes })
    }

    /// The members among `signers` that the slot of the predecessor height has not credited
    /// yet, whose precommits a proposer carries into the next cut.
    pub fn uncredited<R: NodeReader>(
        predecessor: ResolvedFinalizedState,
        epoch_rules: EpochRules,
        reader: &R,
        signers: impl IntoIterator<Item = u32>,
    ) -> Result<Vec<u32>, AttendanceTransitionError> {
        if epoch_rules.cuts_per_epoch() < ATTENDANCE_SLOTS_PER_EPOCH as u64 {
            return Ok(Vec::new());
        }
        let records =
            AttendanceState::from_root(predecessor.state().attendance_root()).load(reader)?;
        let Some(active) = records.active_window() else {
            return Ok(Vec::new());
        };
        let slot = attendance_slot_at_finalized_height(epoch_rules, predecessor.head().height())?;
        let mut uncredited = Vec::new();
        for signer in signers {
            let member_index = u8::try_from(signer).map_err(|_| AttendanceError::Member)?;
            if !active.claimed(member_index, slot.slot())? {
                uncredited.push(signer);
            }
        }
        Ok(uncredited)
    }

    pub const fn successor(&self) -> &AttendanceState {
        &self.successor
    }

    pub const fn root(&self) -> Hash384 {
        self.successor.root()
    }

    pub fn state_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.nodes.iter().map(|(id, bytes)| (*id, bytes.as_slice()))
    }

    fn from_update(
        predecessor: AttendanceState,
        update: crate::patricia::StateUpdate,
    ) -> Result<Self, AttendanceTransitionError> {
        let successor = predecessor.apply(&update)?;
        let mut nodes = BTreeMap::new();
        merge_nodes(&mut nodes, update.nodes())?;
        Ok(Self { successor, nodes })
    }
}

/// Each one a valid precommit for the predecessor cut by a member of its committee; as they
/// only show who signed, they need not reach a quorum.
fn verify_parent_precommits(
    certificate: &Certificate,
    predecessor: crate::FinalizedHead,
    committee: &ActiveCommittee,
) -> Result<(), CertificateError> {
    let body = certificate.body();
    certificate.verify_signers(
        committee,
        VoteBody::new(
            predecessor.chain_id(),
            predecessor.protocol_version(),
            committee.validator_set_id(),
            predecessor.height(),
            body.view(),
            VotePhase::Precommit,
            predecessor.cut_id(),
        ),
    )
}

fn merge_nodes<'a>(
    destination: &mut BTreeMap<Hash384, Vec<u8>>,
    source: impl Iterator<Item = (Hash384, &'a [u8])>,
) -> Result<(), AttendanceTransitionError> {
    for (id, bytes) in source {
        match destination.entry(id) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(bytes.to_vec());
            }
            std::collections::btree_map::Entry::Occupied(entry)
                if entry.get().as_slice() == bytes => {}
            std::collections::btree_map::Entry::Occupied(_) => {
                return Err(AttendanceTransitionError::StateNodeConflict);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/attendance_transition.rs"]
mod tests;
