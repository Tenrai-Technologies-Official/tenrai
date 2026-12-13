use crate::patricia::{MapError, NodeReader, StateUpdate};
use crate::pos::{MAX_ATTENDANCE_MEMBERS, MIN_ATTENDANCE_SLOTS_PER_EPOCH};
use crate::{
    ActiveCommittee, AttendanceState, AttendanceWindow, ValidatorOverlayEndpoint,
    ValidatorOverlayHost, ValidatorOverlayRoute,
};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

#[derive(Default)]
pub(crate) struct AttendanceNodeReader {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl AttendanceNodeReader {
    fn absorb(&mut self, update: &StateUpdate) {
        self.nodes
            .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    }
}

impl NodeReader for AttendanceNodeReader {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

pub(crate) fn attendance_for_snapshot_epoch_with_committees(
    target_epoch: u64,
    closed: &ActiveCommittee,
    successor: &ActiveCommittee,
) -> (AttendanceState, AttendanceNodeReader) {
    let attendance = AttendanceState::empty();
    let mut reader = AttendanceNodeReader::default();
    if target_epoch <= 1 {
        return (attendance, reader);
    }

    let closed_members = closed.active();
    let mut closing = AttendanceWindow::new(
        target_epoch - 2,
        closed.validator_set_id(),
        closed.members_root().unwrap(),
        u16::try_from(closed_members.len()).unwrap(),
    )
    .unwrap();
    for slot in 0..MIN_ATTENDANCE_SLOTS_PER_EPOCH {
        for member in 0..closed_members.len() {
            closing
                .claim(u8::try_from(member).unwrap(), u8::try_from(slot).unwrap())
                .unwrap();
        }
    }
    let update = attendance.store(&reader, closing).unwrap();
    reader.absorb(&update);
    let attendance = attendance.apply(&update).unwrap();

    let mut member_ids = [Hash384::ZERO; MAX_ATTENDANCE_MEMBERS];
    for (slot, member) in member_ids.iter_mut().zip(closed_members) {
        *slot = member.validator_id;
    }
    let next = AttendanceWindow::new(
        target_epoch - 1,
        successor.validator_set_id(),
        successor.members_root().unwrap(),
        u16::try_from(successor.active().len()).unwrap(),
    )
    .unwrap();
    let update = attendance.close(&reader, member_ids, next).unwrap();
    reader.absorb(&update);
    (attendance.apply(&update).unwrap(), reader)
}

pub(crate) fn validator_endpoint(marker: u8) -> ValidatorOverlayEndpoint {
    let mut peer_id = vec![0, 32];
    peer_id.extend([marker; 32]);
    ValidatorOverlayEndpoint::new(
        vec![marker; 32],
        peer_id,
        vec![
            ValidatorOverlayRoute::tcp(
                ValidatorOverlayHost::ipv4([10, 0, 0, marker]),
                4_000 + u16::from(marker),
            )
            .expect("test endpoint route is valid"),
        ],
    )
    .expect("test endpoint is valid")
}
