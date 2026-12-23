use super::*;
use crate::p2p::bootstrap_sync::BootstrapSegmentAdmission;
use crate::snapshot_room::SnapshotRoom;

pub(super) struct RecoverySegmentBudget {
    monitor: DiskPressureMonitor,
    pub(super) reserved_bytes: u64,
    pub(super) bridge_reservation: Option<SnapshotBridgeReservation>,
    probe: fn(&DiskPressureMonitor) -> io::Result<u64>,
    verified_progress: bool,
}

#[derive(Clone, Copy)]
pub(super) struct SnapshotBridgeReservation {
    descriptor: BootstrapSnapshotBridgeRequest,
    pub(super) reserved_bytes: u64,
}

impl RecoverySegmentBudget {
    pub(super) fn new(
        monitor: DiskPressureMonitor,
    ) -> Result<Self, BootstrapSegmentAdmissionError> {
        if monitor.sampled_available_bytes().is_none()
            || monitor.config().mode() != DiskPressureMode::Enforce
            || !monitor.allows_optional_ingress()
        {
            return Err(BootstrapSegmentAdmissionError);
        }
        Ok(Self {
            monitor,
            reserved_bytes: 0,
            bridge_reservation: None,
            probe: |monitor| tenrai_platform::available_disk_bytes(monitor.path()),
            verified_progress: false,
        })
    }

    #[cfg(test)]
    pub(super) fn sampled_for_test(
        monitor: DiskPressureMonitor,
    ) -> Result<Self, BootstrapSegmentAdmissionError> {
        let mut budget = Self::new(monitor)?;
        budget.probe = |monitor| {
            monitor
                .sampled_available_bytes()
                .ok_or_else(|| io::Error::other("test disk probe is unavailable"))
        };
        Ok(budget)
    }

    // Restoring the database can no longer reclaim the download as scratch space.
    pub(super) fn admit_import(&mut self, retained: u64) -> Result<(), PeerBootstrapError> {
        self.reserve_write_bytes(retained)?;
        self.require_room(SnapshotRoom::check(
            retained,
            self.monitor.config().hard_free_bytes(),
        ))?;
        Ok(())
    }

    /// Measures the disk again and stops a step it cannot hold.
    fn require_room(&mut self, room: SnapshotRoom) -> Result<(), crate::SnapshotRoomError> {
        let measured = (self.probe)(&self.monitor);
        let free = measured.as_ref().ok().copied();
        self.monitor.observe_probe_result(measured);
        // With the free space unknown, the segment admission holds the download back instead.
        free.map_or(Ok(()), |free| room.require(self.monitor.path(), free))
    }

    pub(super) const fn has_verified_progress(&self) -> bool {
        self.verified_progress
    }

    pub(super) fn admit_segment(
        &mut self,
        descriptor: SegmentDescriptor,
    ) -> Result<(), BootstrapSegmentAdmissionError> {
        let write_bytes = u64::from(descriptor.encoded_bytes())
            .checked_add(RECOVERY_SEGMENT_WRITE_SLACK_BYTES)
            .ok_or(BootstrapSegmentAdmissionError)?;
        self.reserve_write_bytes(write_bytes)
    }

    pub(super) fn admit_snapshot_bridge(
        &mut self,
        descriptor: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), BootstrapSegmentAdmissionError> {
        if let Some(reservation) = self.bridge_reservation {
            return (reservation.descriptor == descriptor)
                .then_some(())
                .ok_or(BootstrapSegmentAdmissionError);
        }
        let reserved_bytes = descriptor
            .encoded_bytes()
            .checked_add(RECOVERY_SEGMENT_WRITE_SLACK_BYTES)
            .ok_or(BootstrapSegmentAdmissionError)?;
        self.reserve_write_bytes(reserved_bytes)?;
        self.bridge_reservation = Some(SnapshotBridgeReservation {
            descriptor,
            reserved_bytes,
        });
        Ok(())
    }

    pub(super) fn release_snapshot_bridge(&mut self, descriptor: BootstrapSnapshotBridgeRequest) {
        if let Some(reservation) = self.bridge_reservation
            && reservation.descriptor == descriptor
            && let Some(remaining) = self.reserved_bytes.checked_sub(reservation.reserved_bytes)
        {
            self.reserved_bytes = remaining;
            self.bridge_reservation = None;
        }
    }

    fn reserve_write_bytes(
        &mut self,
        write_bytes: u64,
    ) -> Result<(), BootstrapSegmentAdmissionError> {
        // Admission and segment publication share exclusive access.
        // The fresh disk probe reflects prior writes and completed replacements.
        // Reserve space only for a bridge that is still pending.
        let measured = (self.probe)(&self.monitor);
        let free = measured.as_ref().ok().copied();
        self.monitor.observe_probe_result(measured);
        if !self.monitor.allows_optional_ingress() {
            return Err(BootstrapSegmentAdmissionError);
        }
        let free = free.ok_or(BootstrapSegmentAdmissionError)?;
        let pending = self
            .bridge_reservation
            .map_or(0, |reservation| reservation.reserved_bytes);
        let reservation = pending
            .checked_add(write_bytes)
            .ok_or(BootstrapSegmentAdmissionError)?;
        let required = self
            .monitor
            .config()
            .hard_free_bytes()
            .checked_add(reservation)
            .ok_or(BootstrapSegmentAdmissionError)?;
        if free <= required {
            return Err(BootstrapSegmentAdmissionError);
        }
        self.reserved_bytes = reservation;
        Ok(())
    }
}

impl BootstrapSegmentAdmission for RecoverySegmentBudget {
    fn admit_continuation(&mut self, bytes: u64) -> Result<(), BootstrapSegmentAdmissionError> {
        self.reserve_write_bytes(bytes)
    }

    fn admit_segment(
        &mut self,
        descriptor: SegmentDescriptor,
    ) -> Result<(), BootstrapSegmentAdmissionError> {
        Self::admit_segment(self, descriptor)
    }

    fn verified_segment(&mut self, descriptor: SegmentDescriptor) {
        self.verified_progress |= descriptor.encoded_bytes() != 0;
        #[cfg(test)]
        crate::p2p::bootstrap_rollover_tests::verified_segment(self.monitor.path(), descriptor);
    }

    fn admit_package(
        &mut self,
        package: u64,
        present: u64,
    ) -> Result<(), crate::SnapshotRoomError> {
        self.require_room(SnapshotRoom::download(
            package,
            present,
            self.monitor.config().hard_free_bytes(),
        ))
    }
}

impl SnapshotBridgeAdmission for RecoverySegmentBudget {
    fn admit_bridge(
        &mut self,
        descriptor: BootstrapSnapshotBridgeRequest,
    ) -> Result<(), SnapshotBridgeAdmissionError> {
        self.admit_snapshot_bridge(descriptor)
            .map_err(|_| SnapshotBridgeAdmissionError)
    }

    fn release_bridge(&mut self, descriptor: BootstrapSnapshotBridgeRequest) {
        self.release_snapshot_bridge(descriptor);
    }
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
