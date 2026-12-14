use super::*;
use crate::RetentionDataKind;
use crate::rocks::{TraiDagStore, schema};
use rocksdb::WriteBatch;

impl TransferPins {
    pub(in super::super) fn current_caps(
        &self,
        store: &TraiDagStore,
    ) -> Result<(Option<u64>, Option<u64>), StoreError> {
        let Some(policy) = self.policy else {
            return Ok((None, None));
        };
        let head = store
            .require_retention_genesis(policy.genesis)
            .map_err(|_| corrupt())?
            .height();
        Ok(self.caps(head, unix_seconds()?, Instant::now()))
    }
}

impl TraiDagStore {
    // A restore retains the certified anchor separately. Continuous history starts at H+1.
    fn transfer_anchor_available(
        &self,
        floor: u64,
        height: u64,
        manifest: Hash384,
    ) -> Result<bool, StoreError> {
        if floor <= height {
            return Ok(true);
        }
        if height.checked_add(1) != Some(floor) || self.imported_continuation()?.is_none() {
            return Ok(false);
        }
        let Some(marker) = self.recovered_snapshot_marker().map_err(|_| corrupt())? else {
            return Ok(false);
        };
        let head = tenrai_traidag::FinalizedHead::decode_record(&marker.head_record())
            .map_err(|_| corrupt())?;
        if marker.manifest_commitment() != manifest || head.height() != height {
            return Ok(false);
        }
        let id = self
            .db
            .get_cf(&self.cf(schema::CF_CUT_HEIGHT)?, height.to_be_bytes())?;
        let verified = self.db.get_cf(
            &self.cf(schema::CF_VERIFIED_FINALITY)?,
            head.cut_id().as_bytes(),
        )?;
        Ok(id.as_deref() == Some(head.cut_id().as_bytes().as_slice())
            && verified.as_deref() == Some(marker.head_record().as_slice()))
    }

    /// Loads only one bounded local lease row; no peer input establishes snapshot trust.
    pub fn configure_retention_transfer_policy(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        raw: PruningPolicy,
        compact: PruningPolicy,
    ) -> Result<(), StoreError> {
        let policy = Policy::new(genesis, rules, raw, compact)?;
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        self.assert_genesis_descriptor(genesis)?;
        let mut gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        if gate.transfers.policy.is_some() {
            gate.transfers.policy = Some(policy);
            return Ok(());
        }
        let mut pins = match self
            .db
            .get_cf(&self.cf(schema::CF_RETENTION)?, codec::KEY)?
        {
            Some(bytes) => codec::decode(&bytes, policy, unix_seconds()?, Instant::now())?,
            None => TransferPins {
                policy: Some(policy),
                entries: Vec::new(),
            },
        };
        let raw_floor = self.read_body_history_floor().map_err(|_| corrupt())?;
        let compact_floor = self.read_compact_history_floor().map_err(|_| corrupt())?;
        let serving_floor = self
            .read_history_serving_anchor_floor()
            .map_err(|_| corrupt())?;
        for pin in &mut pins.entries {
            if raw_floor > pin.tail_floor
                || !self.transfer_anchor_available(
                    compact_floor,
                    pin.compact_floor(),
                    pin.manifest,
                )?
                || serving_floor > pin.tail_floor.saturating_sub(1)
                || (!pin.tail_started
                    && (!self.retention_package_installed(pin.height, pin.manifest)?
                        || self.retention_provider_rejected(pin.height, pin.manifest)?))
                || (pin.tail_started
                    && self
                        .db
                        .get_cf(
                            &self.cf(schema::CF_CUT_HEIGHT)?,
                            pin.tail_floor.saturating_sub(1).to_be_bytes(),
                        )?
                        .is_none())
            {
                pin.last_progress = None;
            }
        }
        gate.transfers = pins;
        Ok(())
    }

    /// Pins a verified locally served package only before a mutable segment read starts.
    /// Lifecycle then install ordering matches package publication and cleanup.
    pub fn begin_retention_transfer(
        &self,
        genesis: GenesisDescriptor,
        identity: [u8; 32],
        height: u64,
        manifest: Hash384,
        allow_new: bool,
    ) -> Result<bool, StoreError> {
        let _packages = self.retention_package_lifecycle()?;
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let head = self
            .require_retention_genesis(genesis)
            .map_err(|_| corrupt())?
            .height();
        if !self.retention_package_installed(height, manifest)?
            || self.retention_provider_rejected(height, manifest)?
            || self.read_body_history_floor().map_err(|_| corrupt())? > height.saturating_add(1)
            || !self.transfer_anchor_available(
                self.read_compact_history_floor().map_err(|_| corrupt())?,
                height,
                manifest,
            )?
            || self
                .read_history_serving_anchor_floor()
                .map_err(|_| corrupt())?
                > height
        {
            return Ok(false);
        }
        if let Some(metadata) = self
            .read_retention_metadata(genesis)
            .map_err(|_| corrupt())?
        {
            let floors = metadata.checkpoint().floors();
            if floors.floor(RetentionDataKind::Bodies) > height.saturating_add(1)
                || floors
                    .floor(RetentionDataKind::CertifiedCuts)
                    .max(floors.floor(RetentionDataKind::Headers))
                    > height
            {
                // A cursor may already delete toward this durable checkpoint.
                return Ok(false);
            }
        }
        let mut gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        if gate.required && gate.anchor.is_none() {
            return Ok(false);
        }
        let mut next = gate.transfers.clone();
        let previous = next.entries.iter().find(|pin| pin.identity == identity);
        let already = previous.is_some_and(|pin| pin.height == height && pin.manifest == manifest);
        if !already && !allow_new {
            return Ok(false);
        }
        if !next.begin(
            identity,
            height,
            manifest,
            head,
            unix_seconds()?,
            Instant::now(),
        )? {
            return Ok(false);
        }
        if !already {
            self.write_transfer_pins(&next)?;
        }
        gate.transfers = next;
        Ok(true)
    }

    /// Credits only actual successfully read bytes at a new locally validated descriptor position.
    /// Subthreshold progress does not renew idle expiry, and restart cannot replay durable credit.
    #[allow(clippy::too_many_arguments)]
    pub fn record_retention_transfer_progress(
        &self,
        genesis: GenesisDescriptor,
        identity: [u8; 32],
        height: u64,
        manifest: Hash384,
        marker: u64,
        bytes: u64,
    ) -> Result<(), StoreError> {
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let head = self
            .require_retention_genesis(genesis)
            .map_err(|_| corrupt())?
            .height();
        let mut gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        let mut next = gate.transfers.clone();
        if next.progress(
            identity,
            height,
            manifest,
            marker,
            bytes,
            head,
            unix_seconds()?,
            Instant::now(),
        )? {
            self.write_transfer_pins(&next)?;
        }
        gate.transfers = next;
        Ok(())
    }

    /// A node-authenticated Hello advertises the peer's durable local head. A false self-claim
    /// only releases that peer's own retention guarantee; it never establishes chain validity.
    pub fn acknowledge_retention_transfer(
        &self,
        genesis: GenesisDescriptor,
        identity: [u8; 32],
        durable_height: u64,
        cut_id: Hash384,
    ) -> Result<(), StoreError> {
        // The bounded ACK worker runs this off the swarm loop.
        // It can wait for an install without dropping a valid receipt.
        let _install = self.install_lock.lock().map_err(|_| corrupt())?;
        let head = self
            .require_retention_genesis(genesis)
            .map_err(|_| corrupt())?
            .height();
        if durable_height > head {
            return Ok(());
        }
        let Some(local_id) = self.db.get_cf(
            &self.cf(schema::CF_CUT_HEIGHT)?,
            durable_height.to_be_bytes(),
        )?
        else {
            return Ok(());
        };
        if local_id.as_slice() != cut_id.as_bytes() {
            return Ok(());
        }
        let mut gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        let mut next = gate.transfers.clone();
        if next.acknowledge(
            identity,
            durable_height,
            head,
            unix_seconds()?,
            Instant::now(),
        ) {
            self.write_transfer_pins(&next)?;
            gate.transfers = next;
        }
        Ok(())
    }

    /// Package cleanup and registry reload preserve at most two active final-phase packages.
    pub fn retained_transfer_packages(&self) -> Result<Vec<u64>, StoreError> {
        let gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        let Some(policy) = gate.transfers.policy else {
            return Ok(Vec::new());
        };
        let head = self
            .require_retention_genesis(policy.genesis)
            .map_err(|_| corrupt())?
            .height();
        Ok(gate
            .transfers
            .packages(head, unix_seconds()?, Instant::now()))
    }

    fn write_transfer_pins(&self, pins: &TransferPins) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &self.cf(schema::CF_RETENTION)?,
            codec::KEY,
            codec::encode(pins)?,
        );
        self.write_sync(batch)
    }
}
