use crate::p2p::{
    host::NodeHost,
    node_auth::NodeAuthenticator,
    validator_address::{
        AddressRecord, MIN_RECORD_INTERVAL_SECS, Offered, RECORD_LIFETIME_SECS, RecordFields,
    },
};
use libp2p::Multiaddr;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tracing::{debug, info, warn};

/// Lets a burst of changes settle into one record.
const SETTLE: Duration = Duration::from_secs(2);
const REFRESH_SECS: u64 = 20 * 60;
const SEQUENCE_FILE: &str = "address-sequence";

pub(super) struct Announcer {
    signer: Arc<NodeAuthenticator>,
    chain_id: Hash384,
    sequence_file: Option<PathBuf>,
    sequence: u64,
    current: Option<Current>,
    changed_at: Option<Instant>,
}

struct Current {
    validator: Hash384,
    addresses: Vec<Multiaddr>,
    issued_at: u64,
}

impl Announcer {
    pub(super) fn new(
        signer: Arc<NodeAuthenticator>,
        chain_id: Hash384,
        directory: Option<&Path>,
    ) -> Self {
        let sequence_file = directory.map(|directory| directory.join(SEQUENCE_FILE));
        let sequence = sequence_file
            .as_ref()
            .and_then(|file| std::fs::read_to_string(file).ok())
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0);
        Self {
            signer,
            chain_id,
            sequence_file,
            sequence,
            current: None,
            changed_at: None,
        }
    }

    pub(super) fn tick(
        &mut self,
        node: &NodeHost,
        validator: Option<Hash384>,
        addresses: Vec<Multiaddr>,
        now: Instant,
        unix: u64,
    ) {
        let Some(validator) = validator else {
            self.current = None;
            return;
        };
        let unchanged = self.current.as_ref().is_some_and(|current| {
            current.validator == validator && current.addresses == addresses
        });
        if unchanged {
            self.changed_at = None;
            if self
                .current
                .as_ref()
                .is_some_and(|current| unix < current.issued_at.saturating_add(REFRESH_SECS))
            {
                return;
            }
        } else {
            if self.current.is_none() && addresses.is_empty() {
                return;
            }
            let since = *self.changed_at.get_or_insert(now);
            if now.saturating_duration_since(since) < SETTLE {
                return;
            }
        }
        let book = node.validator_addresses();
        let held = book.record(&validator);
        // The interval counts on the records' own clock.
        let issued_at = held.as_ref().map_or(unix, |held| {
            unix.max(held.issued_at().saturating_add(MIN_RECORD_INTERVAL_SECS))
        });
        let sequence = self
            .sequence
            .max(held.as_ref().map_or(0, |held| held.sequence()))
            .saturating_add(1)
            .max(unix.saturating_mul(1_000));
        let record = match AddressRecord::sign(
            &self.signer,
            RecordFields {
                chain_id: self.chain_id,
                validator_id: validator,
                sequence,
                issued_at,
                expires_at: issued_at.saturating_add(RECORD_LIFETIME_SECS),
                addresses: addresses.clone(),
            },
        ) {
            Ok(record) => record,
            Err(error) => {
                warn!(%error, "validator overlay could not sign its address record");
                return;
            }
        };
        self.sequence = sequence;
        self.save_sequence();
        match book.offer(record, unix) {
            Ok(Offered::Stored) => {
                if !unchanged {
                    let shown = addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>();
                    info!(addresses = ?shown, "validator overlay announced where other validators reach it");
                }
                self.current = Some(Current {
                    validator,
                    addresses,
                    issued_at,
                });
                self.changed_at = None;
            }
            Ok(Offered::Known | Offered::Stale) => {}
            Err(refused) => {
                debug!(%refused, "validator overlay address record waits for the committee");
            }
        }
    }

    fn save_sequence(&self) {
        let Some(file) = &self.sequence_file else {
            return;
        };
        if let Err(error) = std::fs::write(file, self.sequence.to_string()) {
            debug!(%error, "validator overlay could not keep its record sequence");
        }
    }
}

#[cfg(test)]
#[path = "tests/announce.rs"]
mod tests;
