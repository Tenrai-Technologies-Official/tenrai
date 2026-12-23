use super::{AddressRecord, MAX_CLOCK_SKEW_SECS, MIN_RECORD_INTERVAL_SECS};
use crate::p2p::node_auth::{NODE_ID_BYTES, NodeIdentityId};
use libp2p::PeerId;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::ActiveCommittee;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Member {
    pub(crate) node_identity: NodeIdentityId,
    pub(crate) peer_id: PeerId,
}

struct Committee {
    validator_set_id: Hash384,
    members_root: Hash384,
    members: HashMap<Hash384, Member>,
    peers: HashMap<PeerId, NodeIdentityId>,
}

pub(crate) struct AddressBook {
    chain_id: Hash384,
    inner: Mutex<Inner>,
    changes: watch::Sender<u64>,
}

#[derive(Default)]
struct Inner {
    committee: Option<Committee>,
    records: HashMap<Hash384, Arc<AddressRecord>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Offered {
    Stored,
    Known,
    Stale,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum RecordRefused {
    #[error("the record belongs to another chain")]
    OtherChain,
    #[error("no committee is known yet")]
    NoCommittee,
    #[error("the validator is not in the committee")]
    NotMember,
    #[error("the record is not signed with the validator's registered overlay key")]
    ForeignKey,
    #[error("the record has expired")]
    Expired,
    #[error("the record was issued in the future")]
    Early,
    #[error("the record carries a bad signature")]
    Signature,
    #[error("the validator signed two records with one sequence number")]
    Conflict,
    #[error("the validator replaced its record too soon")]
    TooSoon,
}

impl RecordRefused {
    /// Committee views and clocks differ between nodes for a while; these errors do not.
    pub(crate) const fn is_misconduct(self) -> bool {
        matches!(self, Self::OtherChain | Self::Signature)
    }
}

impl AddressBook {
    pub(crate) fn new(chain_id: Hash384) -> Self {
        Self {
            chain_id,
            inner: Mutex::default(),
            changes: watch::channel(0).0,
        }
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub(crate) fn set_committee(&self, committee: &ActiveCommittee) {
        let Ok(members_root) = committee.members_root() else {
            return;
        };
        let mut inner = self.lock();
        if inner.committee.as_ref().is_some_and(|current| {
            current.validator_set_id == committee.validator_set_id()
                && current.members_root == members_root
        }) {
            return;
        }
        let members = committee
            .active()
            .iter()
            .filter_map(|validator| {
                let node: [u8; NODE_ID_BYTES] =
                    validator.endpoint.node_auth_identity().try_into().ok()?;
                let peer_id = PeerId::from_bytes(validator.endpoint.peer_id()).ok()?;
                Some((
                    validator.validator_id,
                    Member {
                        node_identity: NodeIdentityId::from_bytes(node),
                        peer_id,
                    },
                ))
            })
            .collect::<HashMap<_, _>>();
        let peers = members
            .values()
            .map(|member| (member.peer_id, member.node_identity))
            .collect();
        inner.records.retain(|validator, record| {
            members
                .get(validator)
                .is_some_and(|member| member.node_identity == record.node_identity())
        });
        inner.committee = Some(Committee {
            validator_set_id: committee.validator_set_id(),
            members_root,
            members,
            peers,
        });
        drop(inner);
        self.notify();
    }

    pub(crate) fn offer(&self, record: AddressRecord, now: u64) -> Result<Offered, RecordRefused> {
        if record.chain_id() != self.chain_id {
            return Err(RecordRefused::OtherChain);
        }
        {
            let inner = self.lock();
            check_member(&inner, &record)?;
            if record.expires_at() <= now {
                return Err(RecordRefused::Expired);
            }
            if record.issued_at() > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
                return Err(RecordRefused::Early);
            }
            if let Some(held) = inner.records.get(&record.validator_id())
                && let Some(offered) = compare(held, &record)?
            {
                return Ok(offered);
            }
        }
        // ML-DSA verification runs outside the lock.
        if !record.signature_is_valid() {
            return Err(RecordRefused::Signature);
        }
        let mut inner = self.lock();
        check_member(&inner, &record)?;
        if let Some(held) = inner.records.get(&record.validator_id())
            && let Some(offered) = compare(held, &record)?
        {
            return Ok(offered);
        }
        inner
            .records
            .insert(record.validator_id(), Arc::new(record));
        drop(inner);
        self.notify();
        Ok(Offered::Stored)
    }

    pub(crate) fn expire(&self, now: u64) -> bool {
        let mut inner = self.lock();
        let before = inner.records.len();
        inner.records.retain(|_, record| record.expires_at() > now);
        let expired = inner.records.len() != before;
        drop(inner);
        if expired {
            self.notify();
        }
        expired
    }

    pub(crate) fn record(&self, validator: &Hash384) -> Option<Arc<AddressRecord>> {
        self.lock().records.get(validator).cloned()
    }

    pub(crate) fn records(&self) -> Vec<Arc<AddressRecord>> {
        self.lock().records.values().cloned().collect()
    }

    pub(crate) fn digest(&self) -> Vec<(Hash384, u64)> {
        // Older peers reject longer digests.
        self.lock()
            .records
            .values()
            .take(super::wire::MAX_DIGEST_ENTRIES)
            .map(|record| (record.validator_id(), record.sequence()))
            .collect()
    }

    pub(crate) fn newer_than(&self, digest: &[(Hash384, u64)]) -> Vec<Arc<AddressRecord>> {
        let held = digest.iter().copied().collect::<HashMap<_, _>>();
        self.lock()
            .records
            .values()
            .filter(|record| {
                held.get(&record.validator_id())
                    .is_none_or(|sequence| *sequence < record.sequence())
            })
            .cloned()
            .collect()
    }

    pub(crate) fn member_identity(&self, peer: &PeerId) -> Option<NodeIdentityId> {
        self.lock()
            .committee
            .as_ref()
            .and_then(|committee| committee.peers.get(peer).copied())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn notify(&self) {
        self.changes
            .send_modify(|version| *version = version.wrapping_add(1));
    }
}

fn check_member(inner: &Inner, record: &AddressRecord) -> Result<(), RecordRefused> {
    let committee = inner.committee.as_ref().ok_or(RecordRefused::NoCommittee)?;
    let member = committee
        .members
        .get(&record.validator_id())
        .ok_or(RecordRefused::NotMember)?;
    if member.node_identity != record.node_identity() {
        return Err(RecordRefused::ForeignKey);
    }
    Ok(())
}

/// `None` when `offered` is newer than what is held.
fn compare(
    held: &AddressRecord,
    offered: &AddressRecord,
) -> Result<Option<Offered>, RecordRefused> {
    if held.sequence() > offered.sequence() {
        return Ok(Some(Offered::Stale));
    }
    if held.sequence() == offered.sequence() {
        return if held.states_the_same(offered) {
            Ok(Some(Offered::Known))
        } else {
            Err(RecordRefused::Conflict)
        };
    }
    if offered.issued_at() < held.issued_at().saturating_add(MIN_RECORD_INTERVAL_SECS) {
        return Err(RecordRefused::TooSoon);
    }
    Ok(None)
}

#[cfg(test)]
#[path = "tests/book.rs"]
mod tests;
