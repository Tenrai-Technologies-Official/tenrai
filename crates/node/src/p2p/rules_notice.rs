use crate::chain::follow::NewerRules;
use std::sync::{Mutex, OnceLock, PoisonError};

/// Rules this release does not know: those the network already follows, which stop this node,
/// and the latest a peer claims to run, which it will likely need.
#[derive(Debug, Default)]
pub(crate) struct RulesNotices {
    in_use: OnceLock<NewerRules>,
    announced: Mutex<Option<NewerRules>>,
}

impl RulesNotices {
    pub(crate) fn in_use(&self) -> Option<NewerRules> {
        self.in_use.get().copied()
    }

    pub(crate) fn announced(&self) -> Option<NewerRules> {
        *self
            .announced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Set once from a cut the known committee certified, so nothing a single peer says can set it.
    pub(crate) fn network_moved_on(&self, rules: NewerRules) {
        if self.in_use.set(rules).is_ok() {
            tracing::error!(
                height = rules.height,
                protocol_version = rules.protocol_version,
                "the network follows rules this release does not know; this node stops following and needs an update"
            );
        }
    }

    /// A peer's claim, unverified: it changes nothing but this hint, logged once per process so
    /// that a peer cannot flood the log.
    pub(crate) fn peer_announced(&self, rules: NewerRules) {
        let mut announced = self
            .announced
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if announced.is_none() {
            tracing::warn!(
                height = rules.height,
                protocol_version = rules.protocol_version,
                "a peer runs a release with rules this one does not know; check for an update"
            );
        }
        let later = announced.is_none_or(|known| {
            (rules.protocol_version, rules.height) > (known.protocol_version, known.height)
        });
        if later {
            *announced = Some(rules);
        }
    }
}
