//! Verify live work off-lock and recheck its context during admission.

use super::{VerifiedRawWork, WorkPool, WorkPoolError, cacheable_registration_failure};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AnchorIndexError, AvailabilityTransitionError, ExecutionRules, ResolvedWorkAnchor, TenQAnchor,
    TenQCache, TenQCacheKey, TenQError, VerifiedWork, WorkBody, WorkHeader,
    validate_availability_admission,
};

/// What a live block is checked against.
#[derive(Clone)]
pub(crate) struct LiveCheck {
    anchor: ResolvedWorkAnchor,
    rules: ExecutionRules,
    tenq: TenQAnchor,
    cache: TenQCache,
}

/// A live block whose body and proof of work held under its `LiveCheck`.
#[derive(Clone, Debug)]
pub(crate) struct CheckedLiveWork {
    verified: VerifiedWork,
    header: WorkHeader,
    body: WorkBody,
    anchor: ResolvedWorkAnchor,
    rules: ExecutionRules,
}

/// A failed check, whether the pool keeps the block as rejected, and the block.
pub(crate) struct FailedLiveCheck {
    pub(crate) error: WorkPoolError,
    pub(crate) remember: bool,
    pub(crate) header: WorkHeader,
    pub(crate) body: WorkBody,
}

impl LiveCheck {
    /// The checks `verify_available_raw_at` makes on the work alone.
    pub(crate) fn check(
        &self,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<CheckedLiveWork, Box<FailedLiveCheck>> {
        match VerifiedWork::admit(&header, &body, self.anchor, self.rules, &self.cache) {
            Ok(verified) => Ok(CheckedLiveWork {
                verified,
                header,
                body,
                anchor: self.anchor,
                rules: self.rules,
            }),
            Err(error) => Err(Box::new(FailedLiveCheck {
                remember: cacheable_registration_failure(&error, &header, &body),
                error: error.into(),
                header,
                body,
            })),
        }
    }

    /// The proof of work of a block whose body is not complete yet.
    pub(crate) fn verify_header(&self, header: &WorkHeader) -> Result<(), TenQError> {
        self.cache.verify(header, self.tenq).map(|_| ())
    }

    pub(crate) const fn anchor(&self) -> ResolvedWorkAnchor {
        self.anchor
    }
}

impl CheckedLiveWork {
    pub(crate) fn block_id(&self) -> Hash384 {
        self.header.block_id()
    }

    pub(crate) const fn header(&self) -> &WorkHeader {
        &self.header
    }

    pub(crate) fn into_parts(self) -> (WorkHeader, WorkBody) {
        (self.header, self.body)
    }
}

impl WorkPool {
    /// Return the check once the work anchor and its epoch cache are available.
    pub(crate) fn live_check(
        &self,
        height: u64,
        header: &WorkHeader,
    ) -> Result<Option<LiveCheck>, WorkPoolError> {
        self.preflight_live_header(height, header)?;
        let anchor = match self.anchors.resolve(header.work_ref(), height) {
            Ok(anchor) => anchor,
            Err(AnchorIndexError::UnknownWorkReference) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let rules = self.rules.at(height).execution_rules();
        let tenq = rules.tenq_anchor(anchor)?;
        Ok(self
            .caches
            .get(&TenQCacheKey::from_anchor(tenq))
            .map(|cache| LiveCheck {
                anchor,
                rules,
                tenq,
                cache: cache.clone(),
            }))
    }

    /// Recheck live admission and require the same anchor, rules and epoch cache.
    pub(crate) fn accept_checked_live(
        &mut self,
        height: u64,
        work: &CheckedLiveWork,
    ) -> Result<Option<VerifiedRawWork>, WorkPoolError> {
        self.preflight_live_header(height, &work.header)?;
        let anchor = match self.anchors.resolve(work.header.work_ref(), height) {
            Ok(anchor) => anchor,
            Err(AnchorIndexError::UnknownWorkReference) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let rules = self.rules.at(height).execution_rules();
        if anchor != work.anchor || rules != work.rules {
            return Ok(None);
        }
        let cache_key = TenQCacheKey::from_anchor(rules.tenq_anchor(anchor)?);
        if !self.caches.contains_key(&cache_key) {
            return Ok(None);
        }
        let limits = self.rules.at(height).admission().registration_limits();
        if let Err(error) = validate_availability_admission(work.verified, height, anchor, limits) {
            if error == AvailabilityTransitionError::TransactionValidityAfterWindow {
                self.remember_rejection(height, work.block_id());
            }
            return Err(error.into());
        }
        Ok(Some(VerifiedRawWork {
            verified: work.verified,
            header: work.header.clone(),
            body: work.body.clone(),
            cache_key,
            admitted_at_height: height,
        }))
    }
}
