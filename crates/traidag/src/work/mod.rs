mod body;
mod header;
mod mass;
mod parents;
mod tag;
mod tenq;

pub use body::{WorkBody, WorkBodyError, WorkBodyLimits};
pub use header::{
    BLOCK_ID_DOMAIN, POW_PREIMAGE_BYTES, PowAlgorithm, TENQ_ALGORITHM_ID, TENQ_POW_DOMAIN,
    TENQ_SPEC_REVISION, WORK_HEADER_BYTES, WORK_HEADER_VERSION, WorkHeader, WorkHeaderError,
};
pub use mass::{WorkMassError, WorkMassRules};
pub use parents::{MAX_PARENTS, ParentSet, ParentSetError};
pub use tag::{MAX_MINER_TAG_BYTES, MinerTagError, miner_tag, tag_extranonce};
pub use tenq::{
    MAX_DATASET_BUILD_THREADS, TENQ_EPOCH_HEIGHTS, TENQ_WORK_VALUE_BYTES, TenQAnchor, TenQCache,
    TenQCacheKey, TenQError, TenQProfile, TenQVerifier,
};
pub type RewardLock = tenrai_primitives::SpendLock;
pub type RewardLockError = tenrai_primitives::SpendLockError;
