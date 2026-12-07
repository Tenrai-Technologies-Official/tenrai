mod apply;
mod bootstrap;
mod genesis_state;
mod types;
mod validated;

pub(super) const FINALIZED_HEAD_KEY: &[u8] = b"finalized_head";
pub(super) const GENESIS_HEAD_KEY: &[u8] = b"genesis_head";
pub(super) const FINALITY_HALT_KEY: &[u8] = b"finality_halted";
pub(super) const FINALITY_HALT_VALUE: &[u8] = b"\x01";
pub(super) const SAFETY_EVIDENCE_PREFIX: &[u8] = b"finality-conflict-v1";

pub use bootstrap::GenesisBootstrapError;
pub use genesis_state::{
    GenesisStateBootstrapError, GenesisStateNodes, GenesisStateNodesError, MAX_GENESIS_STATE_BYTES,
    MAX_GENESIS_STATE_NODE_BYTES, MAX_GENESIS_STATE_NODES,
};
pub use types::{
    ApplicationColumn, ApplicationRecord, CertifiedCutInstallError, CertifiedCutInstallLimits,
    CertifiedCutInstallLimitsError, CertifiedCutInstallOutcome, CertifiedCutRecordLimits,
    StateWrite,
};
pub(super) use types::{CertifiedCutInstall, ExpectedFinalizedHead};
pub use validated::{
    CheckedCutInstall, CutAvailabilityParts, InstalledNodes, PrecheckedAvailability,
    ValidatedCutInstall, ValidatedCutInstallError,
};
