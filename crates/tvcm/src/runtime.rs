use core::{fmt, str::FromStr};
use thiserror::Error;

/// Versioned TVCM runtime identifiers. Parsing is exact and case-sensitive.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RuntimeId {
    AivmQ8V1,
    AivmTrainV1,
    WasmV1,
    SimdV1,
    ZkV1,
    MiningV1,
}

impl RuntimeId {
    pub const ALL: [Self; 6] = [
        Self::AivmQ8V1,
        Self::AivmTrainV1,
        Self::WasmV1,
        Self::SimdV1,
        Self::ZkV1,
        Self::MiningV1,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AivmQ8V1 => "AIVM-Q8-1",
            Self::AivmTrainV1 => "AIVM-TRAIN-1",
            Self::WasmV1 => "WASM-1",
            Self::SimdV1 => "SIMD-1",
            Self::ZkV1 => "ZK-1",
            Self::MiningV1 => "MN-1",
        }
    }
}

impl fmt::Display for RuntimeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RuntimeId {
    type Err = RuntimeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "AIVM-Q8-1" => Ok(Self::AivmQ8V1),
            "AIVM-TRAIN-1" => Ok(Self::AivmTrainV1),
            "WASM-1" => Ok(Self::WasmV1),
            "SIMD-1" => Ok(Self::SimdV1),
            "ZK-1" => Ok(Self::ZkV1),
            "MN-1" => Ok(Self::MiningV1),
            _ => Err(RuntimeError::UnknownRuntime),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeFamily {
    Aivm,
    GeneralCompute,
    Proof,
    ExternalWork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeCapability {
    IntegerArithmetic,
    DeterministicRounding,
    ExecutionTrace,
    SandboxedProgram,
    ParallelIntegerWork,
    ProofVerification,
    ForeignChainWork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeStatus {
    Enabled,
    Disabled,
}

impl RuntimeStatus {
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Static metadata for an approved or reserved runtime profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeProfile {
    pub id: RuntimeId,
    pub family: RuntimeFamily,
    pub status: RuntimeStatus,
    pub capabilities: &'static [RuntimeCapability],
}

const AIVM_Q8_CAPABILITIES: &[RuntimeCapability] = &[
    RuntimeCapability::IntegerArithmetic,
    RuntimeCapability::DeterministicRounding,
    RuntimeCapability::ExecutionTrace,
];
const AIVM_TRAIN_CAPABILITIES: &[RuntimeCapability] = &[
    RuntimeCapability::IntegerArithmetic,
    RuntimeCapability::DeterministicRounding,
    RuntimeCapability::ExecutionTrace,
];
const WASM_CAPABILITIES: &[RuntimeCapability] = &[RuntimeCapability::SandboxedProgram];
const SIMD_CAPABILITIES: &[RuntimeCapability] = &[RuntimeCapability::ParallelIntegerWork];
const ZK_CAPABILITIES: &[RuntimeCapability] = &[RuntimeCapability::ProofVerification];
const MINING_CAPABILITIES: &[RuntimeCapability] = &[RuntimeCapability::ForeignChainWork];

const PROFILES: [RuntimeProfile; 6] = [
    RuntimeProfile {
        id: RuntimeId::AivmQ8V1,
        family: RuntimeFamily::Aivm,
        status: RuntimeStatus::Enabled,
        capabilities: AIVM_Q8_CAPABILITIES,
    },
    RuntimeProfile {
        id: RuntimeId::AivmTrainV1,
        family: RuntimeFamily::Aivm,
        status: RuntimeStatus::Disabled,
        capabilities: AIVM_TRAIN_CAPABILITIES,
    },
    RuntimeProfile {
        id: RuntimeId::WasmV1,
        family: RuntimeFamily::GeneralCompute,
        status: RuntimeStatus::Disabled,
        capabilities: WASM_CAPABILITIES,
    },
    RuntimeProfile {
        id: RuntimeId::SimdV1,
        family: RuntimeFamily::GeneralCompute,
        status: RuntimeStatus::Disabled,
        capabilities: SIMD_CAPABILITIES,
    },
    RuntimeProfile {
        id: RuntimeId::ZkV1,
        family: RuntimeFamily::Proof,
        status: RuntimeStatus::Disabled,
        capabilities: ZK_CAPABILITIES,
    },
    RuntimeProfile {
        id: RuntimeId::MiningV1,
        family: RuntimeFamily::ExternalWork,
        status: RuntimeStatus::Disabled,
        capabilities: MINING_CAPABILITIES,
    },
];

/// Immutable TVCM dispatch table. Nodes cannot register local runtimes.
pub struct RuntimeRegistry;

impl RuntimeRegistry {
    pub const fn profiles() -> &'static [RuntimeProfile] {
        &PROFILES
    }

    pub const fn profile(id: RuntimeId) -> &'static RuntimeProfile {
        match id {
            RuntimeId::AivmQ8V1 => &PROFILES[0],
            RuntimeId::AivmTrainV1 => &PROFILES[1],
            RuntimeId::WasmV1 => &PROFILES[2],
            RuntimeId::SimdV1 => &PROFILES[3],
            RuntimeId::ZkV1 => &PROFILES[4],
            RuntimeId::MiningV1 => &PROFILES[5],
        }
    }

    pub fn dispatch(id: RuntimeId) -> Result<RuntimeDispatch, RuntimeError> {
        if !Self::profile(id).status.is_enabled() {
            return Err(RuntimeError::DisabledRuntime(id));
        }

        match id {
            RuntimeId::AivmQ8V1 => Ok(RuntimeDispatch::AivmQ8V1),
            _ => Err(RuntimeError::DisabledRuntime(id)),
        }
    }

    pub fn dispatch_wire_id(value: &str) -> Result<RuntimeDispatch, RuntimeError> {
        Self::dispatch(value.parse()?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeDispatch {
    AivmQ8V1,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RuntimeError {
    #[error("unknown TVCM runtime id")]
    UnknownRuntime,
    #[error("TVCM runtime {0} is disabled")]
    DisabledRuntime(RuntimeId),
}

#[cfg(test)]
mod tests;
