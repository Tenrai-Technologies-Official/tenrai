use crate::{Instruction, Machine, MachineError, execute};
use thiserror::Error;

pub use tenrai_tvcm::{
    RuntimeCapability, RuntimeDispatch, RuntimeError, RuntimeFamily, RuntimeId, RuntimeProfile,
    RuntimeRegistry, RuntimeStatus,
};

#[derive(Debug, Error, Eq, PartialEq)]
pub enum RuntimeExecutionError {
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
    #[error(transparent)]
    Machine(#[from] MachineError),
}

/// Executes the bounded AIVM profile selected by TVCM.
pub fn execute_for_runtime(
    runtime: RuntimeId,
    program: &[Instruction],
) -> Result<Machine, RuntimeExecutionError> {
    match RuntimeRegistry::dispatch(runtime)? {
        RuntimeDispatch::AivmQ8V1 => Ok(execute(program)?),
    }
}

#[cfg(test)]
mod tests;
