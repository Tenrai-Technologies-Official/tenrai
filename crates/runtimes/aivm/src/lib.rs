#![forbid(unsafe_code)]

//! Deterministic `AIVM-Q8-1` runtime for the Tenrai Virtual Compute Machine.

mod machine;
mod rounding;
mod runtime;

pub use machine::{Instruction, Machine, MachineError, Opcode, execute};
pub use rounding::{requantize_i8, round_even_div};
pub use runtime::{
    RuntimeCapability, RuntimeDispatch, RuntimeError, RuntimeExecutionError, RuntimeFamily,
    RuntimeId, RuntimeProfile, RuntimeRegistry, RuntimeStatus, execute_for_runtime,
};
