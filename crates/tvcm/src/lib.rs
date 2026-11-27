#![forbid(unsafe_code)]

//! Protocol-facing runtime registry for the Tenrai Virtual Compute Machine.

mod runtime;

pub use runtime::{
    RuntimeCapability, RuntimeDispatch, RuntimeError, RuntimeFamily, RuntimeId, RuntimeProfile,
    RuntimeRegistry, RuntimeStatus,
};
