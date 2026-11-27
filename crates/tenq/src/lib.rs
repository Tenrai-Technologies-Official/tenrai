#![allow(
    clippy::manual_is_multiple_of,
    clippy::needless_range_loop,
    clippy::unusual_byte_groupings,
    reason = "tenq.rs matches the spec and GPU kernels index for index, identical in both repos"
)]

pub mod kernels;
pub mod tenq;

#[cfg(test)]
#[path = "tests/cost.rs"]
mod cost;

#[cfg(test)]
#[path = "tests/differential.rs"]
mod differential;

#[cfg(test)]
#[path = "tests/engine.rs"]
mod engine;

#[cfg(test)]
#[path = "tests/template_dependency.rs"]
mod template_dependency;

#[cfg(test)]
#[path = "tests/kernels.rs"]
mod kernel_tests;

#[cfg(test)]
#[path = "tests/vectors.rs"]
mod vectors;
