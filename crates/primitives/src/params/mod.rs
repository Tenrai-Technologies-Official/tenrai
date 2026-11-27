//! Every value the protocol, the node and the tools are tuned by, grouped by topic.

pub mod consensus;
pub mod economics;
pub mod mining;
pub mod network;
pub mod node;
pub mod rule_set;
pub mod staking;
pub mod wallet;

#[cfg(test)]
mod tests;
