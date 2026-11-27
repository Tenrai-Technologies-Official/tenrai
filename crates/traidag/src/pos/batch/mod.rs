mod transition;
mod types;

pub(crate) use transition::prepare_stake_operation;
pub use types::{
    StakeExecutionContext, StakeExecutionContextError, StakeExecutionError, StakeNoEffect,
    StakeOutcome, StakeReceipt,
};
