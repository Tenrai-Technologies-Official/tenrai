pub(crate) mod accounting;
mod policy;
mod state;

#[cfg(test)]
#[path = "tests/accounting.rs"]
mod accounting_tests;
#[cfg(test)]
#[path = "tests/calendar.rs"]
mod calendar_tests;

pub use accounting::{
    EMISSION_ACCOUNTING_DOMAIN, EMISSION_ACCOUNTING_RECORD_BYTES,
    EMISSION_ACCOUNTING_RECORD_VERSION, EmissionAccounting, EmissionAccountingError,
    EmissionAccountingRecord, EmissionAccountingRecordError, FeeCredit, ValueDomain,
};
pub(crate) use accounting::{WorkBudget, WorkBudgetClosure};

pub use policy::{
    EMISSION_MANIFEST_DOMAIN, EMISSION_MANIFEST_VERSION, EmissionError, EmissionPolicy,
    EmissionPolicyConfig,
};
pub use state::{
    CutReward, EMISSION_STATE_DOMAIN, EMISSION_STATE_RECORD_BYTES, EMISSION_STATE_RECORD_VERSION,
    EmissionState, EmissionStateRecord, EmissionStateRecordError,
};
