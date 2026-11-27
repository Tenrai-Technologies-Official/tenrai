mod calibration;
mod capacity;
mod controller;
#[cfg(test)]
#[path = "tests/controller.rs"]
mod controller_tests;
mod rate;
#[cfg(test)]
#[path = "tests/response.rs"]
mod response_tests;
#[cfg(test)]
#[path = "tests/scenarios.rs"]
mod scenario_tests;
#[cfg(test)]
#[path = "tests/succession.rs"]
mod succession_tests;
mod target;
#[cfg(test)]
mod tests;

pub use calibration::{DifficultyCalibrationError, calibrated_initial_target};
pub use capacity::{
    AdmissionCapacityProfile, AdmissionQueueLimits, CapacityProfileError, MaximumSingleBlock,
    PostCutQueueUsage, RegistrationBatchLimits, RegistrationBatchUsage,
};
pub use controller::{
    ClosedDaaAnchor, DAA_CONTROLLER_STATE_DOMAIN, DAA_CONTROLLER_STATE_RECORD_BYTES,
    DAA_CONTROLLER_STATE_RECORD_VERSION, DaaControllerError, DaaControllerState,
    DaaControllerStateRecord, DaaStateRecordError, FinalizedDaaCut, ValidatedAnchorRegistration,
};
pub use rate::{
    ExpectedTransactionsPerCut, ExpectedWorkPerCut, OperatingWorkProfile, RateProfileError,
    TransactionThroughputTarget, WorkRateProfile,
};
pub use target::{DaaError, DaaParameters, Target};
