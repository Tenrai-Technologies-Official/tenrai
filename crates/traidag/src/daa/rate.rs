use super::{DaaError, DaaParameters, Target};
use tenrai_primitives::params::consensus::{
    self, ConsensusParams, DAA_HALF_LIFE_MILLIS, DAY_MILLIS, REGISTRATION_WINDOW_HEIGHTS,
};

/// Capacity target of a network profile; the interval only derives the DAA target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkRateProfile {
    work_blocks_per_second: u32,
    target_cut_interval_millis: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedWorkPerCut {
    numerator: u64,
    denominator: u64,
}

/// Minimum transaction capacity of each work block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionThroughputTarget {
    transactions_per_work_block: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExpectedTransactionsPerCut {
    numerator: u64,
    denominator: u64,
}

/// Count limits of an operating profile; the values are manifest data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperatingWorkProfile {
    rate: WorkRateProfile,
    transaction_throughput: TransactionThroughputTarget,
    registration_block_cap: u32,
    execution_block_cap: u32,
    registration_window_heights: u64,
    daa_half_life_work_blocks: u64,
    accounting_interval_cuts: u64,
    /// Test chains shorten their days; nothing else may.
    #[cfg(any(test, feature = "test-support"))]
    shortened_day: bool,
}

impl WorkRateProfile {
    pub const fn release() -> Self {
        Self::from_params(consensus::MAINNET)
    }

    pub const fn testnet_100() -> Self {
        Self::from_params(consensus::TESTNET_100)
    }

    pub const fn from_params(params: ConsensusParams) -> Self {
        Self::new(params.work_blocks_per_second, params.cut_interval_millis)
    }

    pub const fn new(work_blocks_per_second: u32, target_cut_interval_millis: u32) -> Self {
        Self {
            work_blocks_per_second,
            target_cut_interval_millis,
        }
    }

    pub const fn work_blocks_per_second(self) -> u32 {
        self.work_blocks_per_second
    }

    pub const fn target_cut_interval_millis(self) -> u32 {
        self.target_cut_interval_millis
    }

    pub fn expected_work_per_cut(self) -> Result<ExpectedWorkPerCut, RateProfileError> {
        if self.work_blocks_per_second == 0 || self.target_cut_interval_millis == 0 {
            return Err(RateProfileError::ZeroRate);
        }

        let numerator = u64::from(self.work_blocks_per_second)
            .checked_mul(u64::from(self.target_cut_interval_millis))
            .ok_or(RateProfileError::Arithmetic)?;
        let denominator = 1_000_u64;
        let divisor = gcd(numerator, denominator);
        Ok(ExpectedWorkPerCut {
            numerator: numerator / divisor,
            denominator: denominator / divisor,
        })
    }

    pub fn daa_parameters(
        self,
        initial_target: Target,
        maximum_target: Target,
        half_life_work_blocks: u64,
    ) -> Result<DaaParameters, RateProfileError> {
        let expected = self.expected_work_per_cut()?;
        DaaParameters::new(
            initial_target,
            maximum_target,
            expected.numerator,
            expected.denominator,
            half_life_work_blocks,
        )
        .map_err(RateProfileError::Daa)
    }
}

impl TransactionThroughputTarget {
    pub const fn new(transactions_per_work_block: u32) -> Self {
        Self {
            transactions_per_work_block,
        }
    }

    pub const fn transactions_per_work_block(self) -> u32 {
        self.transactions_per_work_block
    }
}

impl OperatingWorkProfile {
    pub const fn release() -> Self {
        Self::from_params(consensus::MAINNET)
    }

    pub const fn testnet_100() -> Self {
        Self::from_params(consensus::TESTNET_100)
    }

    pub const fn from_params(params: ConsensusParams) -> Self {
        Self {
            rate: WorkRateProfile::from_params(params),
            transaction_throughput: TransactionThroughputTarget::new(
                params.transactions_per_work_block,
            ),
            registration_block_cap: params.registration_block_cap,
            execution_block_cap: params.execution_block_cap,
            registration_window_heights: REGISTRATION_WINDOW_HEIGHTS,
            daa_half_life_work_blocks: params.daa_half_life_work_blocks(),
            accounting_interval_cuts: params.cuts_per_day(),
            #[cfg(any(test, feature = "test-support"))]
            shortened_day: false,
        }
    }

    /// Test chains only: days of `cuts` cuts instead of a day of the network's cadence.
    #[cfg(any(test, feature = "test-support"))]
    pub const fn with_accounting_interval_for_test(self, cuts: u64) -> Self {
        Self {
            accounting_interval_cuts: cuts,
            shortened_day: true,
            ..self
        }
    }

    pub const fn rate(self) -> WorkRateProfile {
        self.rate
    }

    pub const fn transaction_throughput(self) -> TransactionThroughputTarget {
        self.transaction_throughput
    }

    pub const fn registration_block_cap(self) -> u32 {
        self.registration_block_cap
    }

    /// Maximum finalized work count charged to one DAA anchor.
    pub const fn maximum_observed_blocks_per_anchor(self) -> u32 {
        self.registration_block_cap
    }

    pub const fn execution_block_cap(self) -> u32 {
        self.execution_block_cap
    }

    pub const fn registration_window_heights(self) -> u64 {
        self.registration_window_heights
    }

    pub const fn daa_half_life_work_blocks(self) -> u64 {
        self.daa_half_life_work_blocks
    }

    pub const fn accounting_interval_cuts(self) -> u64 {
        self.accounting_interval_cuts
    }

    pub fn expected_work_per_cut(self) -> Result<ExpectedWorkPerCut, RateProfileError> {
        self.rate.expected_work_per_cut()
    }

    pub fn target_transactions_per_second(self) -> Result<u64, RateProfileError> {
        let target = self.transaction_target()?;
        u64::from(self.rate.work_blocks_per_second())
            .checked_mul(u64::from(target.transactions_per_work_block()))
            .ok_or(RateProfileError::Arithmetic)
    }

    pub fn expected_transactions_per_cut(
        self,
    ) -> Result<ExpectedTransactionsPerCut, RateProfileError> {
        let work = self.expected_work_per_cut()?;
        let target = self.transaction_target()?;
        let numerator = work
            .numerator()
            .checked_mul(u64::from(target.transactions_per_work_block()))
            .ok_or(RateProfileError::Arithmetic)?;
        let divisor = gcd(numerator, work.denominator());
        Ok(ExpectedTransactionsPerCut {
            numerator: numerator / divisor,
            denominator: work.denominator() / divisor,
        })
    }

    pub fn validate_timing(self) -> Result<(), RateProfileError> {
        self.expected_work_per_cut()?;
        let interval = self
            .accounting_interval_cuts
            .checked_mul(u64::from(self.rate.target_cut_interval_millis()))
            .ok_or(RateProfileError::Arithmetic)?;
        if interval != DAY_MILLIS && !self.shortened_day_for_test() {
            return Err(RateProfileError::AccountingInterval);
        }
        (self.daa_half_life_millis()? == DAA_HALF_LIFE_MILLIS)
            .then_some(())
            .ok_or(RateProfileError::DaaTiming)
    }

    #[cfg(any(test, feature = "test-support"))]
    const fn shortened_day_for_test(self) -> bool {
        self.shortened_day
    }

    #[cfg(not(any(test, feature = "test-support")))]
    const fn shortened_day_for_test(self) -> bool {
        false
    }

    pub fn daa_half_life_millis(self) -> Result<u64, RateProfileError> {
        let work_rate = u64::from(self.rate.work_blocks_per_second());
        let millis = self
            .daa_half_life_work_blocks
            .checked_mul(1_000)
            .ok_or(RateProfileError::Arithmetic)?;
        if millis % work_rate != 0 {
            return Err(RateProfileError::DaaTiming);
        }
        Ok(millis / work_rate)
    }

    /// Verifies that the manifest can sustain its nominal work and transaction rate.
    pub fn validate_capacity(
        self,
        work_body_transactions: u32,
        registration_block_cap: u32,
        execution_block_cap: u32,
    ) -> Result<(), RateProfileError> {
        let target = self.transaction_target()?;
        if work_body_transactions < target.transactions_per_work_block() {
            return Err(RateProfileError::TransactionCapacity);
        }

        let required_blocks = self.expected_work_per_cut()?.ceil()?;
        if registration_block_cap < required_blocks {
            return Err(RateProfileError::RegistrationCapacity);
        }
        if execution_block_cap < required_blocks {
            return Err(RateProfileError::ExecutionCapacity);
        }
        Ok(())
    }

    fn transaction_target(self) -> Result<TransactionThroughputTarget, RateProfileError> {
        (self.transaction_throughput.transactions_per_work_block() != 0)
            .then_some(self.transaction_throughput)
            .ok_or(RateProfileError::ZeroTransactionTarget)
    }

    pub fn daa_parameters(
        self,
        initial_target: Target,
        maximum_target: Target,
    ) -> Result<DaaParameters, RateProfileError> {
        self.rate.daa_parameters(
            initial_target,
            maximum_target,
            self.daa_half_life_work_blocks,
        )
    }
}

impl ExpectedWorkPerCut {
    pub const fn numerator(self) -> u64 {
        self.numerator
    }

    pub const fn denominator(self) -> u64 {
        self.denominator
    }

    pub fn ceil(self) -> Result<u32, RateProfileError> {
        if self.denominator == 0 {
            return Err(RateProfileError::Arithmetic);
        }
        let rounded = self.numerator / self.denominator;
        let ceil = if self.numerator.is_multiple_of(self.denominator) {
            rounded
        } else {
            rounded.checked_add(1).ok_or(RateProfileError::Arithmetic)?
        };
        u32::try_from(ceil).map_err(|_| RateProfileError::Arithmetic)
    }
}

impl ExpectedTransactionsPerCut {
    pub const fn numerator(self) -> u64 {
        self.numerator
    }

    pub const fn denominator(self) -> u64 {
        self.denominator
    }
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum RateProfileError {
    #[error("work rate and cut interval must be positive")]
    ZeroRate,
    #[error("transaction throughput target must be positive")]
    ZeroTransactionTarget,
    #[error("accounting interval does not span one protocol day")]
    AccountingInterval,
    #[error("difficulty half-life does not map to an exact millisecond span")]
    DaaTiming,
    #[error("work body transaction capacity is below the active throughput target")]
    TransactionCapacity,
    #[error("registration block capacity is below the nominal work rate")]
    RegistrationCapacity,
    #[error("execution block capacity is below the nominal work rate")]
    ExecutionCapacity,
    #[error("work rate arithmetic overflowed")]
    Arithmetic,
    #[error(transparent)]
    Daa(#[from] DaaError),
}

const fn gcd(mut left: u64, mut right: u64) -> u64 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left
}

#[cfg(test)]
#[path = "tests/rate.rs"]
mod tests;
