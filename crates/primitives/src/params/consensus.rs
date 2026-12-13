/// One protocol day. Emission periods, epochs and unbonding are counted in days.
pub const DAY_MILLIS: u64 = 86_400_000;
/// Difficulty half-life in real time; each network converts it to work blocks.
pub const DAA_HALF_LIFE_MILLIS: u64 = 450_000;
/// Cuts the difficulty controller counts registrations over; also sizes its state record.
pub const REGISTRATION_WINDOW_HEIGHTS: u64 = 96;
/// Minimum share of eligible stake the selected committee must cover.
pub const REQUIRED_COVERAGE_BPS: u16 = 8_000;
/// Fixed state commitment layout shared by consensus and proof clients.
pub const FINALIZED_STATE_COMMITMENT_BYTES: usize = 2 + 8 + 64 + 16 * 48;

/// What differs between networks; cuts per day, DAA half-life and subsidy follow from it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusParams {
    /// Work blocks per second the difficulty aims for.
    pub work_blocks_per_second: u32,
    /// Target time between two finalized cuts.
    pub cut_interval_millis: u32,
    /// Transactions every work block must have room for.
    pub transactions_per_work_block: u32,
    /// Most work blocks one cut registers.
    pub registration_block_cap: u32,
    /// Most work blocks one cut executes.
    pub execution_block_cap: u32,
    /// Validators in the committee that certifies cuts.
    pub max_active_validators: u32,
    /// Mine against the 2 GiB TenQ dataset instead of the small test dataset.
    pub full_tenq_dataset: bool,
    /// Run private transfers. A public network runs them from its genesis set; a development chain
    /// from an upgrade or from the genesis set its manifest names.
    pub private_transfers: bool,
}

impl ConsensusParams {
    /// Also the epoch length and the emission reduction interval.
    pub const fn cuts_per_day(self) -> u64 {
        match DAY_MILLIS.checked_div(self.cut_interval_millis as u64) {
            Some(cuts) => cuts,
            None => 0,
        }
    }

    pub const fn daa_half_life_work_blocks(self) -> u64 {
        DAA_HALF_LIFE_MILLIS * self.work_blocks_per_second as u64 / 1_000
    }
}

/// 50 blocks/s and 2.5 s cuts: 125 blocks a cut, 500 TPS, 34,560 cuts a day; peaks up to 100 blocks/s.
/// Private transfers from genesis on.
pub const MAINNET: ConsensusParams = ConsensusParams {
    work_blocks_per_second: 50,
    cut_interval_millis: 2_500,
    transactions_per_work_block: 10,
    registration_block_cap: 250,
    execution_block_cap: 256,
    max_active_validators: 64,
    full_tenq_dataset: true,
    private_transfers: true,
};

/// Available to the release schedule without changing any genesis profile.
pub const MAINNET_COMMITTEE_256: ConsensusParams = ConsensusParams {
    max_active_validators: super::staking::MAX_VALIDATOR_RECORDS,
    ..MAINNET
};

/// Runs the mainnet values but private transfers, which are decided for testnet on its own.
pub const TESTNET: ConsensusParams = ConsensusParams {
    private_transfers: false,
    ..MAINNET
};

/// 100 blocks/s and 1.5 s cuts: 150 blocks a cut, 1,000 TPS, 57,600 cuts a day; peaks up to 200 blocks/s.
pub const TESTNET_100: ConsensusParams = ConsensusParams {
    work_blocks_per_second: 100,
    cut_interval_millis: 1_500,
    transactions_per_work_block: 10,
    registration_block_cap: 300,
    execution_block_cap: 300,
    max_active_validators: 64,
    full_tenq_dataset: true,
    private_transfers: false,
};

/// Mainnet timing on the test dataset. Only development may run another committee size. Its private
/// transfers start by an upgrade or with the genesis set its manifest names.
pub const DEVELOPMENT: ConsensusParams = ConsensusParams {
    full_tenq_dataset: false,
    private_transfers: false,
    ..MAINNET
};

/// Testnet100 timing on the test dataset, for development chains that pass through an upgrade.
pub const DEVELOPMENT_100: ConsensusParams = ConsensusParams {
    full_tenq_dataset: false,
    ..TESTNET_100
};

/// Development with private transfers, for the upgrade that starts them on a development chain.
pub const DEVELOPMENT_PRIVATE: ConsensusParams = ConsensusParams {
    private_transfers: true,
    ..DEVELOPMENT
};

/// A parameter set that takes a network over from a fixed height, with the protocol version its
/// cuts then carry. A release lists every upgrade of the public networks it runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledUpgrade {
    height: u64,
    protocol_version: u16,
    params: ConsensusParams,
    rule_set: RuleSetParameters,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ScheduledUpgradeError {
    #[error("upgrade protocol version must be nonzero")]
    ZeroProtocolVersion,
    #[error(transparent)]
    RuleSet(#[from] RuleSetParametersError),
}

impl ScheduledUpgrade {
    /// Builds an immutable V1 upgrade for a release schedule.
    pub const fn v1(height: u64, protocol_version: u16, params: ConsensusParams) -> Self {
        assert!(
            protocol_version != 0,
            "upgrade protocol version must be nonzero"
        );
        Self {
            height,
            protocol_version,
            params,
            rule_set: RuleSetParameters::v1().for_committee(params.max_active_validators),
        }
    }

    pub fn new(
        height: u64,
        protocol_version: u16,
        params: ConsensusParams,
        rule_set: RuleSetParameters,
    ) -> Result<Self, ScheduledUpgradeError> {
        if protocol_version == 0 {
            return Err(ScheduledUpgradeError::ZeroProtocolVersion);
        }
        rule_set.validate()?;
        Ok(Self {
            height,
            protocol_version,
            params,
            rule_set,
        })
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn params(self) -> ConsensusParams {
        self.params
    }

    pub const fn rule_set(self) -> RuleSetParameters {
        self.rule_set
    }
}

/// No public network has an upgrade yet; each runs its genesis rules.
pub const MAINNET_UPGRADES: &[ScheduledUpgrade] = &[];
pub const TESTNET_UPGRADES: &[ScheduledUpgrade] = &[];
pub const TESTNET_100_UPGRADES: &[ScheduledUpgrade] = &[];

/// The parameter sets by the names a genesis manifest uses.
pub fn named(name: &str) -> Option<ConsensusParams> {
    match name {
        "mainnet" => Some(MAINNET),
        "testnet" => Some(TESTNET),
        "testnet100" => Some(TESTNET_100),
        "development" => Some(DEVELOPMENT),
        "development100" => Some(DEVELOPMENT_100),
        "development-private" => Some(DEVELOPMENT_PRIVATE),
        _ => None,
    }
}

/// Largest registration cap of any parameter set; sizes the P2P cut messages.
pub const MAX_REGISTRATION_BLOCK_CAP: u32 = largest([
    MAINNET.registration_block_cap,
    TESTNET.registration_block_cap,
    TESTNET_100.registration_block_cap,
    DEVELOPMENT.registration_block_cap,
    DEVELOPMENT_100.registration_block_cap,
]);
/// Largest execution cap of any parameter set; sizes the stored execution records.
pub const MAX_EXECUTION_BLOCK_CAP: u32 = largest([
    MAINNET.execution_block_cap,
    TESTNET.execution_block_cap,
    TESTNET_100.execution_block_cap,
    DEVELOPMENT.execution_block_cap,
    DEVELOPMENT_100.execution_block_cap,
]);

/// Largest encoded work-block body.
pub const WORK_BODY_BYTES: usize = 46 * 1024;
/// Transactions and signature authorizations in one work block.
pub const WORK_TRANSACTIONS: u32 = 10;
pub const WORK_AUTHORIZATIONS: u32 = 10;
/// Mass budget of one work block.
pub const WORK_PAYLOAD_MASS: u64 = 96_000;
/// Mass of the body itself and of each parent reference.
pub const WORK_BASE_BODY_MASS: u64 = 1;
pub const WORK_PARENT_MASS: u64 = 2;

/// Largest canonical transaction encoding.
pub const MAX_WIRE_BYTES: usize = 46 * 1024;
pub const MAX_INPUTS: u32 = 8;
pub const MAX_OUTPUTS: u32 = 8;
pub const MAX_OPERATION_BYTES: usize = 10_000;
pub const MAX_WITNESSES: u32 = 10;
pub const MAX_SIGNATURE_CHECKS: u32 = 10;
/// Opaque payload of one transaction, and of all transactions in a work block together.
pub const MAX_TRANSPARENT_PAYLOAD_BYTES: usize = 1_024;
/// Longest validity window a transaction may declare, in cuts.
pub const MAX_TRANSACTION_VALIDITY_CUTS: u64 = 1_800;

/// Mass per wire byte, input, output, witness, operation byte and payload byte.
pub const WIRE_BYTE_MASS: u64 = 1;
pub const INPUT_MASS: u64 = 2;
pub const OUTPUT_MASS: u64 = 3;
pub const WITNESS_MASS: u64 = 4;
pub const OPERATION_BYTE_MASS: u64 = 5;
pub const PAYLOAD_BYTE_MASS: u64 = 6;
/// Fee floor in atoms per unit of mass.
pub const MIN_FEE_PER_MASS: u128 = 1;

/// Work blocks and bytes that may wait for registration.
pub const ADMISSION_QUEUE_BLOCKS: u32 = 1_024;
pub const ADMISSION_QUEUE_BYTES: u64 = 48 * 1024 * 1024;

const fn largest(caps: [u32; 5]) -> u32 {
    let mut largest = 0;
    let mut index = 0;
    while index < caps.len() {
        if caps[index] > largest {
            largest = caps[index];
        }
        index += 1;
    }
    largest
}
use super::rule_set::{RuleSetParameters, RuleSetParametersError};
use thiserror::Error;
