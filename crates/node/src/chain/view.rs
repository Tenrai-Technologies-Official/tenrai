use super::bootstrap::{ChainStore, ChainStoreError};
use serde::Serialize;
use tenrai_traidag::{ConsensusProfile, FinalizedHead};

/// Finalized head metadata available without loading state maps.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChainHead {
    pub chain_id: String,
    pub height: u64,
    pub cut_id: String,
    pub state_root: String,
    pub validator_set_id: String,
    pub params_hash: String,
}

impl ChainHead {
    pub fn from_head(head: FinalizedHead) -> Self {
        Self {
            chain_id: hex::encode(head.chain_id().as_bytes()),
            height: head.height(),
            cut_id: hex::encode(head.cut_id().as_bytes()),
            state_root: hex::encode(head.state_root().as_bytes()),
            validator_set_id: hex::encode(head.validator_set_id().as_bytes()),
            params_hash: hex::encode(head.params_hash().as_bytes()),
        }
    }
}

/// Issuance as the accounting record reports it, not as a supply estimate.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ChainIssuance {
    #[serde(serialize_with = "decimal")]
    pub minted_atoms: u128,
    #[serde(serialize_with = "decimal")]
    pub burned_atoms: u128,
    #[serde(serialize_with = "decimal")]
    pub work_reserve_atoms: u128,
    #[serde(serialize_with = "decimal")]
    pub stake_reserve_atoms: u128,
    #[serde(serialize_with = "decimal")]
    pub unminted_work_carry_atoms: u128,
}

/// JSON numbers lose precision past 2^53, so amounts go out as decimal strings.
fn decimal<S: serde::Serializer>(atoms: &u128, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(atoms)
}

/// The fee floor and envelope a wallet needs to build a transaction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FeeQuote {
    pub profile: &'static str,
    pub minimum_fee_per_mass: String,
    pub max_transaction_mass: String,
    pub max_work_payload_mass: String,
}

pub const FEE_QUOTE_PROFILE: &str = "traidag-fee-quote-v1";

pub fn fee_quote(profile: ConsensusProfile) -> FeeQuote {
    let rules = profile.execution_rules();
    FeeQuote {
        profile: FEE_QUOTE_PROFILE,
        minimum_fee_per_mass: rules.ledger().fee_rules().minimum_fee_per_mass.to_string(),
        max_transaction_mass: rules
            .work_mass()
            .maximum_single_transaction_mass()
            .expect("validated execution rules leave room for a work body")
            .to_string(),
        max_work_payload_mass: rules.work_mass().max_payload_mass.to_string(),
    }
}

impl ChainStore {
    pub fn head_view(&self) -> Result<ChainHead, ChainStoreError> {
        Ok(ChainHead::from_head(self.finalized_head()?))
    }

    pub fn issuance(&self) -> Result<ChainIssuance, ChainStoreError> {
        let view = self.store().finalized_state(self.genesis(), self.rules())?;
        let accounting = view.emission_accounting()?;
        Ok(ChainIssuance {
            minted_atoms: accounting.minted_atoms(),
            burned_atoms: accounting.burned_atoms(),
            work_reserve_atoms: accounting.work_reserve_atoms(),
            stake_reserve_atoms: accounting.stake_reserve_atoms(),
            unminted_work_carry_atoms: accounting.unminted_work_carry_atoms(),
        })
    }
}
