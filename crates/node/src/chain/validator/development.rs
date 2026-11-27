use super::{bootstrap::ChainStore, engine::CommitteeSeat, finality::PrefixWorker};
use crate::p2p::host::NodeHost;
use std::time::Duration;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_traidag::{Network, RuleSchedule};
use tenrai_traidag_storage::FinalizedStateStoreError;
use thiserror::Error;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval, interval_at};

/// Public on purpose: only the development manifest bonds this key.
const DEVELOPMENT_VALIDATOR_SEED: [u8; 32] = [0x44; 32];

#[derive(Debug, Error)]
pub enum DevValidatorError {
    #[error("the development validator only runs on a development manifest")]
    Network,
    #[error("the active committee has no seat for the development validator key")]
    NoSeat,
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
}

pub fn development_seats(chain: &ChainStore) -> Result<Vec<CommitteeSeat>, DevValidatorError> {
    if chain.rules().network() != Network::Development {
        return Err(DevValidatorError::Network);
    }
    let seed = MlDsa65KeygenSeed::from_bytes(DEVELOPMENT_VALIDATOR_SEED);
    let key = seed.public_key();
    let committee = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())?
        .successor_committee()?;
    let signer_index = committee
        .active()
        .iter()
        .position(|validator| validator.consensus_public_key == *key.as_bytes())
        .ok_or(DevValidatorError::NoSeat)?;
    Ok(vec![CommitteeSeat {
        signer_index: signer_index as u32,
        seed,
    }])
}

pub async fn run_development_validator(node: NodeHost) {
    if let Err(error) = node.require_validator_safety_state() {
        tracing::error!(%error, "development validator cannot use a recovered snapshot slot");
        return;
    }
    let (rules, head) = match (node.rules(), node.head()) {
        (Ok(rules), Ok(head)) => (rules, head),
        (Err(error), _) | (_, Err(error)) => {
            tracing::error!("development validator cannot read the rules: {error}");
            return;
        }
    };
    let mut millis = cut_millis(rules, head.height());
    let mut ticker = interval(Duration::from_millis(millis));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tracing::info!("development validator producing a cut every {millis} ms");
    let prefixes = PrefixWorker::start();
    loop {
        ticker.tick().await;
        let host = node.clone();
        let produced = tokio::task::spawn_blocking(move || {
            let head = host.produce().map_err(|error| error.to_string())?;
            Ok::<_, String>((head, host.next_prefix_run()))
        });
        match produced.await {
            Ok(Ok((head, next_prefix))) => {
                match next_prefix {
                    Ok(Some(run)) => prefixes.request(run),
                    Ok(None) => {}
                    Err(error) => tracing::debug!(%error, "cut prefix could not run ahead"),
                }
                let next = cut_millis(rules, head.height());
                if next != millis {
                    millis = next;
                    ticker = cadence(millis);
                    tracing::info!("development validator producing a cut every {millis} ms");
                }
            }
            Ok(Err(error)) => tracing::warn!("development cut failed: {error}"),
            Err(error) => {
                tracing::error!("development validator stopped: {error}");
                return;
            }
        }
    }
}

/// The cut interval of the cut after `head`, which an upgrade may change.
fn cut_millis(rules: RuleSchedule, head: u64) -> u64 {
    let rate = rules.at(head.saturating_add(1)).operating_work().rate();
    u64::from(rate.target_cut_interval_millis())
}

fn cadence(millis: u64) -> Interval {
    let period = Duration::from_millis(millis);
    let mut ticker = interval_at(Instant::now() + period, period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker
}

#[cfg(test)]
#[path = "../tests/finality/dev_validator.rs"]
mod tests;
