use super::{ChainStore, CutEngine, CutEngineError, signing_randomness};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_traidag::{ActiveCommittee, SnapshotBridgeBody, SnapshotBridgeSignature};

impl CutEngine {
    /// Signs the bridge range `body` with every local seat in `committee`, the committee that
    /// finalized its target.
    pub(crate) fn sign_snapshot_bridge(
        &self,
        body: SnapshotBridgeBody,
        committee: &ActiveCommittee,
    ) -> Result<Vec<SnapshotBridgeSignature>, CutEngineError> {
        sign_snapshot_bridge_with(
            &self.chain,
            self.seats.iter().map(|seat| &seat.seed),
            body,
            committee,
        )
    }
}

/// Signs `body` with each of `seeds` that holds a place in `committee`. Signer safety stores
/// the range before each signature, so a key never signs two ranges from one source for one
/// epoch.
pub(crate) fn sign_snapshot_bridge_with<'a>(
    chain: &ChainStore,
    seeds: impl IntoIterator<Item = &'a MlDsa65KeygenSeed>,
    body: SnapshotBridgeBody,
    committee: &ActiveCommittee,
) -> Result<Vec<SnapshotBridgeSignature>, CutEngineError> {
    if committee.validator_set_id() != body.attesting_validator_set_id() {
        return Err(CutEngineError::InactiveSeat);
    }
    let mut signatures = Vec::new();
    for seed in seeds {
        let public_key = *seed.public_key().as_bytes();
        let Some(index) = committee
            .active()
            .iter()
            .position(|validator| validator.consensus_public_key == public_key)
        else {
            continue;
        };
        let signer_index = u32::try_from(index).map_err(|_| CutEngineError::InactiveSeat)?;
        chain.require_safe_bridge_signer(&public_key)?;
        chain
            .store()
            .reserve_snapshot_bridge_body(signer_index, body)?;
        signatures.push(SnapshotBridgeSignature::sign(
            body,
            signer_index,
            seed,
            signing_randomness()?,
        )?);
    }
    Ok(signatures)
}
