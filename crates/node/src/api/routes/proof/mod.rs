use super::{error::Failure, state::ApiState};
pub(super) mod utxo_presence;
use crate::chain::bootstrap::ChainStore;
use axum::{Json, extract::State};
use tenrai_client_api::{
    ApiVersion, FinalizedKeyRegistryProofRequest, FinalizedKeyRegistryProofResponse,
    FinalizedStateCommitmentHex, FinalizedUtxoProofRequest, FinalizedUtxoProofResponse, Hash384Hex,
    KeyRegistryProofEntry, KeyRegistryProofHex, KeyRegistryRecordHex, UtxoMembershipProof,
    UtxoMembershipProofHex, UtxoMembershipRecordHex,
};
use tenrai_primitives::SpendLock;
use tenrai_traidag::{
    KeyRegistry, OutPoint, UtxoMap, encode_key_registry_proof, encode_utxo_membership_proof,
};
use tenrai_traidag_storage::FinalizedStateLocator;

/// Returns live transparent outputs at one caller-selected finalized cut.
pub(crate) async fn utxos(
    State(state): State<ApiState>,
    Json(request): Json<FinalizedUtxoProofRequest>,
) -> Result<Json<FinalizedUtxoProofResponse>, Failure> {
    if request.api_version != ApiVersion::V1 {
        return Err(Failure::invalid(
            "the proof request uses an unsupported API version",
        ));
    }
    request
        .validate()
        .map_err(|_| Failure::invalid("the proof request is not canonical"))?;

    let anchor = request.anchor;
    let locator = FinalizedStateLocator::new(
        anchor.height,
        anchor.cut_id.hash(),
        anchor.state_root.hash(),
    );
    state
        .proof_query(move |chain| {
            let rules = chain.rules();
            require_kept(&chain, anchor.height)?;
            let view = chain
                .store()
                .finalized_state_at(chain.genesis(), rules, locator)
                .map_err(|_| Failure::not_held("the requested finalized state is unavailable"))?;
            let head = view.head();
            if head.validator_set_id() != anchor.validator_set_id.hash() {
                return Err(Failure::not_found(
                    "the requested finalized anchor is unavailable",
                ));
            }

            let commitment = view.state();
            let utxos = UtxoMap::from_root(commitment.utxo().root());
            let reader = view.state_nodes();
            let mut proofs = Vec::with_capacity(request.outpoints.len());
            for outpoint in request.outpoints {
                let outpoint = OutPoint {
                    transaction_id: outpoint.transaction_id.hash(),
                    output_index: outpoint.output_index,
                };
                let record = utxos
                    .get(&reader, outpoint)
                    .map_err(|_| {
                        unreadable(&chain, anchor.height, "the requested state cannot be read")
                    })?
                    .ok_or(Failure::not_found(
                        "the output is not live at the requested finalized cut",
                    ))?;
                let proof = utxos.prove(&reader, outpoint).map_err(|_| {
                    unreadable(
                        &chain,
                        anchor.height,
                        "the requested state cannot be proven",
                    )
                })?;
                let proof = encode_utxo_membership_proof(&proof);
                proofs.push(UtxoMembershipProof {
                    outpoint: tenrai_client_api::OutPointDto {
                        transaction_id: Hash384Hex::new(outpoint.transaction_id),
                        output_index: outpoint.output_index,
                    },
                    record: UtxoMembershipRecordHex::from_bytes(record.encode()),
                    proof: UtxoMembershipProofHex::from_bytes(&proof)
                        .map_err(|_| Failure::internal())?,
                });
            }

            Ok(Json(FinalizedUtxoProofResponse {
                api_version: ApiVersion::V1,
                network: super::snapshot::client_network(rules.network()),
                chain_id: Hash384Hex::new(rules.chain_id()),
                anchor,
                state_commitment: FinalizedStateCommitmentHex::from_bytes(commitment.encode()),
                proofs,
            }))
        })
        .await
}

/// Full and pruned nodes delete the old UTXO nodes, so a state below the floor is not kept.
fn require_kept(chain: &ChainStore, height: u64) -> Result<(), Failure> {
    if height < chain.store().state_history_floor() {
        return Err(Failure::not_held(NOT_KEPT));
    }
    Ok(())
}

/// A read that failed because the floor passed its state meanwhile is a state no longer kept.
fn unreadable(chain: &ChainStore, height: u64, message: &'static str) -> Failure {
    require_kept(chain, height)
        .err()
        .unwrap_or_else(|| Failure::unavailable(message))
}

const NOT_KEPT: &str = "this node no longer keeps the requested finalized state";

/// Returns positive or negative ML-DSA key-registry proofs at one finalized cut.
pub(crate) async fn keys(
    State(state): State<ApiState>,
    Json(request): Json<FinalizedKeyRegistryProofRequest>,
) -> Result<Json<FinalizedKeyRegistryProofResponse>, Failure> {
    if request.api_version != ApiVersion::V1 {
        return Err(Failure::invalid(
            "the proof request uses an unsupported API version",
        ));
    }
    request
        .validate()
        .map_err(|_| Failure::invalid("the proof request is not canonical"))?;

    let anchor = request.anchor;
    let locator = FinalizedStateLocator::new(
        anchor.height,
        anchor.cut_id.hash(),
        anchor.state_root.hash(),
    );
    state
        .proof_query(move |chain| {
            let rules = chain.rules();
            let view = chain
                .store()
                .finalized_state_at(chain.genesis(), rules, locator)
                .map_err(|_| Failure::not_held("the requested finalized state is unavailable"))?;
            let head = view.head();
            if head.validator_set_id() != anchor.validator_set_id.hash() {
                return Err(Failure::not_found(
                    "the requested finalized anchor is unavailable",
                ));
            }

            let commitment = view.state();
            let registry = KeyRegistry::from_root(commitment.key_registry_root());
            let reader = view.state_nodes();
            let mut proofs = Vec::with_capacity(request.lock_commitments.len());
            for lock_commitment in request.lock_commitments {
                let lock = SpendLock::key_mldsa65(*lock_commitment.as_bytes())
                    .map_err(|_| Failure::internal())?;
                let record = registry
                    .get(&reader, lock)
                    .map_err(|_| Failure::unavailable("the requested state cannot be read"))?;
                let proof = registry
                    .prove(&reader, lock)
                    .map_err(|_| Failure::unavailable("the requested state cannot be proven"))?;
                let proof = encode_key_registry_proof(&proof);
                proofs.push(KeyRegistryProofEntry {
                    lock_commitment,
                    record: record.map(|record| KeyRegistryRecordHex::from_bytes(record.encode())),
                    proof: KeyRegistryProofHex::from_bytes(&proof)
                        .map_err(|_| Failure::internal())?,
                });
            }

            Ok(Json(FinalizedKeyRegistryProofResponse {
                api_version: ApiVersion::V1,
                network: super::snapshot::client_network(rules.network()),
                chain_id: Hash384Hex::new(rules.chain_id()),
                anchor,
                state_commitment: FinalizedStateCommitmentHex::from_bytes(commitment.encode()),
                proofs,
            }))
        })
        .await
}
