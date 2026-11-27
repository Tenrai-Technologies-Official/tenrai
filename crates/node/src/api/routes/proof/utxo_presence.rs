//! Presence and absence share the existing bounded proof-query admission and pinned state view.
use super::*;
use tenrai_client_api::{FinalizedUtxoPresenceResponse, UtxoPresenceProof};

pub(crate) async fn presence(
    State(state): State<ApiState>,
    Json(request): Json<FinalizedUtxoProofRequest>,
) -> Result<Json<FinalizedUtxoPresenceResponse>, Failure> {
    if request.api_version != ApiVersion::V1 {
        return Err(Failure::invalid("unsupported proof API version"));
    }
    request
        .validate()
        .map_err(|_| Failure::invalid("the presence request is not canonical"))?;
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
            if view.head().validator_set_id() != anchor.validator_set_id.hash() {
                return Err(Failure::not_found(
                    "the requested finalized anchor is unavailable",
                ));
            }
            let commitment = view.state();
            let map = UtxoMap::from_root(commitment.utxo().root());
            let reader = view.state_nodes();
            let mut proofs = Vec::with_capacity(request.outpoints.len());
            for point in request.outpoints {
                let outpoint = OutPoint {
                    transaction_id: point.transaction_id.hash(),
                    output_index: point.output_index,
                };
                // A missing trie node is a read error. Only a successful map lookup can prove absence.
                let record = map.get(&reader, outpoint).map_err(|_| {
                    unreadable(&chain, anchor.height, "the requested state cannot be read")
                })?;
                let proof = map.prove(&reader, outpoint).map_err(|_| {
                    unreadable(
                        &chain,
                        anchor.height,
                        "the requested state cannot be proven",
                    )
                })?;
                proofs.push(UtxoPresenceProof {
                    outpoint: point,
                    record: record
                        .map(|record| UtxoMembershipRecordHex::from_bytes(record.encode())),
                    proof: UtxoMembershipProofHex::from_bytes(&encode_utxo_membership_proof(
                        &proof,
                    ))
                    .map_err(|_| Failure::internal())?,
                });
            }
            Ok(Json(FinalizedUtxoPresenceResponse {
                api_version: ApiVersion::V1,
                network: super::super::snapshot::client_network(rules.network()),
                chain_id: Hash384Hex::new(rules.chain_id()),
                anchor,
                state_commitment: FinalizedStateCommitmentHex::from_bytes(commitment.encode()),
                proofs,
            }))
        })
        .await
}
