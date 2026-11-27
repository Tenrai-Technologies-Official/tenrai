use super::{address_routes::parse_batch, error::Failure, state::ApiState};
use axum::{Json, extract::State};
use tenrai_client_api::{
    AddressBatchRequest, AdmissionAnchor, ApiVersion, Hash384Hex, KeyReference, KeyReferenceBatch,
};
use tenrai_traidag::KeyRegistry;

pub(crate) async fn registered(
    State(state): State<ApiState>,
    Json(request): Json<AddressBatchRequest>,
) -> Result<Json<KeyReferenceBatch>, Failure> {
    let targets = parse_batch(&state, &request.addresses)?;
    let (chain, anchor, locator) = state
        .with_engine(|engine| {
            let anchor = engine
                .work_anchor()
                .ok_or(Failure::unavailable("the work anchor is not available yet"))?;
            let locator = engine
                .anchor_locator(anchor.work_ref())
                .ok_or(Failure::unavailable(
                    "the work anchor state is not available",
                ))?;
            Ok((engine.chain().clone(), anchor, locator))
        })
        .await?;
    state
        .query(move |_| {
            let view = chain
                .store()
                .finalized_state_at(chain.genesis(), chain.rules(), locator)
                .map_err(|_| Failure::unavailable("the work anchor state is not available"))?;
            if view.head().cut_id() != anchor.work_ref()
                || view.head().height() != anchor.finalized_height()
            {
                return Err(Failure::unavailable("the work anchor state changed"));
            }
            let admission_anchor = AdmissionAnchor {
                height: view.head().height(),
                cut_id: Hash384Hex::new(view.head().cut_id()),
                work_ref: Hash384Hex::new(anchor.work_ref()),
                state_root: Hash384Hex::new(view.head().state_root()),
            };
            let registry = KeyRegistry::from_root(view.state().key_registry_root());
            let reader = view.state_nodes();
            let registrations = targets
                .into_iter()
                .map(|(address, lock)| {
                    registry
                        .get(&reader, lock)
                        .map(|record| KeyReference {
                            address,
                            usable_at_admission_anchor: record.is_some(),
                        })
                        .map_err(|_| Failure::internal())
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Json(KeyReferenceBatch {
                api_version: ApiVersion::V1,
                admission_anchor,
                registrations,
            }))
        })
        .await
}
