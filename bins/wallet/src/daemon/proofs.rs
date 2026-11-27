use super::{State, methods::Fault};
use crate::{
    output::Doc,
    proof,
    transfer::{self, family},
};
use serde::Deserialize;
use tenrai_client_api::{AddressProofDocument, AddressProofRequest};
use tenrai_primitives::params::wallet::ADDRESS_PROOF_VALID_FOR;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestParams {
    address: String,
    #[serde(default)]
    valid_for: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProveParams {
    request: AddressProofRequest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VerifyParams {
    proof: AddressProofDocument,
    #[serde(default)]
    request: Option<AddressProofRequest>,
}

pub(super) async fn proof_request(state: &State, params: RequestParams) -> Result<Doc, Fault> {
    let network = state.session.lock().await.network();
    let address = transfer::recipient(&params.address, network).map_err(Fault::invalid)?;
    let valid_for = params
        .valid_for
        .unwrap_or(ADDRESS_PROOF_VALID_FOR.as_secs());
    let request =
        proof::new_request(&address.to_text(network), valid_for).map_err(Fault::invalid)?;
    Ok(Doc::new()
        .put("type", request.kind)
        .put("version", request.version)
        .put("address", request.address)
        .put("challenge", request.challenge)
        .put("expires_at", request.expires_at))
}

pub(super) async fn prove_address(state: &State, params: ProveParams) -> Result<Doc, Fault> {
    let session = state.session.lock().await;
    let (target, _) = proof::answerable(&params.request).map_err(Fault::invalid)?;
    if target.network != session.network() {
        return Err(Fault::invalid(format!(
            "the request is for a {} address; this wallet is on {}",
            family(target.network),
            family(session.network())
        )));
    }
    let owned = session
        .account
        .owned(&target.address.to_text(target.network))
        .ok_or_else(|| {
            Fault::invalid(
                "the address is not one this wallet tracks; it belongs to another wallet or lies past the scanned addresses",
            )
        })?;
    let document = proof::answer(session.wallet.get()?, owned.path, &params.request)
        .map_err(Fault::invalid)?;
    Ok(Doc::new()
        .put("type", document.kind)
        .put("version", document.version)
        .put("address", document.address)
        .put("challenge", document.challenge)
        .put("expires_at", document.expires_at)
        .put("public_key", document.public_key)
        .put("signature", document.signature))
}

pub(super) fn verify_address_proof(params: VerifyParams) -> Doc {
    match proof::verify(&params.proof, params.request.as_ref()) {
        Ok(document) => document,
        Err(error) => Doc::new()
            .put("valid", false)
            .put("reason", format!("{error:#}")),
    }
}
