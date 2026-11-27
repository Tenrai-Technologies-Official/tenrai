use crate::{
    error::ApiError,
    hd,
    text::{canonical_u64, parse_json},
};
use serde::Serialize;
use tenrai_auth::{
    ADDRESS_PROOF_CHALLENGE_BYTES, ADDRESS_PROOF_CONTEXT, AddressProof, AddressProofError,
    ML_DSA65_SIGNING_RANDOMNESS_BYTES, WalletRoot, address_proof_message, verify_address_proof,
};
use tenrai_client_api::{AddressProofDocument, AddressProofRequest, MAX_ADDRESS_PROOF_EXPIRES_AT};
use tenrai_primitives::{
    Address, AddressNetwork, AuthProfile, NetworkAddress, SpendLock, address_verification_words,
};
use zeroize::Zeroize;

const MAX_ADDRESS_TEXT_BYTES: usize = 256;
const MAX_DOCUMENT_JSON_BYTES: usize = 16 * 1024;

#[derive(Serialize)]
struct Verdict {
    result: &'static str,
    reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_words: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
}

fn parse(text: &str) -> Result<NetworkAddress, ApiError> {
    if text.is_empty() || text.len() > MAX_ADDRESS_TEXT_BYTES {
        return Err(ApiError::Field("address"));
    }
    Address::parse(text).map_err(|_| ApiError::Field("address"))
}

fn seconds(value: &str, field: &'static str) -> Result<u64, ApiError> {
    let seconds = canonical_u64(value, field)?;
    if seconds > MAX_ADDRESS_PROOF_EXPIRES_AT {
        return Err(ApiError::Range(field));
    }
    Ok(seconds)
}

const fn network_name(network: AddressNetwork) -> &'static str {
    match network {
        AddressNetwork::Mainnet => "mainnet",
        AddressNetwork::Testnet => "testnet",
        AddressNetwork::Development => "development",
    }
}

pub(crate) fn verification_words(address: &str) -> Result<String, ApiError> {
    let NetworkAddress { address, network } = parse(address)?;
    Ok(address_verification_words(&address, network).join(" "))
}

pub(crate) fn request(address: &str, expires_at: &str) -> Result<String, ApiError> {
    let NetworkAddress { address, network } = parse(address)?;
    if address.lock().auth_profile() != AuthProfile::MlDsa65 {
        return Err(ApiError::Field("address"));
    }
    let expires_at = seconds(expires_at, "expires_at")?;
    let mut challenge = [0; ADDRESS_PROOF_CHALLENGE_BYTES];
    getrandom::getrandom(&mut challenge).map_err(|_| ApiError::Randomness)?;
    serde_json::to_string(&AddressProofRequest::new(
        &address, network, challenge, expires_at,
    ))
    .map_err(|_| ApiError::Response)
}

pub(crate) fn prove(
    root: &WalletRoot,
    path: (&str, &str, &str),
    request: &str,
    now: &str,
) -> Result<String, ApiError> {
    let request: AddressProofRequest = parse_json(request, MAX_DOCUMENT_JSON_BYTES)?;
    let (target, challenge) = request.parts().map_err(|_| ApiError::ProofRequest)?;
    if request.expires_at <= seconds(now, "now")? {
        return Err(ApiError::ProofExpired);
    }
    let (account, branch, index) = path;
    let seed = hd::wallet_seed(root, account, branch, index)?;
    let public_key = seed.public_key();
    if SpendLock::for_mldsa65(public_key.as_bytes()) != target.address.lock() {
        return Err(ApiError::ProofKey);
    }
    let message = address_proof_message(
        target.network,
        &target.address,
        &challenge,
        request.expires_at,
    );
    let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
    getrandom::getrandom(&mut randomness).map_err(|_| ApiError::Randomness)?;
    let signature = seed.sign(&message.0, ADDRESS_PROOF_CONTEXT, randomness);
    randomness.zeroize();
    let signature = signature.map_err(|_| ApiError::Authorization)?;
    serde_json::to_string(&AddressProofDocument::from_proof(&AddressProof {
        network: target.network,
        address: target.address,
        challenge,
        expires_at: request.expires_at,
        public_key: public_key.to_bytes(),
        signature: signature.to_bytes(),
    }))
    .map_err(|_| ApiError::Response)
}

pub(crate) fn verify(proof: &str, request: Option<&str>, now: &str) -> Result<String, ApiError> {
    let now = seconds(now, "now")?;
    serde_json::to_string(&verdict(proof, request, now)).map_err(|_| ApiError::Response)
}

fn verdict(proof: &str, request: Option<&str>, now: u64) -> Verdict {
    let refused = |result, reason: String| Verdict {
        result,
        reason,
        address: None,
        network: None,
        verification_words: None,
        challenge: None,
        expires_at: None,
    };
    let document: AddressProofDocument = match parse_json(proof, MAX_DOCUMENT_JSON_BYTES) {
        Ok(document) => document,
        Err(_) => {
            return refused(
                "malformed",
                "the proof is not an address proof document".into(),
            );
        }
    };
    let parsed = match document.to_proof() {
        Ok(parsed) => parsed,
        Err(error) => return refused("malformed", error.to_string()),
    };
    let (result, reason) = match check(&document, &parsed, request, now) {
        Ok(()) => ("valid", "the proof holds".to_owned()),
        Err(failure) => failure,
    };
    Verdict {
        result,
        reason,
        address: Some(document.address),
        network: Some(network_name(parsed.network)),
        verification_words: Some(
            address_verification_words(&parsed.address, parsed.network).join(" "),
        ),
        challenge: Some(document.challenge),
        expires_at: Some(parsed.expires_at),
    }
}

fn check(
    document: &AddressProofDocument,
    proof: &AddressProof,
    request: Option<&str>,
    now: u64,
) -> Result<(), (&'static str, String)> {
    if let Some(request) = request {
        let request: AddressProofRequest =
            parse_json(request, MAX_DOCUMENT_JSON_BYTES).map_err(|_| {
                (
                    "malformed",
                    "the request is not an address proof request".into(),
                )
            })?;
        request
            .parts()
            .map_err(|error| ("malformed", error.to_string()))?;
        if !document.answers(&request) {
            return Err((
                "wrong-request",
                "the proof answers another request: the address, challenge or expiry differ".into(),
            ));
        }
    }
    verify_address_proof(proof, now).map_err(|error| {
        let result = match error {
            AddressProofError::NotSingleKey => "not-single-key",
            AddressProofError::KeyMismatch => "key-mismatch",
            AddressProofError::Expired => "expired",
            AddressProofError::BadSignature => "bad-signature",
        };
        (result, error.to_string())
    })
}
