use crate::{service_identity_for_public_key, verify_service_response};
use tenrai_auth::{
    MlDsa65KeygenSeed,
    api_envelope::{ResponseEnvelope, ResponseSigner, body_digest},
};
use tenrai_primitives::Hash384;

#[test]
fn an_answer_signed_like_a_node_verifies_through_the_browser_binding() {
    let signer = ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([6; 32]));
    let chain = Hash384([0x11; 48]);
    let nonce = [9; 32];
    let target = "/v1/address/history?limit=5&cursor=ab";
    let signature = signer
        .sign(&ResponseEnvelope {
            chain_id: chain,
            method: "GET",
            target,
            request_digest: body_digest(b""),
            status: 200,
            response_digest: body_digest(b"{\"events\":[]}"),
            identity: *signer.identity(),
            nonce,
            tip_height: 77,
        })
        .unwrap();
    assert_eq!(
        service_identity_for_public_key(signer.public_key()).ok(),
        Some(signer.identity().to_vec())
    );
    assert!(
        verify_service_response(
            signer.public_key(),
            &chain.to_hex(),
            "GET",
            target,
            b"",
            200,
            b"{\"events\":[]}",
            signer.identity(),
            &nonce,
            "77",
            &signature,
        )
        .is_ok()
    );
}
