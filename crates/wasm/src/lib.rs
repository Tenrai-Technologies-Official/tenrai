#![forbid(unsafe_code)]

mod address_proof;
mod authorize;
mod build;
mod error;
mod hd;
mod manifest;
mod messenger;
mod multisig;
mod native;
mod private_scan;
mod private_send;
mod recipients;
mod store_record;
mod text;
mod utxo_proof;
mod vault;
mod view;

use wasm_bindgen::prelude::*;

use crate::{error::ApiError, manifest::Context};

mod public_coin_cache;
mod wallet_file;
mod wallet_finality;
mod wallet_finality_bindings;
pub use public_coin_cache::JsPublicCoinCache;
pub use wallet_file::*;

pub const API_VERSION: u16 = 1;
pub const PROTOCOL_PROFILE: &str = "tenrai-wire-v1";

#[wasm_bindgen(js_name = apiVersion)]
pub fn api_version() -> u16 {
    API_VERSION
}

#[wasm_bindgen(js_name = protocolProfile)]
pub fn protocol_profile() -> String {
    PROTOCOL_PROFILE.into()
}

/// Returns the manifest re-encoded after every consensus bound in it was checked.
#[wasm_bindgen(js_name = validateManifest)]
pub fn validate_manifest(manifest: &str) -> Result<String, JsError> {
    let context = context(manifest)?;
    serde_json::to_string(&context.manifest).map_err(|_| js_error(ApiError::Response))
}

#[wasm_bindgen(js_name = encodeTransactionBody)]
pub fn encode_transaction_body(request: &str, manifest: &str) -> Result<Vec<u8>, JsError> {
    build::encode_body(request, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = inspectTransactionBody)]
pub fn inspect_transaction_body(body: &[u8], manifest: &str) -> Result<String, JsError> {
    view::inspect_body(body, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = transactionId)]
pub fn transaction_id(body: &[u8], manifest: &str) -> Result<String, JsError> {
    view::transaction_id(body, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = quoteTransaction)]
pub fn quote_transaction(body: &[u8], manifest: &str) -> Result<String, JsError> {
    authorize::quote(body, &context(manifest)?).map_err(js_error)
}

/// Quotes a body with one profile for each canonical input.
#[wasm_bindgen(js_name = quoteTransactionWithInputProfiles)]
pub fn quote_transaction_with_input_profiles(
    body: &[u8],
    input_profiles: &str,
    manifest: &str,
) -> Result<String, JsError> {
    authorize::quote_with_input_profiles(body, input_profiles, &context(manifest)?)
        .map_err(js_error)
}

#[wasm_bindgen(js_name = spendMessage)]
pub fn spend_message(
    body: &[u8],
    input_index: &str,
    previous_output: &str,
    manifest: &str,
) -> Result<Vec<u8>, JsError> {
    authorize::spend_message(body, input_index, previous_output, &context(manifest)?)
        .map_err(js_error)
}

#[wasm_bindgen(js_name = operationMessage)]
pub fn operation_message(body: &[u8], manifest: &str) -> Result<Vec<u8>, JsError> {
    authorize::operation_message(body, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = possessionMessage)]
pub fn possession_message(body: &[u8], manifest: &str) -> Result<Vec<u8>, JsError> {
    authorize::possession_message(body, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = encodeWitness)]
pub fn encode_witness(public_key: &[u8], signature: &[u8]) -> Result<Vec<u8>, JsError> {
    authorize::encode_witness(public_key, signature).map_err(js_error)
}

#[wasm_bindgen(js_name = createNativeLock)]
pub fn create_native_lock(request: &str, network: &str) -> Result<String, JsError> {
    native::create(request, network).map_err(js_error)
}

#[wasm_bindgen(js_name = inspectNativeLock)]
pub fn inspect_native_lock(descriptor_hex: &str, network: &str) -> Result<String, JsError> {
    native::inspect(descriptor_hex, network).map_err(js_error)
}

#[wasm_bindgen(js_name = nativeLockAddress)]
pub fn native_lock_address(descriptor_hex: &str, network: &str) -> Result<String, JsError> {
    native::address(descriptor_hex, network).map_err(js_error)
}

#[wasm_bindgen(js_name = nativeHash)]
pub fn native_hash(preimage: &[u8]) -> Result<String, JsError> {
    native::hash(preimage).map_err(js_error)
}

#[wasm_bindgen(js_name = encodeNativeWitness)]
pub fn encode_native_witness(
    descriptor_hex: &str,
    branch: &str,
    preimage_hex: &str,
    public_key: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, JsError> {
    native::encode_witness(descriptor_hex, branch, preimage_hex, public_key, signature)
        .map_err(js_error)
}

#[wasm_bindgen(js_name = nativeLockSigningMessage)]
pub fn native_lock_signing_message(
    body: &[u8],
    input_index: &str,
    previous_output: &str,
    descriptor_hex: &str,
    branch: &str,
    preimage_hex: &str,
    manifest: &str,
) -> Result<Vec<u8>, JsError> {
    native::signing_message(
        body,
        input_index,
        previous_output,
        descriptor_hex,
        branch,
        preimage_hex,
        &context(manifest)?,
    )
    .map_err(js_error)
}

#[wasm_bindgen(js_name = quoteNativeTransaction)]
pub fn quote_native_transaction(
    body: &[u8],
    conditions: &str,
    manifest: &str,
) -> Result<String, JsError> {
    native::quote(body, conditions, &context(manifest)?).map_err(js_error)
}

/// Encodes an inline or finalized-key-reference input witness.
#[wasm_bindgen(js_name = encodeWitnessWithProfile)]
pub fn encode_witness_with_profile(
    profile: &str,
    public_key: Option<Vec<u8>>,
    signature: &[u8],
) -> Result<Vec<u8>, JsError> {
    authorize::encode_witness_with_profile(profile, public_key.as_deref(), signature)
        .map_err(js_error)
}

#[wasm_bindgen(js_name = createMultisigDescriptor)]
pub fn create_multisig_descriptor(
    threshold: &str,
    member_public_keys: &str,
) -> Result<String, JsError> {
    multisig::create_descriptor(threshold, member_public_keys).map_err(js_error)
}

#[wasm_bindgen(js_name = validateMultisigDescriptor)]
pub fn validate_multisig_descriptor(descriptor: &str) -> Result<String, JsError> {
    multisig::validate_descriptor(descriptor).map_err(js_error)
}

#[wasm_bindgen(js_name = multisigAddress)]
pub fn multisig_address(descriptor: &str, network: &str) -> Result<String, JsError> {
    multisig::address(descriptor, network).map_err(js_error)
}

#[wasm_bindgen(js_name = encodeMultisigInlineWitness)]
pub fn encode_multisig_inline_witness(
    descriptor: &str,
    signatures: &str,
) -> Result<Vec<u8>, JsError> {
    multisig::encode_inline_witness(descriptor, signatures).map_err(js_error)
}

/// Creates an inline-witness package for a transparent threshold payment.
#[wasm_bindgen(js_name = createMultisigPackage)]
pub fn create_multisig_package(
    descriptor: &str,
    body: &[u8],
    input_amounts: &str,
    manifest: &str,
) -> Result<Vec<u8>, JsError> {
    multisig::create_package(descriptor, body, input_amounts, &context(manifest)?).map_err(js_error)
}

/// Validates a package and returns its canonical byte representation.
#[wasm_bindgen(js_name = decodeMultisigPackage)]
pub fn decode_multisig_package(package: &[u8], manifest: &str) -> Result<Vec<u8>, JsError> {
    multisig::decode_package_bytes(package, &context(manifest)?).map_err(js_error)
}

/// Returns the immutable transaction facts that a threshold member must review.
#[wasm_bindgen(js_name = reviewMultisigPackage)]
pub fn review_multisig_package(package: &[u8], manifest: &str) -> Result<String, JsError> {
    multisig::review_package(package, &context(manifest)?).map_err(js_error)
}

/// Returns one member's spend messages after binding them to a reviewed template digest.
#[wasm_bindgen(js_name = multisigPackageSigningMessages)]
pub fn multisig_package_signing_messages(
    package: &[u8],
    reviewed_template: &str,
    public_key: &[u8],
    manifest: &str,
) -> Result<String, JsError> {
    multisig::signing_messages(package, reviewed_template, public_key, &context(manifest)?)
        .map_err(js_error)
}

/// Adds a complete, verified signature set from one threshold member.
#[wasm_bindgen(js_name = addMultisigPackageSignatures)]
pub fn add_multisig_package_signatures(
    package: &[u8],
    reviewed_template: &str,
    public_key: &[u8],
    signatures: &str,
    manifest: &str,
) -> Result<Vec<u8>, JsError> {
    multisig::add_member_signatures(
        package,
        reviewed_template,
        public_key,
        signatures,
        &context(manifest)?,
    )
    .map_err(js_error)
}

/// Combines two packages when they share the same immutable transaction template.
#[wasm_bindgen(js_name = combineMultisigPackages)]
pub fn combine_multisig_packages(
    left: &[u8],
    right: &[u8],
    manifest: &str,
) -> Result<Vec<u8>, JsError> {
    multisig::combine_packages(left, right, &context(manifest)?).map_err(js_error)
}

/// Returns the fully authorized wire transaction after manifest and fee checks.
///
/// Referenced threshold packages are verified with the descriptor's public keys locally. This
/// does not prove that those keys are finalized in the chain registry.
#[wasm_bindgen(js_name = completeMultisigPackage)]
pub fn complete_multisig_package(package: &[u8], manifest: &str) -> Result<Vec<u8>, JsError> {
    multisig::complete_package(package, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = assembleTransaction)]
pub fn assemble_transaction(
    body: &[u8],
    witnesses: &[u8],
    manifest: &str,
) -> Result<Vec<u8>, JsError> {
    authorize::assemble(body, witnesses, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = quoteTransactionWithWitnesses)]
pub fn quote_transaction_with_witnesses(
    body: &[u8],
    witnesses: &[u8],
    manifest: &str,
) -> Result<String, JsError> {
    authorize::quote_with_witnesses(body, witnesses, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = inspectTransaction)]
pub fn inspect_transaction(wire: &[u8], manifest: &str) -> Result<String, JsError> {
    view::inspect_transaction(wire, &context(manifest)?).map_err(js_error)
}

#[wasm_bindgen(js_name = verifyTransaction)]
pub fn verify_transaction(
    wire: &[u8],
    previous_outputs: &str,
    owner_address: Option<String>,
    manifest: &str,
) -> Result<(), JsError> {
    authorize::verify(
        wire,
        previous_outputs,
        owner_address.as_deref(),
        &context(manifest)?,
    )
    .map_err(js_error)
}

/// Verifies referenced input witnesses against the supplied finalized keys.
#[wasm_bindgen(js_name = verifyTransactionWithReferencedKeys)]
pub fn verify_transaction_with_referenced_keys(
    wire: &[u8],
    previous_outputs: &str,
    owner_address: Option<String>,
    referenced_public_keys: &str,
    manifest: &str,
) -> Result<(), JsError> {
    authorize::verify_with_referenced_keys(
        wire,
        previous_outputs,
        owner_address.as_deref(),
        referenced_public_keys,
        &context(manifest)?,
    )
    .map_err(js_error)
}

/// Verifies live UTXO membership at a finalized anchor the caller must authenticate.
#[wasm_bindgen(js_name = verifyFinalizedUtxoProof)]
pub fn verify_finalized_utxo_proof(request: &str, response: &str) -> Result<(), JsError> {
    utxo_proof::verify(request, response).map_err(js_error)
}

/// Verifies a bounded presence/absence response against the caller-authenticated cut.
#[wasm_bindgen(js_name = verifyFinalizedUtxoPresence)]
pub fn verify_finalized_utxo_presence(request: &str, response: &str) -> Result<(), JsError> {
    utxo_proof::verify_presence(request, response).map_err(js_error)
}

/// Checks exact planned input facts at a cut the caller authenticated independently.
/// Canonical selected records under a head the caller must independently authenticate.
#[wasm_bindgen(js_name = readFinalizedUtxoSelection)]
pub fn read_finalized_utxo_selection(
    request: &str,
    response: &str,
    expected: &str,
) -> Result<String, JsError> {
    utxo_proof::read_selection(request, response, expected).map_err(js_error)
}

#[wasm_bindgen(js_name = verifyFinalizedUtxoSelection)]
pub fn verify_finalized_utxo_selection(
    request: &str,
    response: &str,
    expected: &str,
) -> Result<(), JsError> {
    utxo_proof::verify_selection(request, response, expected).map_err(js_error)
}

/// Return the compiled mainnet genesis anchor for verifying a finality path.
#[wasm_bindgen(js_name = compiledMainnetGenesisFinalityBundle)]
pub fn compiled_mainnet_genesis_finality_bundle() -> Result<Vec<u8>, JsError> {
    tenrai_traidag::compiled_mainnet_trusted_genesis_finality_bundle()
        .map(|bundle| bundle.encode().to_vec())
        .map_err(|_| JsError::new("the compiled mainnet genesis trust root is unavailable"))
}

/// Accepts only an exact copy of this build's compiled height-zero trust root.
///
/// It does not parse a peer-provided genesis into a new trust anchor. A later remote-finality API
/// must still verify its certified path.
#[wasm_bindgen(js_name = parseCompiledMainnetGenesisFinalityBundle)]
pub fn parse_compiled_mainnet_genesis_finality_bundle(bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    tenrai_traidag::TrustedGenesisFinalityBundle::parse_compiled(bytes)
        .map(|bundle| bundle.encode().to_vec())
        .map_err(|_| JsError::new("the genesis trust root does not match this build"))
}

/// The six public verification words of an address on any network, separated by single spaces.
#[wasm_bindgen(js_name = addressVerificationWords)]
pub fn address_verification_words(address: &str) -> Result<String, JsError> {
    address_proof::verification_words(address).map_err(js_error)
}

/// A proof request with a fresh random challenge for `address`, as JSON.
#[wasm_bindgen(js_name = addressProofRequest)]
pub fn address_proof_request(address: &str, expires_at: &str) -> Result<String, JsError> {
    address_proof::request(address, expires_at).map_err(js_error)
}

/// Checks an address proof and, given its request, that it answers that request; returns a
/// verdict whose `result` is `valid`, `malformed`, `wrong-request`, `not-single-key`,
/// `key-mismatch`, `expired` or `bad-signature`.
#[wasm_bindgen(js_name = verifyAddressProof)]
pub fn verify_address_proof(
    proof: &str,
    request: Option<String>,
    now: &str,
) -> Result<String, JsError> {
    address_proof::verify(proof, request.as_deref(), now).map_err(js_error)
}

#[wasm_bindgen(js_name = addressFromPublicKey)]
pub fn address_from_public_key(public_key: &[u8], network: &str) -> Result<String, JsError> {
    text::address_from_public_key(public_key, network).map_err(js_error)
}

/// Returns the network's unspendable burn address. Payments to it leave circulation.
#[wasm_bindgen(js_name = burnAddress)]
pub fn burn_address(network: &str) -> Result<String, JsError> {
    text::burn_address(network).map_err(js_error)
}

#[wasm_bindgen(js_name = parseAddress)]
pub fn parse_address(address: &str, network: &str) -> Result<String, JsError> {
    text::parse_address(address, network).map_err(js_error)
}

#[wasm_bindgen(js_name = parsePaymentUri)]
pub fn parse_payment_uri(uri: &str, network: &str) -> Result<String, JsError> {
    text::parse_payment_uri(uri, network).map_err(js_error)
}

/// One payload per recipient output in one transaction payload, `protocol/recipient-payloads-v1.md`;
/// `entries` is JSON `[{"output": 0, "payload_hex": "…"}]` with rising outputs, the result hex.
#[wasm_bindgen(js_name = encodeRecipientPayloads)]
pub fn encode_recipient_payloads(entries: &str) -> Result<String, JsError> {
    recipients::encode(entries).map_err(js_error)
}

/// The entries of a payload in the recipient layout as JSON, or `undefined` for an ordinary payload.
#[wasm_bindgen(js_name = decodeRecipientPayloads)]
pub fn decode_recipient_payloads(payload_hex: &str) -> Result<Option<String>, JsError> {
    recipients::decode(payload_hex).map_err(js_error)
}

#[wasm_bindgen(js_name = parseAmount)]
pub fn parse_amount(amount: &str) -> Result<String, JsError> {
    text::parse_amount(amount).map_err(js_error)
}

#[wasm_bindgen(js_name = formatAmount)]
pub fn format_amount(atoms: &str) -> Result<String, JsError> {
    text::format_amount(atoms).map_err(js_error)
}

#[wasm_bindgen(js_name = mnemonicFromEntropy)]
pub fn mnemonic_from_entropy(entropy: &[u8]) -> Result<String, JsError> {
    hd::mnemonic_from_entropy(entropy).map_err(js_error)
}

#[wasm_bindgen(js_name = mnemonicWordList)]
pub fn mnemonic_word_list() -> String {
    hd::mnemonic_word_list()
}

#[wasm_bindgen(js_name = mnemonicEntropy)]
pub fn mnemonic_entropy(phrase: &str) -> Result<Vec<u8>, JsError> {
    hd::mnemonic_entropy(phrase).map_err(js_error)
}

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
