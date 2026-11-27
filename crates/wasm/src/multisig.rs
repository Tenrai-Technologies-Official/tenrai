use crate::{
    build::{decode_body, require_binding, validate_value_bounds},
    error::ApiError,
    manifest::{Context, network_name},
    text::{canonical_u32, canonical_u128, lower_hex, parse_json},
};
use serde::{Deserialize, Serialize};
use tenrai_multisig::{MAX_MULTISIG_PACKAGE_BYTES, MultisigPackage as CoreMultisigPackage};
use tenrai_primitives::{
    Address, Hash384, MLDSA65_PUBLIC_KEY_BYTES, ThresholdDescriptor, ThresholdPolicy,
};
use tenrai_wire::{Encoder, IndexedSignature, MLDSA65_SIGNATURE_BYTES, Witness};

const MAX_DESCRIPTOR_JSON_BYTES: usize = 24 * 1024;
const MAX_SIGNATURES_JSON_BYTES: usize = 24 * 1024;
const MAX_PACKAGE_INPUT_AMOUNTS_JSON_BYTES: usize = 8 * 1024;
const MAX_PACKAGE_SIGNATURES_JSON_BYTES: usize = 512 * 1024;
const MAX_PACKAGE_REVIEW_JSON_BYTES: usize = (2 * MAX_MULTISIG_PACKAGE_BYTES) + (64 * 1024);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DescriptorRequest {
    threshold: String,
    members: Vec<String>,
}

#[derive(Serialize)]
struct DescriptorView {
    threshold: String,
    members: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureRequest {
    member_index: String,
    signature: String,
}

#[derive(Serialize)]
struct PackageInputView {
    index: String,
    transaction_id: String,
    output_index: String,
    amount: String,
}

#[derive(Serialize)]
struct PackageOutputView {
    index: String,
    address: String,
    amount: String,
    lock: String,
}

#[derive(Serialize)]
struct PackageDescriptorView {
    threshold: String,
    members: Vec<String>,
    address: String,
}

#[derive(Serialize)]
struct PackageSignatureView {
    input_index: String,
    member_index: String,
}

#[derive(Serialize)]
struct PackageReview {
    template_digest: String,
    transaction_id: String,
    chain_id: String,
    protocol_version: String,
    rules_hash: String,
    valid_from_height: String,
    valid_until_height: String,
    input_count: String,
    inputs: Vec<PackageInputView>,
    outputs: Vec<PackageOutputView>,
    fee: String,
    descriptor: PackageDescriptorView,
    witness_profile: &'static str,
    signatures: Vec<PackageSignatureView>,
    required_signatures: String,
    missing_signatures: String,
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_hex: Option<String>,
}

#[derive(Serialize)]
struct PackageSigningMessages {
    template_digest: String,
    transaction_id: String,
    member_index: String,
    messages: Vec<String>,
}

pub(crate) fn create_descriptor(
    threshold: &str,
    member_public_keys: &str,
) -> Result<String, ApiError> {
    let members: Vec<String> = parse_json(member_public_keys, MAX_DESCRIPTOR_JSON_BYTES)?;
    let descriptor =
        ThresholdDescriptor::new(parse_threshold(threshold)?, decode_members(members)?)
            .map_err(|_| ApiError::Field("multisig.descriptor"))?;
    descriptor_json(&descriptor)
}

pub(crate) fn validate_descriptor(descriptor: &str) -> Result<String, ApiError> {
    let descriptor = parse_canonical_descriptor(descriptor)?;
    descriptor_json(&descriptor)
}

pub(crate) fn address(descriptor: &str, network: &str) -> Result<String, ApiError> {
    let descriptor = parse_canonical_descriptor(descriptor)?;
    Ok(Address::from_threshold_descriptor(&descriptor).to_text(network_name(network)?))
}

pub(crate) fn encode_inline_witness(
    descriptor: &str,
    signatures: &str,
) -> Result<Vec<u8>, ApiError> {
    let descriptor = parse_canonical_descriptor(descriptor)?;
    let signatures: Vec<SignatureRequest> = parse_json(signatures, MAX_SIGNATURES_JSON_BYTES)?;
    let signatures = signatures
        .into_iter()
        .map(|signature| {
            let member_index = u8::try_from(canonical_u32(
                &signature.member_index,
                "multisig.member_index",
            )?)
            .map_err(|_| ApiError::Field("multisig.member_index"))?;
            Ok(IndexedSignature::new(
                member_index,
                lower_hex(&signature.signature, "multisig.signature")?,
            ))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let witness = Witness::threshold_inline(descriptor, signatures);
    witness
        .validate()
        .map_err(|_| ApiError::Field("multisig.signatures"))?;

    let mut encoder = Encoder::default();
    witness.encode(&mut encoder);
    Ok(encoder.finish())
}

/// Creates a canonical partial-signature package from a manifest-bound payment body.
pub(crate) fn create_package(
    descriptor: &str,
    body_wire: &[u8],
    input_amounts: &str,
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    let descriptor = parse_canonical_descriptor(descriptor)?;
    let body = decode_body(body_wire, context)?;
    let input_amounts = parse_input_amounts(input_amounts, body.inputs().len())?;
    CoreMultisigPackage::new(descriptor, body, input_amounts)
        .map_err(|_| ApiError::Multisig)?
        .canonical_bytes()
        .map_err(|_| ApiError::Multisig)
}

/// Decodes, binds, and re-encodes a partial-signature package.
pub(crate) fn decode_package_bytes(
    package_wire: &[u8],
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    decode_package(package_wire, context)?
        .canonical_bytes()
        .map_err(|_| ApiError::Multisig)
}

/// Returns the immutable facts a signer must review before adding a signature.
pub(crate) fn review_package(package_wire: &[u8], context: &Context) -> Result<String, ApiError> {
    package_review(&decode_package(package_wire, context)?, context)
}

/// Returns the per-input messages for one member after binding them to a reviewed template.
pub(crate) fn signing_messages(
    package_wire: &[u8],
    reviewed_template: &str,
    public_key: &[u8],
    context: &Context,
) -> Result<String, ApiError> {
    let package = decode_package(package_wire, context)?;
    require_reviewed_template(&package, reviewed_template)?;
    let public_key = public_key
        .try_into()
        .map_err(|_| ApiError::Field("multisig.public_key"))?;
    let member_index = package
        .member_index(public_key)
        .map_err(|_| ApiError::Multisig)?;
    let messages = package
        .member_signing_messages(public_key)
        .map_err(|_| ApiError::Multisig)?;
    package_json(&PackageSigningMessages {
        template_digest: package.template_digest().to_hex(),
        transaction_id: package.body().transaction_id().to_hex(),
        member_index: member_index.to_string(),
        messages: messages.into_iter().map(Hash384::to_hex).collect(),
    })
}

/// Verifies and adds one member's complete per-input signature set.
pub(crate) fn add_member_signatures(
    package_wire: &[u8],
    reviewed_template: &str,
    public_key: &[u8],
    signatures: &str,
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    let package = decode_package(package_wire, context)?;
    require_reviewed_template(&package, reviewed_template)?;
    let public_key = public_key
        .try_into()
        .map_err(|_| ApiError::Field("multisig.public_key"))?;
    let signatures: Vec<String> = parse_json(signatures, MAX_PACKAGE_SIGNATURES_JSON_BYTES)?;
    let signatures = signatures
        .iter()
        .map(|signature| lower_hex::<MLDSA65_SIGNATURE_BYTES>(signature, "multisig.signature"))
        .collect::<Result<Vec<_>, _>>()?;
    package
        .add_member_signatures(public_key, signatures)
        .map_err(|_| ApiError::Multisig)?
        .canonical_bytes()
        .map_err(|_| ApiError::Multisig)
}

/// Combines two packages only when their immutable transaction templates match exactly.
pub(crate) fn combine_packages(
    left: &[u8],
    right: &[u8],
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    let left = decode_package(left, context)?;
    let right = decode_package(right, context)?;
    CoreMultisigPackage::combine(vec![left, right])
        .map_err(|_| ApiError::Multisig)?
        .canonical_bytes()
        .map_err(|_| ApiError::Multisig)
}

/// Completes a package after signature, manifest, mass, and minimum-fee validation.
pub(crate) fn complete_package(
    package_wire: &[u8],
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    let package = decode_package(package_wire, context)?;
    let transaction = package
        .complete_with_descriptor_resolver(context.limits)
        .map_err(|_| ApiError::Multisig)?;
    let mass = context
        .mass
        .mass(&transaction)
        .map_err(|_| ApiError::Mass)?;
    if mass > context.manifest.max_transaction_mass {
        return Err(ApiError::Mass);
    }
    if package.fee().map_err(|_| ApiError::Multisig)? < context.minimum_fee(mass)? {
        return Err(ApiError::MultisigFee);
    }
    Ok(transaction.canonical_bytes())
}

fn decode_package(package_wire: &[u8], context: &Context) -> Result<CoreMultisigPackage, ApiError> {
    if package_wire.len() > MAX_MULTISIG_PACKAGE_BYTES {
        return Err(ApiError::Multisig);
    }
    let package = CoreMultisigPackage::from_bytes(package_wire, context.limits)
        .map_err(|_| ApiError::Multisig)?;
    require_binding(package.body(), context)?;
    validate_value_bounds(package.body())?;
    if package.canonical_bytes().map_err(|_| ApiError::Multisig)? != package_wire {
        return Err(ApiError::Multisig);
    }
    Ok(package)
}

fn parse_input_amounts(value: &str, expected: usize) -> Result<Vec<u128>, ApiError> {
    let values: Vec<String> = parse_json(value, MAX_PACKAGE_INPUT_AMOUNTS_JSON_BYTES)?;
    if values.len() != expected {
        return Err(ApiError::Field("multisig.input_amounts"));
    }
    values
        .iter()
        .map(|amount| canonical_u128(amount, "multisig.input_amounts"))
        .collect()
}

fn require_reviewed_template(
    package: &CoreMultisigPackage,
    reviewed_template: &str,
) -> Result<(), ApiError> {
    let reviewed = Hash384::from_hex(reviewed_template)
        .map_err(|_| ApiError::Field("multisig.template_digest"))?;
    if reviewed.to_hex() != reviewed_template || reviewed != package.template_digest() {
        return Err(ApiError::Field("multisig.template_digest"));
    }
    Ok(())
}

fn package_review(package: &CoreMultisigPackage, context: &Context) -> Result<String, ApiError> {
    let body = package.body();
    let inputs = body
        .inputs()
        .iter()
        .zip(package.input_amounts())
        .enumerate()
        .map(|(index, (input, amount))| PackageInputView {
            index: index.to_string(),
            transaction_id: input.transaction_id.to_hex(),
            output_index: input.output_index.to_string(),
            amount: amount.to_string(),
        })
        .collect();
    let outputs = body
        .outputs()
        .iter()
        .enumerate()
        .map(|(index, output)| PackageOutputView {
            index: index.to_string(),
            address: Address::new(output.lock).to_text(context.network),
            amount: output.amount.to_string(),
            lock: hex::encode(output.lock.as_bytes()),
        })
        .collect();
    let descriptor = package.descriptor();
    package_json(&PackageReview {
        template_digest: package.template_digest().to_hex(),
        transaction_id: body.transaction_id().to_hex(),
        chain_id: body.chain_id().to_hex(),
        protocol_version: body.protocol_version().to_string(),
        rules_hash: body.rules_hash().to_hex(),
        valid_from_height: body.valid_from_height().to_string(),
        valid_until_height: body.valid_until_height().to_string(),
        input_count: package.input_count().to_string(),
        inputs,
        outputs,
        fee: package.fee().map_err(|_| ApiError::Multisig)?.to_string(),
        descriptor: PackageDescriptorView {
            threshold: descriptor.policy().threshold().to_string(),
            members: descriptor.members().iter().map(hex::encode).collect(),
            address: Address::from_threshold_descriptor(descriptor).to_text(context.network),
        },
        witness_profile: package.witness_profile().name(),
        signatures: package
            .signature_indices()
            .map(|(input_index, member_index)| PackageSignatureView {
                input_index: input_index.to_string(),
                member_index: member_index.to_string(),
            })
            .collect(),
        required_signatures: package.required_signature_count().to_string(),
        missing_signatures: package.missing_signature_count().to_string(),
        complete: package.is_complete(),
        payload_hex: (!body.payload().is_empty()).then(|| hex::encode(body.payload().as_bytes())),
    })
}

fn package_json<T: Serialize>(value: &T) -> Result<String, ApiError> {
    let json = serde_json::to_string(value).map_err(|_| ApiError::Response)?;
    if json.len() > MAX_PACKAGE_REVIEW_JSON_BYTES {
        return Err(ApiError::Response);
    }
    Ok(json)
}

fn parse_canonical_descriptor(value: &str) -> Result<ThresholdDescriptor, ApiError> {
    let request: DescriptorRequest = parse_json(value, MAX_DESCRIPTOR_JSON_BYTES)?;
    let threshold = parse_threshold(&request.threshold)?;
    let members = decode_members(request.members)?;
    let policy = ThresholdPolicy::from_parts(threshold, members.len())
        .ok_or(ApiError::Field("multisig.descriptor"))?;
    ThresholdDescriptor::from_canonical_members(policy, members)
        .map_err(|_| ApiError::Field("multisig.descriptor"))
}

fn parse_threshold(value: &str) -> Result<u8, ApiError> {
    u8::try_from(canonical_u32(value, "multisig.threshold")?)
        .map_err(|_| ApiError::Field("multisig.threshold"))
}

fn decode_members(members: Vec<String>) -> Result<Vec<[u8; MLDSA65_PUBLIC_KEY_BYTES]>, ApiError> {
    if members.len() > ThresholdPolicy::ThreeOfFive.member_count() {
        return Err(ApiError::Field("multisig.members"));
    }
    members
        .into_iter()
        .map(|member| lower_hex(&member, "multisig.member"))
        .collect()
}

fn descriptor_json(descriptor: &ThresholdDescriptor) -> Result<String, ApiError> {
    serde_json::to_string(&DescriptorView {
        threshold: descriptor.policy().threshold().to_string(),
        members: descriptor.members().iter().map(hex::encode).collect(),
    })
    .map_err(|_| ApiError::Response)
}
