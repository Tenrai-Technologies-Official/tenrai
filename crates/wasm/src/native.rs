//! Native conditions share the node's parser and authorization rules.
use crate::{
    authorize,
    build::{OutputRequest, decode_body, output_from_request},
    error::ApiError,
    manifest::{Context, network_name},
    text::{canonical_u32, canonical_u64, lock_for, lower_hex, parse_json},
};
use serde::{Deserialize, Serialize};
use tenrai_primitives::{
    Address, AddressNetwork, MAX_NATIVE_LOCK_DESCRIPTOR_BYTES, MAX_NATIVE_PREIMAGE_BYTES,
    MLDSA65_PUBLIC_KEY_BYTES, NativeBranch, NativeLock, native_hash,
};
use tenrai_wire::{Encoder, MLDSA65_SIGNATURE_BYTES, TransactionType, WireTransaction, Witness};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Timelock {
        owner_address: String,
        unlock_height: String,
    },
    Hashlock {
        owner_address: String,
        hash_hex: String,
    },
    Htlc {
        claim_address: String,
        refund_address: String,
        hash_hex: String,
        refund_height: String,
    },
}

#[derive(Serialize)]
struct View {
    r#type: &'static str,
    descriptor_hex: String,
    lock_hex: String,
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    claim_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refund_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unlock_height: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refund_height: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputCondition {
    descriptor_hex: String,
    branch: String,
    preimage_hex: String,
}

fn bytes(text: &str, maximum: usize, field: &'static str) -> Result<Vec<u8>, ApiError> {
    if text.len() > maximum * 2
        || !text.len().is_multiple_of(2)
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::Field(field));
    }
    hex::decode(text).map_err(|_| ApiError::Field(field))
}

fn descriptor(text: &str) -> Result<NativeLock, ApiError> {
    NativeLock::from_bytes(&bytes(
        text,
        MAX_NATIVE_LOCK_DESCRIPTOR_BYTES,
        "descriptor_hex",
    )?)
    .map_err(|_| ApiError::Field("descriptor_hex"))
}

fn branch(text: &str) -> Result<NativeBranch, ApiError> {
    match text {
        "claim" => Ok(NativeBranch::Claim),
        "refund" => Ok(NativeBranch::Refund),
        _ => Err(ApiError::Field("branch")),
    }
}

fn view(lock: &NativeLock, network: AddressNetwork) -> Result<String, ApiError> {
    let address = |owner| Address::new(owner).to_text(network);
    let mut result = View {
        r#type: "",
        descriptor_hex: hex::encode(lock.canonical_bytes()),
        lock_hex: hex::encode(lock.lock().as_bytes()),
        address: address(lock.lock()),
        owner_address: None,
        claim_address: None,
        refund_address: None,
        hash_hex: None,
        unlock_height: None,
        refund_height: None,
    };
    match lock {
        NativeLock::Timelock {
            owner,
            not_before_height,
        } => {
            result.r#type = "timelock";
            result.owner_address = Some(address(*owner));
            result.unlock_height = Some(not_before_height.to_string());
        }
        NativeLock::Hashlock { owner, hash } => {
            result.r#type = "hashlock";
            result.owner_address = Some(address(*owner));
            result.hash_hex = Some(hex::encode(hash));
        }
        NativeLock::Htlc {
            claim,
            refund,
            hash,
            refund_height,
        } => {
            result.r#type = "htlc";
            result.claim_address = Some(address(*claim));
            result.refund_address = Some(address(*refund));
            result.hash_hex = Some(hex::encode(hash));
            result.refund_height = Some(refund_height.to_string());
        }
    }
    serde_json::to_string(&result).map_err(|_| ApiError::Response)
}

pub(crate) fn create(request: &str, network: &str) -> Result<String, ApiError> {
    let network = network_name(network)?;
    let request: Request = parse_json(request, 4096)?;
    let lock = match request {
        Request::Timelock {
            owner_address,
            unlock_height,
        } => NativeLock::Timelock {
            owner: lock_for(&owner_address, network, "owner_address")?,
            not_before_height: canonical_u64(&unlock_height, "unlock_height")?,
        },
        Request::Hashlock {
            owner_address,
            hash_hex,
        } => NativeLock::Hashlock {
            owner: lock_for(&owner_address, network, "owner_address")?,
            hash: lower_hex(&hash_hex, "hash_hex")?,
        },
        Request::Htlc {
            claim_address,
            refund_address,
            hash_hex,
            refund_height,
        } => NativeLock::Htlc {
            claim: lock_for(&claim_address, network, "claim_address")?,
            refund: lock_for(&refund_address, network, "refund_address")?,
            hash: lower_hex(&hash_hex, "hash_hex")?,
            refund_height: canonical_u64(&refund_height, "refund_height")?,
        },
    };
    lock.validate()
        .map_err(|_| ApiError::Field("native_lock"))?;
    view(&lock, network)
}

pub(crate) fn inspect(text: &str, network: &str) -> Result<String, ApiError> {
    view(&descriptor(text)?, network_name(network)?)
}

pub(crate) fn address(text: &str, network: &str) -> Result<String, ApiError> {
    Ok(Address::new(descriptor(text)?.lock()).to_text(network_name(network)?))
}

pub(crate) fn hash(preimage: &[u8]) -> Result<String, ApiError> {
    if preimage.is_empty() || preimage.len() > MAX_NATIVE_PREIMAGE_BYTES {
        return Err(ApiError::Field("preimage"));
    }
    Ok(hex::encode(native_hash(preimage)))
}

pub(crate) fn encode_witness(
    text: &str,
    branch_text: &str,
    preimage_hex: &str,
    public_key: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, ApiError> {
    let witness = Witness::native(
        descriptor(text)?,
        branch(branch_text)?,
        bytes(preimage_hex, MAX_NATIVE_PREIMAGE_BYTES, "preimage_hex")?,
        public_key
            .try_into()
            .map_err(|_| ApiError::Field("public_key"))?,
        signature
            .try_into()
            .map_err(|_| ApiError::Field("signature"))?,
    )
    .map_err(|_| ApiError::Witness)?;
    let mut encoder = Encoder::default();
    witness.encode(&mut encoder);
    Ok(encoder.finish())
}

pub(crate) fn signing_message(
    body_wire: &[u8],
    input_index: &str,
    previous_output: &str,
    text: &str,
    branch_text: &str,
    preimage_hex: &str,
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    let body = decode_body(body_wire, context)?;
    let lock = descriptor(text)?;
    let request: OutputRequest = parse_json(previous_output, 4096)?;
    let previous = output_from_request(&request, context.network)?;
    if previous.lock != lock.lock() {
        return Err(ApiError::Authorization);
    }
    lock.authorization_lock(
        branch(branch_text)?,
        &bytes(preimage_hex, MAX_NATIVE_PREIMAGE_BYTES, "preimage_hex")?,
        body.valid_from_height(),
        body.valid_until_height(),
    )
    .map_err(|_| ApiError::Authorization)?;
    body.spend_message(
        canonical_u32(input_index, "input_index")?,
        previous.amount,
        previous.lock,
    )
    .map(|message| message.as_bytes().to_vec())
    .map_err(|_| ApiError::InputIndex)
}

/// Quotes the exact witness sizes, including each revealed descriptor and secret.
pub(crate) fn quote(body_wire: &[u8], inputs: &str, context: &Context) -> Result<String, ApiError> {
    let body = decode_body(body_wire, context)?;
    if body.transaction_type() != TransactionType::Payment {
        return Err(ApiError::Operation);
    }
    let inputs: Vec<InputCondition> = parse_json(inputs, 8192)?;
    if inputs.len() != body.inputs().len() {
        return Err(ApiError::Witness);
    }
    let witnesses = inputs
        .iter()
        .map(|input| {
            Witness::native(
                descriptor(&input.descriptor_hex)?,
                branch(&input.branch)?,
                bytes(
                    &input.preimage_hex,
                    MAX_NATIVE_PREIMAGE_BYTES,
                    "preimage_hex",
                )?,
                [0; MLDSA65_PUBLIC_KEY_BYTES],
                [0; MLDSA65_SIGNATURE_BYTES],
            )
            .map_err(|_| ApiError::Witness)
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let transaction =
        WireTransaction::new(body, witnesses, context.limits).map_err(|_| ApiError::Body)?;
    authorize::quote_transaction(&transaction, context)
}
