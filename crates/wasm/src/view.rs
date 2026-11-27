use crate::{
    authorize::{decode_transaction, require_mass},
    build::decode_body,
    error::ApiError,
    manifest::Context,
};
use serde::Serialize;
use tenrai_client_api::{OperationView, TransactionKind};
use tenrai_primitives::{Address, AddressNetwork};
use tenrai_wire::{TransactionBody, Witness};

const MAX_RESPONSE_JSON_BYTES: usize = 256 * 1024;

#[derive(Serialize)]
struct InputView {
    transaction_id: String,
    output_index: String,
}

#[derive(Serialize)]
struct OutputView {
    index: String,
    address: String,
    amount: String,
    lock: String,
}

#[derive(Serialize)]
struct BodyView {
    transaction_id: String,
    kind: TransactionKind,
    protocol_version: String,
    chain_id: String,
    rules_hash: String,
    valid_from_height: String,
    valid_until_height: String,
    inputs: Vec<InputView>,
    outputs: Vec<OutputView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<OperationView>,
}

#[derive(Default, Serialize)]
struct WitnessView {
    profile: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    threshold: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    members: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    member_locks: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_indices: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    descriptor_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preimage_hex: Option<String>,
}

#[derive(Serialize)]
struct TransactionView {
    body: BodyView,
    witnesses: Vec<WitnessView>,
    transaction_id: String,
    witness_id: String,
    mass: String,
    minimum_fee: String,
    wire_bytes: String,
}

pub(crate) fn inspect_body(body_wire: &[u8], context: &Context) -> Result<String, ApiError> {
    let body = decode_body(body_wire, context)?;
    json(&body_view(&body, context.network))
}

pub(crate) fn transaction_id(body_wire: &[u8], context: &Context) -> Result<String, ApiError> {
    Ok(decode_body(body_wire, context)?.transaction_id().to_hex())
}

pub(crate) fn inspect_transaction(wire: &[u8], context: &Context) -> Result<String, ApiError> {
    let transaction = decode_transaction(wire, context)?;
    let mass = require_mass(&transaction, context)?;
    json(&TransactionView {
        body: body_view(transaction.body(), context.network),
        witnesses: transaction.witnesses().iter().map(witness_view).collect(),
        transaction_id: transaction.transaction_id().to_hex(),
        witness_id: transaction.witness_id().to_hex(),
        mass: mass.to_string(),
        minimum_fee: context.minimum_fee(mass)?.to_string(),
        wire_bytes: transaction.canonical_bytes().len().to_string(),
    })
}

fn witness_view(witness: &Witness) -> WitnessView {
    match witness {
        Witness::Direct { .. } => match witness.inline_public_key() {
            Some(public_key) => WitnessView {
                profile: "ml-dsa-65-inline",
                public_key: Some(hex::encode(public_key)),
                threshold: None,
                members: None,
                member_locks: None,
                signature_indices: None,
                ..WitnessView::default()
            },
            None => WitnessView {
                profile: "ml-dsa-65-referenced",
                public_key: None,
                threshold: None,
                members: None,
                member_locks: None,
                signature_indices: None,
                ..WitnessView::default()
            },
        },
        Witness::ThresholdInline {
            descriptor,
            signatures,
        } => WitnessView {
            profile: "threshold-ml-dsa-65-inline",
            public_key: None,
            threshold: Some(descriptor.policy().threshold().to_string()),
            members: Some(descriptor.members().iter().map(hex::encode).collect()),
            member_locks: None,
            signature_indices: Some(
                signatures
                    .iter()
                    .map(|signature| signature.member_index().to_string())
                    .collect(),
            ),
            ..WitnessView::default()
        },
        Witness::ThresholdReferenced {
            policy,
            member_locks,
            signatures,
        } => WitnessView {
            profile: "threshold-ml-dsa-65-referenced",
            public_key: None,
            threshold: Some(policy.threshold().to_string()),
            members: None,
            member_locks: Some(
                member_locks
                    .iter()
                    .map(|lock| hex::encode(lock.as_bytes()))
                    .collect(),
            ),
            signature_indices: Some(
                signatures
                    .iter()
                    .map(|signature| signature.member_index().to_string())
                    .collect(),
            ),
            ..WitnessView::default()
        },
        Witness::Native {
            descriptor,
            branch,
            preimage,
            public_key,
            ..
        } => WitnessView {
            profile: "native-lock-v1",
            public_key: Some(hex::encode(public_key.as_ref())),
            descriptor_hex: Some(hex::encode(descriptor.canonical_bytes())),
            branch: Some(match branch {
                tenrai_primitives::NativeBranch::Claim => "claim",
                tenrai_primitives::NativeBranch::Refund => "refund",
            }),
            preimage_hex: Some(hex::encode(preimage)),
            ..WitnessView::default()
        },
    }
}

fn body_view(body: &TransactionBody, network: AddressNetwork) -> BodyView {
    BodyView {
        transaction_id: body.transaction_id().to_hex(),
        kind: TransactionKind::from(body.transaction_type()),
        protocol_version: body.protocol_version().to_string(),
        chain_id: body.chain_id().to_hex(),
        rules_hash: body.rules_hash().to_hex(),
        valid_from_height: body.valid_from_height().to_string(),
        valid_until_height: body.valid_until_height().to_string(),
        inputs: body
            .inputs()
            .iter()
            .map(|input| InputView {
                transaction_id: input.transaction_id.to_hex(),
                output_index: input.output_index.to_string(),
            })
            .collect(),
        outputs: body
            .outputs()
            .iter()
            .enumerate()
            .map(|(index, output)| OutputView {
                index: index.to_string(),
                address: Address::new(output.lock).to_text(network),
                amount: output.amount.to_string(),
                lock: hex::encode(output.lock.as_bytes()),
            })
            .collect(),
        payload_hex: (!body.payload().is_empty()).then(|| hex::encode(body.payload().as_bytes())),
        operation: body
            .operation()
            .map(|operation| OperationView::from_operation(operation, network)),
    }
}

fn json<T: Serialize>(value: &T) -> Result<String, ApiError> {
    let output = serde_json::to_string(value).map_err(|_| ApiError::Response)?;
    if output.len() > MAX_RESPONSE_JSON_BYTES {
        return Err(ApiError::Response);
    }
    Ok(output)
}
