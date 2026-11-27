use crate::{
    build::{
        OutputRequest, decode_body, output_from_request, require_binding, validate_value_bounds,
    },
    error::ApiError,
    manifest::Context,
    text::{canonical_u32, lock_for, lower_hex, parse_json},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, SpendLock};
use tenrai_wire::{
    AnchorInput, Decoder, Encoder, MLDSA65_SIGNATURE_BYTES, Mldsa65KeyResolver, NativeOperation,
    OperationAuthorityTarget, TransactionBody, TransactionType, WireTransaction, Witness,
    verify_input_authorizations, verify_input_authorizations_with_resolver,
    verify_operation_authorizations,
};

const MAX_PREVIOUS_OUTPUT_JSON_BYTES: usize = 4 * 1024;
const MAX_PREVIOUS_OUTPUTS_JSON_BYTES: usize = 512 * 1024;
const MAX_INPUT_PROFILES_JSON_BYTES: usize = 4 * 1024;
const MAX_REFERENCED_KEYS_JSON_BYTES: usize = 128 * 1024;

#[derive(Serialize)]
struct Quote {
    mass: String,
    minimum_fee: String,
    wire_bytes: String,
    witnesses: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum InputWitnessProfile {
    Inline,
    Referenced,
}

impl InputWitnessProfile {
    fn parse(value: &str) -> Result<Self, ApiError> {
        match value {
            "inline" => Ok(Self::Inline),
            "referenced" => Ok(Self::Referenced),
            _ => Err(ApiError::Field("witness.profile")),
        }
    }
}

struct ReferencedKeyResolver(BTreeMap<SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES]>);

impl Mldsa65KeyResolver for ReferencedKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.0.get(&lock).copied()
    }
}

pub(crate) fn authority_count(body: &TransactionBody) -> Result<usize, ApiError> {
    body.inputs()
        .len()
        .checked_add(tenrai_wire::operation_authority_count(body.transaction_type()) as usize)
        .ok_or(ApiError::Witness)
}

pub(crate) fn spend_message(
    body_wire: &[u8],
    input_index: &str,
    previous_output: &str,
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    let body = decode_body(body_wire, context)?;
    let index = canonical_u32(input_index, "input_index")?;
    let request: OutputRequest = parse_json(previous_output, MAX_PREVIOUS_OUTPUT_JSON_BYTES)?;
    let previous = output_from_request(&request, context.network)?;
    body.spend_message(index, previous.amount, previous.lock)
        .map(|message| message.as_bytes().to_vec())
        .map_err(|_| ApiError::InputIndex)
}

/// Returns the domain-separated authorization message for a native operation.
pub(crate) fn operation_message(body_wire: &[u8], context: &Context) -> Result<Vec<u8>, ApiError> {
    let body = decode_body(body_wire, context)?;
    let role = match body.transaction_type() {
        TransactionType::Register
        | TransactionType::Exit
        | TransactionType::Rotate
        | TransactionType::Commission
        | TransactionType::Endpoint => 0,
        TransactionType::Bond
        | TransactionType::Unbond
        | TransactionType::Withdraw
        | TransactionType::RewardLock => 1,
        TransactionType::Heartbeat => {
            return Ok(body.validator_heartbeat_message().as_bytes().to_vec());
        }
        TransactionType::Payment
        | TransactionType::Evidence
        | TransactionType::PrivateEnter
        | TransactionType::PrivateRegister => {
            return Err(ApiError::Operation);
        }
    };
    Ok(body
        .operation_authorization_message(role)
        .as_bytes()
        .to_vec())
}

pub(crate) fn possession_message(body_wire: &[u8], context: &Context) -> Result<Vec<u8>, ApiError> {
    let body = decode_body(body_wire, context)?;
    match body.transaction_type() {
        TransactionType::Register | TransactionType::Rotate | TransactionType::Endpoint => {
            Ok(body.proof_of_possession_message().as_bytes().to_vec())
        }
        _ => Err(ApiError::Operation),
    }
}

pub(crate) fn encode_witness(public_key: &[u8], signature: &[u8]) -> Result<Vec<u8>, ApiError> {
    encode_witness_with_profile("inline", Some(public_key), signature)
}

pub(crate) fn encode_witness_with_profile(
    profile: &str,
    public_key: Option<&[u8]>,
    signature: &[u8],
) -> Result<Vec<u8>, ApiError> {
    let profile = InputWitnessProfile::parse(profile)?;
    let witness = match profile {
        InputWitnessProfile::Inline => {
            let public_key = public_key
                .ok_or(ApiError::Field("witness.public_key"))?
                .try_into()
                .map_err(|_| ApiError::Field("witness.public_key"))?;
            let signature = signature
                .try_into()
                .map_err(|_| ApiError::Field("witness.signature"))?;
            Witness::inline(public_key, signature)
        }
        InputWitnessProfile::Referenced => {
            if public_key.is_some() {
                return Err(ApiError::Field("witness.public_key"));
            }
            let signature = signature
                .try_into()
                .map_err(|_| ApiError::Field("witness.signature"))?;
            Witness::referenced(signature)
        }
    };
    let mut encoder = Encoder::default();
    witness.encode(&mut encoder);
    Ok(encoder.finish())
}

/// Joins a body with its witnesses in authority order: inputs first, then the operation.
pub(crate) fn assemble(
    body_wire: &[u8],
    witnesses_wire: &[u8],
    context: &Context,
) -> Result<Vec<u8>, ApiError> {
    Ok(transaction_from_witnesses(body_wire, witnesses_wire, context)?.canonical_bytes())
}

pub(crate) fn quote_with_witnesses(
    body_wire: &[u8],
    witnesses_wire: &[u8],
    context: &Context,
) -> Result<String, ApiError> {
    let transaction = transaction_from_witnesses(body_wire, witnesses_wire, context)?;
    quote_transaction(&transaction, context)
}

fn transaction_from_witnesses(
    body_wire: &[u8],
    witnesses_wire: &[u8],
    context: &Context,
) -> Result<WireTransaction, ApiError> {
    let body = decode_body(body_wire, context)?;
    let expected = authority_count(&body)?;
    if witnesses_wire.len() > context.limits.max_wire_bytes {
        return Err(ApiError::Witness);
    }
    let mut decoder = Decoder::new(witnesses_wire);
    let mut witnesses = Vec::with_capacity(expected);
    while !decoder.is_finished() {
        witnesses.push(Witness::decode(&mut decoder).map_err(|_| ApiError::Witness)?);
    }
    if witnesses.len() != expected {
        return Err(ApiError::Witness);
    }
    let transaction =
        WireTransaction::new(body, witnesses, context.limits).map_err(|_| ApiError::Witness)?;
    require_mass(&transaction, context)?;
    Ok(transaction)
}

/// Exact mass and minimum fee for the body once every authority carries an inline witness.
pub(crate) fn quote(body_wire: &[u8], context: &Context) -> Result<String, ApiError> {
    let body = decode_body(body_wire, context)?;
    let profiles = vec![InputWitnessProfile::Inline; body.inputs().len()];
    quote_with_profiles(&body, &profiles, context)
}

pub(crate) fn quote_with_input_profiles(
    body_wire: &[u8],
    input_profiles: &str,
    context: &Context,
) -> Result<String, ApiError> {
    let body = decode_body(body_wire, context)?;
    let profiles: Vec<InputWitnessProfile> =
        parse_json(input_profiles, MAX_INPUT_PROFILES_JSON_BYTES)?;
    if profiles.len() != body.inputs().len() {
        return Err(ApiError::Witness);
    }
    quote_with_profiles(&body, &profiles, context)
}

fn quote_with_profiles(
    body: &TransactionBody,
    input_profiles: &[InputWitnessProfile],
    context: &Context,
) -> Result<String, ApiError> {
    let authority_count = authority_count(body)?;
    if input_profiles.len() != body.inputs().len() {
        return Err(ApiError::Witness);
    }
    let mut witnesses = input_profiles
        .iter()
        .map(|profile| {
            witness(
                *profile,
                [0; MLDSA65_PUBLIC_KEY_BYTES],
                [0; MLDSA65_SIGNATURE_BYTES],
            )
        })
        .collect::<Vec<_>>();
    witnesses.extend(
        (witnesses.len()..authority_count)
            .map(|_| Witness::inline([0; MLDSA65_PUBLIC_KEY_BYTES], [0; MLDSA65_SIGNATURE_BYTES])),
    );
    let transaction = WireTransaction::new(body.clone(), witnesses, context.limits)
        .map_err(|_| ApiError::Body)?;
    quote_transaction(&transaction, context)
}

pub(crate) fn quote_transaction(
    transaction: &WireTransaction,
    context: &Context,
) -> Result<String, ApiError> {
    let mass = require_mass(transaction, context)?;
    serde_json::to_string(&Quote {
        mass: mass.to_string(),
        minimum_fee: context.minimum_fee(mass)?.to_string(),
        wire_bytes: transaction.canonical_bytes().len().to_string(),
        witnesses: transaction.witnesses().len().to_string(),
    })
    .map_err(|_| ApiError::Response)
}

pub(crate) fn decode_transaction(
    wire: &[u8],
    context: &Context,
) -> Result<WireTransaction, ApiError> {
    let transaction =
        WireTransaction::from_bytes(wire, context.limits).map_err(|_| ApiError::Wire)?;
    require_binding(transaction.body(), context)?;
    validate_value_bounds(transaction.body())?;
    require_mass(&transaction, context)?;
    Ok(transaction)
}

pub(crate) fn require_mass(
    transaction: &WireTransaction,
    context: &Context,
) -> Result<u64, ApiError> {
    let mass = context.mass.mass(transaction).map_err(|_| ApiError::Mass)?;
    if mass > context.manifest.max_transaction_mass {
        return Err(ApiError::Mass);
    }
    Ok(mass)
}

/// Checks every input witness and, for staking, the owner witness against `owner_address`.
pub(crate) fn verify(
    wire: &[u8],
    previous_outputs: &str,
    owner_address: Option<&str>,
    context: &Context,
) -> Result<(), ApiError> {
    let transaction = decode_transaction(wire, context)?;
    let anchors = anchor_inputs(previous_outputs, context)?;
    verify_input_authorizations(&transaction, &anchors).map_err(|_| ApiError::Authorization)?;
    verify_operation(&transaction, owner_address, context)
}

pub(crate) fn verify_with_referenced_keys(
    wire: &[u8],
    previous_outputs: &str,
    owner_address: Option<&str>,
    referenced_public_keys: &str,
    context: &Context,
) -> Result<(), ApiError> {
    let transaction = decode_transaction(wire, context)?;
    let anchors = anchor_inputs(previous_outputs, context)?;
    let resolver = referenced_key_resolver(&transaction, &anchors, referenced_public_keys)?;
    verify_input_authorizations_with_resolver(&transaction, &anchors, &resolver)
        .map_err(|_| ApiError::Authorization)?;
    verify_operation(&transaction, owner_address, context)
}

fn anchor_inputs(previous_outputs: &str, context: &Context) -> Result<Vec<AnchorInput>, ApiError> {
    let previous: Vec<OutputRequest> =
        parse_json(previous_outputs, MAX_PREVIOUS_OUTPUTS_JSON_BYTES)?;
    previous
        .iter()
        .map(|output| {
            output_from_request(output, context.network).map(|output| AnchorInput {
                amount: output.amount,
                lock: output.lock,
            })
        })
        .collect()
}

fn verify_operation(
    transaction: &WireTransaction,
    owner_address: Option<&str>,
    context: &Context,
) -> Result<(), ApiError> {
    let Some(operation) = transaction.body().operation() else {
        return Ok(());
    };
    let owner = owner_address
        .map(|address| lock_for(address, context.network, "owner_address"))
        .transpose()?;
    let target = match operation {
        NativeOperation::Register { .. }
        | NativeOperation::Bond { .. }
        | NativeOperation::Evidence { .. }
        | NativeOperation::PrivateEnter { .. }
        | NativeOperation::PrivateRegister { .. } => None,
        NativeOperation::Exit { .. }
        | NativeOperation::Rotate { .. }
        | NativeOperation::Commission { .. }
        | NativeOperation::Endpoint { .. } => Some(OperationAuthorityTarget::Registry(
            owner.ok_or(ApiError::Field("owner_address"))?,
        )),
        NativeOperation::Unbond { .. }
        | NativeOperation::Withdraw { .. }
        | NativeOperation::RewardLock { .. } => Some(OperationAuthorityTarget::Position(
            owner.ok_or(ApiError::Field("owner_address"))?,
        )),
        NativeOperation::Heartbeat { .. } => {
            let witness = transaction
                .witnesses()
                .get(transaction.body().inputs().len())
                .ok_or(ApiError::Authorization)?;
            let public_key = witness.inline_public_key().ok_or(ApiError::Authorization)?;
            Some(OperationAuthorityTarget::ValidatorConsensus(*public_key))
        }
    };
    verify_operation_authorizations(transaction, target).map_err(|_| ApiError::Authorization)
}

fn referenced_key_resolver(
    transaction: &WireTransaction,
    anchors: &[AnchorInput],
    referenced_public_keys: &str,
) -> Result<ReferencedKeyResolver, ApiError> {
    let input_count = transaction.body().inputs().len();
    if anchors.len() != input_count
        || transaction
            .witnesses()
            .iter()
            .skip(input_count)
            .any(Witness::is_referenced)
    {
        return Err(ApiError::Witness);
    }
    let expected = transaction
        .witnesses()
        .iter()
        .zip(anchors)
        .take(input_count)
        .filter_map(|(witness, anchor)| witness.is_referenced().then_some(anchor.lock))
        .collect::<BTreeSet<_>>();
    let public_keys: Vec<String> =
        parse_json(referenced_public_keys, MAX_REFERENCED_KEYS_JSON_BYTES)?;
    if public_keys.len() != expected.len() {
        return Err(ApiError::Field("referenced_public_keys"));
    }
    let mut keys = BTreeMap::new();
    for public_key in public_keys {
        let public_key = lower_hex(&public_key, "referenced_public_keys")?;
        let lock = SpendLock::for_mldsa65(&public_key);
        if !expected.contains(&lock) || keys.insert(lock, public_key).is_some() {
            return Err(ApiError::Field("referenced_public_keys"));
        }
    }
    if keys.len() != expected.len() {
        return Err(ApiError::Field("referenced_public_keys"));
    }
    Ok(ReferencedKeyResolver(keys))
}

fn witness(
    profile: InputWitnessProfile,
    public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    signature: [u8; MLDSA65_SIGNATURE_BYTES],
) -> Witness {
    match profile {
        InputWitnessProfile::Inline => Witness::inline(public_key, signature),
        InputWitnessProfile::Referenced => Witness::referenced(signature),
    }
}
