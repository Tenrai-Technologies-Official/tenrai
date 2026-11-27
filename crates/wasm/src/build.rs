use crate::{
    error::ApiError,
    manifest::Context,
    text::{canonical_u32, canonical_u64, canonical_u128, lock_for, lower_hex, parse_json},
};
use serde::Deserialize;
use tenrai_primitives::{AddressNetwork, Hash384, MLDSA65_PUBLIC_KEY_BYTES, RuleSetParameters};
use tenrai_wire::{
    Decoder, NativeOperation, OpaquePayload, OutPoint, TransactionBody, TransactionType, TxOutput,
    ValidatorOverlayEndpoint,
};

const MAX_REQUEST_JSON_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionRequest {
    valid_from_height: String,
    valid_until_height: String,
    inputs: Vec<InputRequest>,
    outputs: Vec<OutputRequest>,
    #[serde(default)]
    payload_hex: Option<String>,
    #[serde(default)]
    operation: Option<OperationRequest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputRequest {
    transaction_id: String,
    output_index: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutputRequest {
    pub(crate) address: String,
    pub(crate) amount: String,
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum OperationRequest {
    PrivateRegister {
        authorization_id: String,
    },
    Register {
        consensus_public_key: String,
        overlay_endpoint_hex: String,
        owner_address: String,
        reward_address: String,
        self_bond: String,
        commission_bps: String,
    },
    Bond {
        validator_id: String,
        owner_address: String,
        reward_address: String,
        amount: String,
    },
    Exit {
        validator_id: String,
        expected_owner_nonce: String,
    },
    Unbond {
        position_id: String,
        expected_position_nonce: String,
    },
    Withdraw {
        position_id: String,
        expected_position_nonce: String,
    },
    Rotate {
        validator_id: String,
        expected_owner_nonce: String,
        new_consensus_public_key: String,
        overlay_endpoint_hex: String,
    },
    RewardLock {
        position_id: String,
        expected_position_nonce: String,
        new_reward_address: String,
    },
    Heartbeat {
        validator_id: String,
        expected_consensus_key_version: String,
        expected_heartbeat_epoch: String,
    },
    Commission {
        validator_id: String,
        expected_owner_nonce: String,
        commission_bps: String,
    },
    Endpoint {
        validator_id: String,
        expected_owner_nonce: String,
        expected_consensus_key_version: String,
        consensus_public_key: String,
        overlay_endpoint_hex: String,
    },
}

/// Builds a payment or native-operation body bound to the manifest's chain and rules.
pub(crate) fn encode_body(request: &str, context: &Context) -> Result<Vec<u8>, ApiError> {
    let request: TransactionRequest = parse_json(request, MAX_REQUEST_JSON_BYTES)?;
    let mut inputs = request
        .inputs
        .iter()
        .map(|input| {
            Ok(OutPoint {
                transaction_id: Hash384(lower_hex(&input.transaction_id, "input.transaction_id")?),
                output_index: canonical_u32(&input.output_index, "input.output_index")?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    inputs.sort_unstable();
    let outputs = request
        .outputs
        .iter()
        .map(|output| output_from_request(output, context.network))
        .collect::<Result<Vec<_>, ApiError>>()?;
    let payload = match request.payload_hex.as_deref() {
        None | Some("") => OpaquePayload::empty(),
        Some(text) => {
            let bytes = decode_lower_hex(text, "payload_hex")?;
            OpaquePayload::new(bytes).map_err(|_| ApiError::Field("payload_hex"))?
        }
    };
    let operation = request
        .operation
        .map(|operation| operation_from_request(operation, context.network))
        .transpose()?;
    let kind = operation
        .as_ref()
        .map_or(TransactionType::Payment, NativeOperation::transaction_type);
    let manifest = &context.manifest;
    let body = TransactionBody::with_payload(
        manifest.protocol_version,
        manifest.chain_id.hash(),
        manifest.ledger_rules_hash.hash(),
        kind,
        canonical_u64(&request.valid_from_height, "valid_from_height")?,
        canonical_u64(&request.valid_until_height, "valid_until_height")?,
        inputs,
        outputs,
        payload,
        operation,
        context.limits,
    )
    .map_err(|_| ApiError::Body)?;
    validate_value_bounds(&body)?;
    Ok(body.canonical_bytes())
}

/// Decodes a body and refuses one bound to another chain, protocol, or rule set.
pub(crate) fn decode_body(bytes: &[u8], context: &Context) -> Result<TransactionBody, ApiError> {
    if bytes.len() > context.limits.max_wire_bytes {
        return Err(ApiError::Wire);
    }
    let mut decoder = Decoder::new(bytes);
    let body = TransactionBody::decode(&mut decoder, context.limits).map_err(|_| ApiError::Wire)?;
    decoder.ensure_finished().map_err(|_| ApiError::Wire)?;
    require_binding(&body, context)?;
    validate_value_bounds(&body)?;
    Ok(body)
}

pub(crate) fn validate_value_bounds(body: &TransactionBody) -> Result<(), ApiError> {
    let outputs = body
        .outputs()
        .iter()
        .try_fold(0_u128, |total, output| total.checked_add(output.amount))
        .ok_or(ApiError::Value)?;
    let reserved = match body.operation() {
        Some(NativeOperation::Register {
            self_bond_amount, ..
        }) => *self_bond_amount,
        Some(NativeOperation::Bond { amount, .. }) => *amount,
        _ => 0,
    };
    outputs.checked_add(reserved).ok_or(ApiError::Value)?;
    Ok(())
}

pub(crate) fn require_binding(body: &TransactionBody, context: &Context) -> Result<(), ApiError> {
    let manifest = &context.manifest;
    if body.chain_id() != manifest.chain_id.hash()
        || body.protocol_version() != manifest.protocol_version
        || body.rules_hash() != manifest.ledger_rules_hash.hash()
    {
        return Err(ApiError::ChainBinding);
    }
    Ok(())
}

pub(crate) fn output_from_request(
    request: &OutputRequest,
    network: AddressNetwork,
) -> Result<TxOutput, ApiError> {
    let amount = canonical_u128(&request.amount, "output.amount")?;
    if amount == 0 {
        return Err(ApiError::Field("output.amount"));
    }
    Ok(TxOutput {
        amount,
        lock: lock_for(&request.address, network, "output.address")?,
    })
}

fn operation_from_request(
    request: OperationRequest,
    network: AddressNetwork,
) -> Result<NativeOperation, ApiError> {
    Ok(match request {
        OperationRequest::PrivateRegister { authorization_id } => {
            NativeOperation::PrivateRegister {
                authorization_id: Hash384(lower_hex(&authorization_id, "authorization_id")?),
            }
        }
        OperationRequest::Register {
            consensus_public_key,
            overlay_endpoint_hex,
            owner_address,
            reward_address,
            self_bond,
            commission_bps,
        } => NativeOperation::Register {
            consensus_public_key: lower_hex::<MLDSA65_PUBLIC_KEY_BYTES>(
                &consensus_public_key,
                "consensus_public_key",
            )?,
            endpoint: overlay_endpoint(&overlay_endpoint_hex)?,
            owner_lock: lock_for(&owner_address, network, "owner_address")?,
            reward_lock: lock_for(&reward_address, network, "reward_address")?,
            self_bond_amount: canonical_u128(&self_bond, "self_bond")?,
            commission_bps: parse_commission_bps(&commission_bps)?,
        },
        OperationRequest::Bond {
            validator_id,
            owner_address,
            reward_address,
            amount,
        } => NativeOperation::Bond {
            validator_id: Hash384(lower_hex(&validator_id, "validator_id")?),
            owner_lock: lock_for(&owner_address, network, "owner_address")?,
            reward_lock: lock_for(&reward_address, network, "reward_address")?,
            amount: canonical_u128(&amount, "amount")?,
        },
        OperationRequest::Exit {
            validator_id,
            expected_owner_nonce,
        } => NativeOperation::Exit {
            validator_id: Hash384(lower_hex(&validator_id, "validator_id")?),
            expected_owner_nonce: canonical_u64(&expected_owner_nonce, "expected_owner_nonce")?,
        },
        OperationRequest::Unbond {
            position_id,
            expected_position_nonce,
        } => NativeOperation::Unbond {
            position_id: Hash384(lower_hex(&position_id, "position_id")?),
            expected_position_nonce: canonical_u64(
                &expected_position_nonce,
                "expected_position_nonce",
            )?,
        },
        OperationRequest::Withdraw {
            position_id,
            expected_position_nonce,
        } => NativeOperation::Withdraw {
            position_id: Hash384(lower_hex(&position_id, "position_id")?),
            expected_position_nonce: canonical_u64(
                &expected_position_nonce,
                "expected_position_nonce",
            )?,
        },
        OperationRequest::Rotate {
            validator_id,
            expected_owner_nonce,
            new_consensus_public_key,
            overlay_endpoint_hex,
        } => NativeOperation::Rotate {
            validator_id: Hash384(lower_hex(&validator_id, "validator_id")?),
            expected_owner_nonce: canonical_u64(&expected_owner_nonce, "expected_owner_nonce")?,
            new_consensus_public_key: lower_hex::<MLDSA65_PUBLIC_KEY_BYTES>(
                &new_consensus_public_key,
                "new_consensus_public_key",
            )?,
            endpoint: overlay_endpoint(&overlay_endpoint_hex)?,
        },
        OperationRequest::RewardLock {
            position_id,
            expected_position_nonce,
            new_reward_address,
        } => NativeOperation::RewardLock {
            position_id: Hash384(lower_hex(&position_id, "position_id")?),
            expected_position_nonce: canonical_u64(
                &expected_position_nonce,
                "expected_position_nonce",
            )?,
            new_reward_lock: lock_for(&new_reward_address, network, "new_reward_address")?,
        },
        OperationRequest::Heartbeat {
            validator_id,
            expected_consensus_key_version,
            expected_heartbeat_epoch,
        } => NativeOperation::Heartbeat {
            validator_id: Hash384(lower_hex(&validator_id, "validator_id")?),
            expected_consensus_key_version: canonical_u64(
                &expected_consensus_key_version,
                "expected_consensus_key_version",
            )?,
            expected_heartbeat_epoch: canonical_u64(
                &expected_heartbeat_epoch,
                "expected_heartbeat_epoch",
            )?,
        },
        OperationRequest::Commission {
            validator_id,
            expected_owner_nonce,
            commission_bps,
        } => NativeOperation::Commission {
            validator_id: Hash384(lower_hex(&validator_id, "validator_id")?),
            expected_owner_nonce: canonical_u64(&expected_owner_nonce, "expected_owner_nonce")?,
            commission_bps: parse_commission_bps(&commission_bps)?,
        },
        OperationRequest::Endpoint {
            validator_id,
            expected_owner_nonce,
            expected_consensus_key_version,
            consensus_public_key,
            overlay_endpoint_hex,
        } => NativeOperation::Endpoint {
            validator_id: Hash384(lower_hex(&validator_id, "validator_id")?),
            expected_owner_nonce: canonical_u64(&expected_owner_nonce, "expected_owner_nonce")?,
            expected_consensus_key_version: canonical_u64(
                &expected_consensus_key_version,
                "expected_consensus_key_version",
            )?,
            consensus_public_key: lower_hex::<MLDSA65_PUBLIC_KEY_BYTES>(
                &consensus_public_key,
                "consensus_public_key",
            )?,
            endpoint: overlay_endpoint(&overlay_endpoint_hex)?,
        },
    })
}

fn parse_commission_bps(value: &str) -> Result<u16, ApiError> {
    let value = u16::try_from(canonical_u32(value, "commission_bps")?)
        .map_err(|_| ApiError::Range("commission_bps"))?;
    RuleSetParameters::v1()
        .valid_validator_commission_bps(value)
        .then_some(value)
        .ok_or(ApiError::Range("commission_bps"))
}

fn overlay_endpoint(value: &str) -> Result<ValidatorOverlayEndpoint, ApiError> {
    let bytes = decode_lower_hex(value, "overlay_endpoint_hex")?;
    let endpoint = ValidatorOverlayEndpoint::from_canonical_bytes(&bytes)
        .map_err(|_| ApiError::Field("overlay_endpoint_hex"))?;
    if endpoint.canonical_bytes() != bytes {
        return Err(ApiError::Field("overlay_endpoint_hex"));
    }
    Ok(endpoint)
}

fn decode_lower_hex(value: &str, field: &'static str) -> Result<Vec<u8>, ApiError> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ApiError::Field(field));
    }
    hex::decode(value).map_err(|_| ApiError::Field(field))
}
