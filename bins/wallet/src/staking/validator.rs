use super::{
    consensus_key_path, parse_id, parse_stake_amount, validate_commission_bps, validator_state,
};
use crate::{
    Submit,
    output::{Format, trai},
    session::{OperationLock, Session},
    transfer::{self, Outgoing},
};
use anyhow::{Result, anyhow, bail};
use tenrai_client_api::{StakePositionView, ValidatorState, ValidatorView};
use tenrai_primitives::Hash384;
use tenrai_wallet::{OperationSigners, Owned, Request};
use tenrai_wire::{NativeOperation, ValidatorOverlayEndpoint};

fn overlay_endpoint(value: &str) -> Result<ValidatorOverlayEndpoint> {
    if value.is_empty()
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("--overlay-endpoint-hex must be lowercase canonical hex");
    }
    let bytes = hex::decode(value).map_err(|_| anyhow!("invalid --overlay-endpoint-hex"))?;
    let endpoint = ValidatorOverlayEndpoint::from_canonical_bytes(&bytes)
        .map_err(|_| anyhow!("invalid --overlay-endpoint-hex"))?;
    if endpoint.canonical_bytes() != bytes {
        bail!("--overlay-endpoint-hex is not canonically encoded");
    }
    Ok(endpoint)
}

async fn owned_validator(session: &Session, id: Hash384) -> Result<(ValidatorView, Owned)> {
    let detail = session.service.validator(id).await?;
    let owner = session
        .account
        .owned(&detail.validator.owner_address)
        .cloned()
        .ok_or_else(|| anyhow!("this wallet does not control validator {}", id.to_hex()))?;
    Ok((detail.validator, owner))
}

pub(super) async fn owned_position(
    session: &Session,
    id: Hash384,
) -> Result<(StakePositionView, Owned)> {
    let position = session
        .account
        .positions(&session.service)
        .await?
        .into_iter()
        .find(|position| position.position_id.hash() == id)
        .ok_or_else(|| {
            anyhow!(
                "this wallet neither owns position {} nor collects its rewards",
                id.to_hex()
            )
        })?;
    let owner = session
        .account
        .owned(&position.owner_address)
        .cloned()
        .ok_or_else(|| {
            anyhow!(
                "this wallet only collects the rewards of position {}; its owner must sign",
                id.to_hex()
            )
        })?;
    Ok((position, owner))
}

async fn plan_owned_operation(
    session: &Session,
    rules: &tenrai_wallet::Rules,
    operation: NativeOperation,
    reserved: u128,
    released: u128,
    fee: &str,
) -> Result<tenrai_wallet::Plan> {
    let policy = transfer::fee_policy(session, rules, fee).await?;
    let change = session.change_target()?;
    let request = Request {
        coins: &[],
        payments: Vec::new(),
        reserved,
        released,
        change: change.lock,
        policy,
        payload: Vec::new(),
        operation: Some(operation),
        valid_from: rules.finalized_height,
        sweep: None,
        subtract_fee: false,
    };
    transfer::plan_spend(session, rules, &request).await
}

pub(crate) struct Registration<'a> {
    pub(crate) amount: &'a str,
    pub(crate) commission_bps: u16,
    pub(crate) consensus_key_index: u32,
    pub(crate) overlay_endpoint_hex: &'a str,
    pub(crate) reward_address: Option<&'a str>,
}

pub(crate) async fn register(
    session: &mut Session,
    operation_lock: &OperationLock,
    registration: Registration<'_>,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let Registration {
        amount,
        commission_bps,
        consensus_key_index,
        overlay_endpoint_hex,
        reward_address,
    } = registration;
    let rules = transfer::rules(session).await?;
    let amount = parse_stake_amount(amount)?;
    let commission_bps = validate_commission_bps(commission_bps)?;
    let owner = session.account.primary(session.wallet.get()?)?;
    let consensus_path = consensus_key_path(session.account.account(), consensus_key_index)?;
    let consensus_public_key = session
        .wallet
        .get()?
        .public_key_at(consensus_path)?
        .to_bytes();
    let endpoint = overlay_endpoint(overlay_endpoint_hex)?;
    let (reward_lock, reward_address) = match reward_address {
        Some(address) => {
            let address = transfer::recipient(address, session.network())?;
            (address.lock(), address.to_text(session.network()))
        }
        None => (owner.lock, owner.address.clone()),
    };
    let policy = transfer::fee_policy(session, &rules, &submit.fee).await?;
    let change = session.change_target()?;
    let request = Request {
        coins: &[],
        payments: Vec::new(),
        reserved: amount,
        released: 0,
        change: change.lock,
        policy,
        payload: Vec::new(),
        operation: Some(NativeOperation::Register {
            consensus_public_key,
            endpoint,
            owner_lock: owner.lock,
            reward_lock,
            self_bond_amount: amount,
            commission_bps,
        }),
        valid_from: rules.finalized_height,
        sweep: None,
        subtract_fee: false,
    };
    let planned = transfer::plan_spend(session, &rules, &request).await?;
    let outgoing = Outgoing {
        kind: "validator_register",
        sent: amount,
        signers: OperationSigners::owner_and_possession(owner.path, owner.lock, consensus_path),
        details: vec![
            ("self_bond", trai(amount)),
            ("owner", owner.address.clone()),
            ("rewards_to", reward_address),
            ("commission_bps", commission_bps.to_string()),
            ("consensus_key_index", consensus_key_index.to_string()),
            ("overlay_endpoint_hex", overlay_endpoint_hex.to_owned()),
        ],
        request: None,
    };
    transfer::complete(
        session,
        &rules,
        &planned,
        outgoing,
        submit,
        format,
        operation_lock,
    )
    .await
}

pub(crate) async fn schedule_commission(
    session: &mut Session,
    operation_lock: &OperationLock,
    validator: &str,
    commission_bps: u16,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let validator = parse_id(validator, "--validator")?;
    let commission_bps = validate_commission_bps(commission_bps)?;
    let (record, owner) = owned_validator(session, validator).await?;
    if record.state != ValidatorState::Eligible {
        bail!(
            "validator {} cannot change commission while it is {}",
            validator.to_hex(),
            validator_state(record.state)
        );
    }
    if record.commission_bps == commission_bps {
        bail!(
            "validator {} already charges {commission_bps} basis points",
            validator.to_hex()
        );
    }
    if let Some(pending) = record.pending_commission {
        bail!(
            "validator {} already has a commission change to {} basis points pending for epoch {}",
            validator.to_hex(),
            pending.bps,
            pending.activate_after_epoch
        );
    }
    let planned = plan_owned_operation(
        session,
        &rules,
        NativeOperation::Commission {
            validator_id: validator,
            expected_owner_nonce: record.owner_nonce,
            commission_bps,
        },
        0,
        0,
        &submit.fee,
    )
    .await?;
    let outgoing = Outgoing {
        kind: "validator_commission",
        sent: 0,
        signers: OperationSigners::owner(owner.path, owner.lock),
        details: vec![
            ("validator", validator.to_hex()),
            ("owner", owner.address),
            ("commission_bps", commission_bps.to_string()),
        ],
        request: None,
    };
    transfer::complete(
        session,
        &rules,
        &planned,
        outgoing,
        submit,
        format,
        operation_lock,
    )
    .await
}

pub(crate) async fn validator_exit(
    session: &mut Session,
    operation_lock: &OperationLock,
    validator: &str,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let validator = parse_id(validator, "--validator")?;
    let (record, owner) = owned_validator(session, validator).await?;
    if record.state != ValidatorState::Eligible {
        bail!(
            "validator {} cannot exit while it is {}",
            validator.to_hex(),
            validator_state(record.state)
        );
    }
    let planned = plan_owned_operation(
        session,
        &rules,
        NativeOperation::Exit {
            validator_id: validator,
            expected_owner_nonce: record.owner_nonce,
        },
        0,
        0,
        &submit.fee,
    )
    .await?;
    let outgoing = Outgoing {
        kind: "validator_exit",
        sent: 0,
        signers: OperationSigners::owner(owner.path, owner.lock),
        details: vec![
            ("validator", validator.to_hex()),
            ("self_bond_position", record.self_bond_position_id.to_hex()),
            ("owner", owner.address),
        ],
        request: None,
    };
    transfer::complete(
        session,
        &rules,
        &planned,
        outgoing,
        submit,
        format,
        operation_lock,
    )
    .await
}

pub(crate) async fn heartbeat(
    session: &mut Session,
    operation_lock: &OperationLock,
    validator: &str,
    consensus_key_index: u32,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let validator = parse_id(validator, "--validator")?;
    let detail = session.service.validator(validator).await?;
    let record = detail.validator;
    if record.state != ValidatorState::Eligible {
        bail!(
            "validator {} cannot publish a heartbeat while it is {}",
            validator.to_hex(),
            validator_state(record.state)
        );
    }
    let epoch = session.service.epoch().await?;
    if epoch.epoch <= record.last_heartbeat_epoch {
        bail!(
            "validator {} already has a heartbeat for epoch {}; wait for the next finalized epoch",
            validator.to_hex(),
            record.last_heartbeat_epoch
        );
    }
    let consensus_path = consensus_key_path(session.account.account(), consensus_key_index)?;
    let consensus_public_key = session
        .wallet
        .get()?
        .public_key_at(consensus_path)?
        .to_bytes();
    if hex::encode(consensus_public_key) != record.consensus_public_key {
        bail!("--consensus-key-index does not match the registered consensus key");
    }
    let planned = plan_owned_operation(
        session,
        &rules,
        NativeOperation::Heartbeat {
            validator_id: validator,
            expected_consensus_key_version: record.consensus_key_version,
            expected_heartbeat_epoch: record.last_heartbeat_epoch,
        },
        0,
        0,
        &submit.fee,
    )
    .await?;
    let outgoing = Outgoing {
        kind: "validator_heartbeat",
        sent: 0,
        signers: OperationSigners::validator(consensus_path),
        details: vec![
            ("validator", validator.to_hex()),
            ("consensus_key_index", consensus_key_index.to_string()),
            (
                "consensus_key_version",
                record.consensus_key_version.to_string(),
            ),
            ("heartbeat_epoch", record.last_heartbeat_epoch.to_string()),
        ],
        request: None,
    };
    transfer::complete(
        session,
        &rules,
        &planned,
        outgoing,
        submit,
        format,
        operation_lock,
    )
    .await
}

pub(crate) async fn rotate(
    session: &mut Session,
    operation_lock: &OperationLock,
    validator: &str,
    consensus_key_index: u32,
    overlay_endpoint_hex: &str,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let validator = parse_id(validator, "--validator")?;
    let (record, owner) = owned_validator(session, validator).await?;
    if record.state != ValidatorState::Eligible {
        bail!(
            "validator {} cannot rotate while it is {}",
            validator.to_hex(),
            validator_state(record.state)
        );
    }
    if record.pending_key_activation_epoch.is_some() {
        bail!(
            "validator {} already has a key rotation pending",
            validator.to_hex()
        );
    }
    let consensus_path = consensus_key_path(session.account.account(), consensus_key_index)?;
    let new_consensus_public_key = session
        .wallet
        .get()?
        .public_key_at(consensus_path)?
        .to_bytes();
    let endpoint = overlay_endpoint(overlay_endpoint_hex)?;
    let planned = plan_owned_operation(
        session,
        &rules,
        NativeOperation::Rotate {
            validator_id: validator,
            expected_owner_nonce: record.owner_nonce,
            new_consensus_public_key,
            endpoint,
        },
        0,
        0,
        &submit.fee,
    )
    .await?;
    let outgoing = Outgoing {
        kind: "validator_rotate",
        sent: 0,
        signers: OperationSigners::owner_and_possession(owner.path, owner.lock, consensus_path),
        details: vec![
            ("validator", validator.to_hex()),
            ("owner", owner.address.clone()),
            ("consensus_key_index", consensus_key_index.to_string()),
            ("overlay_endpoint_hex", overlay_endpoint_hex.to_owned()),
        ],
        request: None,
    };
    transfer::complete(
        session,
        &rules,
        &planned,
        outgoing,
        submit,
        format,
        operation_lock,
    )
    .await
}

pub(crate) async fn update_endpoint(
    session: &mut Session,
    operation_lock: &OperationLock,
    validator: &str,
    consensus_key_index: u32,
    overlay_endpoint_hex: &str,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let validator = parse_id(validator, "--validator")?;
    let (record, owner) = owned_validator(session, validator).await?;
    if record.state != ValidatorState::Eligible {
        bail!(
            "validator {} cannot change its endpoint while it is {}",
            validator.to_hex(),
            validator_state(record.state)
        );
    }
    if record.pending_key_activation_epoch.is_some() {
        bail!(
            "validator {} already has a key rotation pending",
            validator.to_hex()
        );
    }
    if let Some(pending) = record.pending_endpoint.as_ref() {
        bail!(
            "validator {} already has an endpoint change pending for epoch {}",
            validator.to_hex(),
            pending.activate_after_epoch
        );
    }
    let consensus_path = consensus_key_path(session.account.account(), consensus_key_index)?;
    let consensus_public_key = session
        .wallet
        .get()?
        .public_key_at(consensus_path)?
        .to_bytes();
    if hex::encode(consensus_public_key) != record.consensus_public_key {
        bail!("--consensus-key-index does not match the active consensus key");
    }
    let endpoint = overlay_endpoint(overlay_endpoint_hex)?;
    if hex::encode(endpoint.canonical_bytes()) == record.overlay_endpoint_hex {
        bail!("the supplied endpoint is already active for this validator");
    }
    let planned = plan_owned_operation(
        session,
        &rules,
        NativeOperation::Endpoint {
            validator_id: validator,
            expected_owner_nonce: record.owner_nonce,
            expected_consensus_key_version: record.consensus_key_version,
            consensus_public_key,
            endpoint,
        },
        0,
        0,
        &submit.fee,
    )
    .await?;
    let outgoing = Outgoing {
        kind: "validator_endpoint",
        sent: 0,
        signers: OperationSigners::owner_and_possession(owner.path, owner.lock, consensus_path),
        details: vec![
            ("validator", validator.to_hex()),
            ("owner", owner.address),
            ("consensus_key_index", consensus_key_index.to_string()),
            (
                "consensus_key_version",
                record.consensus_key_version.to_string(),
            ),
            ("overlay_endpoint_hex", overlay_endpoint_hex.to_owned()),
        ],
        request: None,
    };
    transfer::complete(
        session,
        &rules,
        &planned,
        outgoing,
        submit,
        format,
        operation_lock,
    )
    .await
}

pub(crate) async fn reward_address(
    session: &mut Session,
    operation_lock: &OperationLock,
    position: &str,
    to: &str,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let position_id = parse_id(position, "--position")?;
    let (position, owner) = owned_position(session, position_id).await?;
    let reward = transfer::recipient(to, session.network())?;
    let reward_address = reward.to_text(session.network());
    if reward_address == position.reward_address {
        bail!("the new reward address is already configured for this position");
    }
    let planned = plan_owned_operation(
        session,
        &rules,
        NativeOperation::RewardLock {
            position_id,
            expected_position_nonce: position.position_nonce,
            new_reward_lock: reward.lock(),
        },
        0,
        0,
        &submit.fee,
    )
    .await?;
    let outgoing = Outgoing {
        kind: "reward_address",
        sent: 0,
        signers: OperationSigners::owner(owner.path, owner.lock),
        details: vec![
            ("position", position_id.to_hex()),
            ("owner", owner.address),
            ("rewards_to", reward_address),
        ],
        request: None,
    };
    transfer::complete(
        session,
        &rules,
        &planned,
        outgoing,
        submit,
        format,
        operation_lock,
    )
    .await
}
