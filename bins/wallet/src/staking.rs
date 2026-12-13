mod validator;

pub(crate) use validator::{
    Registration, heartbeat, register, reward_address, rotate, schedule_commission,
    update_endpoint, validator_exit,
};

use crate::{
    Submit,
    output::{self, Doc, Format, duration, trai},
    session::{OperationLock, Session},
    transfer::{self, Outgoing, Step},
};
use anyhow::{Result, anyhow, bail};
use serde_json::Value;
use tenrai_client_api::{
    StakePositionKindName, StakePositionState, StakePositionView, ValidatorState,
};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, SpendLock,
    params::staking::{
        MAX_VALIDATOR_COMMISSION_BPS, MIN_VALIDATOR_COMMISSION_BPS, VALIDATOR_COMMISSION_STEP_BPS,
        valid_validator_commission_bps,
    },
    parse_trai_amount,
};
use tenrai_wallet::{
    AddressBranch, DerivationPath, OperationSigners, Request, Rules, Service, Wallet, bond, unbond,
    withdraw,
};
use validator::owned_position;

const MAX_VALIDATOR_PAGES: usize = 40;
const MIN_CONSENSUS_KEY_INDEX: u32 = 0x7fff_0000;
pub(crate) const DEFAULT_CONSENSUS_KEY_INDEX: u32 = 0x7fff_ffff;
pub(crate) const DEFAULT_ROTATION_KEY_INDEX: u32 = DEFAULT_CONSENSUS_KEY_INDEX - 1;
pub(crate) use tenrai_primitives::params::staking::DEFAULT_VALIDATOR_COMMISSION_BPS;
const MIN_HEARTBEAT_FEE_KEY_INDEX: u32 = 0x7ffe_0000;
pub(crate) const DEFAULT_HEARTBEAT_FEE_KEY_INDEX: u32 = 0x7ffe_ffff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Leave {
    Unbond,
    Withdraw,
}

pub(crate) fn parse_id(value: &str, flag: &str) -> Result<Hash384> {
    let value = value.trim();
    if value.len() != 96
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{flag} must be 96 lower-case hexadecimal characters");
    }
    Hash384::from_hex(value).map_err(|_| anyhow!("{flag} is not a valid identifier"))
}

fn parse_stake_amount(value: &str) -> Result<u128> {
    let amount = parse_trai_amount(value.trim())
        .map_err(|_| anyhow!("--amount must be a TRAI amount with at most 8 decimals"))?;
    if amount == 0 {
        bail!("--amount must be larger than zero");
    }
    Ok(amount)
}

pub(crate) fn validate_commission_bps(value: u16) -> Result<u16> {
    valid_validator_commission_bps(value)
        .then_some(value)
        .ok_or_else(|| {
            anyhow!(
                "--commission-bps must be between {MIN_VALIDATOR_COMMISSION_BPS} and {MAX_VALIDATOR_COMMISSION_BPS} in {VALIDATOR_COMMISSION_STEP_BPS}-basis-point steps"
            )
        })
}

fn consensus_key_path(account: u32, index: u32) -> Result<DerivationPath> {
    if index < MIN_CONSENSUS_KEY_INDEX {
        bail!(
            "--consensus-key-index must be in the reserved validator range {MIN_CONSENSUS_KEY_INDEX}..={DEFAULT_CONSENSUS_KEY_INDEX}"
        );
    }
    DerivationPath::new(account, AddressBranch::Change, index)
        .map_err(|_| anyhow!("--consensus-key-index is outside the supported range"))
}

fn heartbeat_fee_key_path(account: u32, index: u32) -> Result<DerivationPath> {
    if !(MIN_HEARTBEAT_FEE_KEY_INDEX..=DEFAULT_HEARTBEAT_FEE_KEY_INDEX).contains(&index) {
        bail!(
            "--heartbeat-fee-key-index must be in the reserved heartbeat range {MIN_HEARTBEAT_FEE_KEY_INDEX}..={DEFAULT_HEARTBEAT_FEE_KEY_INDEX}"
        );
    }
    DerivationPath::new(account, AddressBranch::Change, index)
        .map_err(|_| anyhow!("--heartbeat-fee-key-index is outside the supported range"))
}

pub(crate) fn export_validator_key(
    wallet: &Wallet,
    account: u32,
    consensus_key_index: u32,
    key_file: &std::path::Path,
    key_password: &[u8],
    format: Format,
) -> Result<()> {
    let derivation = consensus_key_path(account, consensus_key_index)?;
    let public_key = wallet.public_key_at(derivation)?;
    wallet.export_validator_key(key_file, key_password, derivation)?;
    output::print(
        format,
        &Doc::new()
            .put("validator_key_file", key_file.display().to_string())
            .put("consensus_public_key", hex::encode(public_key.as_bytes()))
            .put("account", account)
            .put("consensus_key_index", consensus_key_index),
    );
    Ok(())
}

pub(crate) fn export_heartbeat_fee_key(
    wallet: &Wallet,
    account: u32,
    heartbeat_fee_key_index: u32,
    key_file: &std::path::Path,
    key_password: &[u8],
    network: AddressNetwork,
    format: Format,
) -> Result<()> {
    let derivation = heartbeat_fee_key_path(account, heartbeat_fee_key_index)?;
    let public_key = wallet.public_key_at(derivation)?;
    let address = wallet.address_at(derivation)?.to_text(network);
    wallet.export_heartbeat_fee_key(key_file, key_password, derivation)?;
    output::print(
        format,
        &Doc::new()
            .put("heartbeat_fee_key_file", key_file.display().to_string())
            .put("heartbeat_fee_address", address)
            .put("fee_public_key", hex::encode(public_key.as_bytes()))
            .put("account", account)
            .put("heartbeat_fee_key_index", heartbeat_fee_key_index),
    );
    Ok(())
}

/// Reads an exported validator signing key and prints only its public key.
pub(crate) fn check_validator_key(
    key_file: &std::path::Path,
    key_password: &[u8],
    format: Format,
) -> Result<()> {
    let seed = tenrai_auth::read_validator_key(key_file, key_password).map_err(|error| {
        anyhow!(
            "cannot read the validator key {}: {error}",
            key_file.display()
        )
    })?;
    output::print(
        format,
        &Doc::new()
            .put("validator_key_file", key_file.display().to_string())
            .put(
                "consensus_public_key",
                hex::encode(seed.public_key().as_bytes()),
            ),
    );
    Ok(())
}

/// Reads an exported heartbeat fee key and prints only the address it pays from.
pub(crate) fn check_heartbeat_fee_key(
    key_file: &std::path::Path,
    key_password: &[u8],
    network: AddressNetwork,
    format: Format,
) -> Result<()> {
    let seed = tenrai_auth::read_heartbeat_fee_key(key_file, key_password).map_err(|error| {
        anyhow!(
            "cannot read the heartbeat fee key {}: {error}",
            key_file.display()
        )
    })?;
    let public_key = seed.public_key();
    let address = Address::new(SpendLock::for_mldsa65(public_key.as_bytes())).to_text(network);
    output::print(
        format,
        &Doc::new()
            .put("heartbeat_fee_key_file", key_file.display().to_string())
            .put("heartbeat_fee_address", address)
            .put("fee_public_key", hex::encode(public_key.as_bytes())),
    );
    Ok(())
}

pub(crate) async fn stake_step(
    session: &Session,
    rules: &Rules,
    validator: &str,
    amount: &str,
    fee: &str,
) -> Result<Step> {
    let validator = parse_id(validator, "--validator")?;
    let amount = parse_stake_amount(amount)?;
    let minimum = session
        .service
        .validators(None)
        .await?
        .minimum_delegation
        .atoms();
    if amount < minimum {
        bail!("the minimum stake is {}", trai(minimum));
    }
    let detail = session.service.validator(validator).await?;
    if detail.validator.state != ValidatorState::Eligible {
        bail!(
            "validator {} does not accept new stake while it is {}",
            validator.to_hex(),
            validator_state(detail.validator.state)
        );
    }
    if !detail.validator.accepting_delegations {
        bail!("no delegation slots are available for this validator");
    }
    let owner = session.account.primary(session.wallet.get()?)?;
    let policy = transfer::fee_policy(session, rules, fee).await?;
    let change = session.change_target()?;
    let request = Request {
        coins: &[],
        payments: Vec::new(),
        reserved: amount,
        released: 0,
        change: change.lock,
        policy,
        payload: Vec::new(),
        operation: Some(bond(validator, owner.lock, owner.lock, amount)),
        valid_from: rules.finalized_height,
        sweep: None,
        subtract_fee: false,
    };
    let planned = transfer::plan_spend(session, rules, &request).await?;
    let outgoing = Outgoing {
        kind: "stake",
        sent: amount,
        signers: OperationSigners::owner(owner.path, owner.lock),
        details: vec![
            ("validator", validator.to_hex()),
            ("stake", trai(amount)),
            ("owner_and_rewards", owner.address.clone()),
        ],
        request: None,
    };
    Ok((planned, outgoing))
}

pub(crate) async fn leave_step(
    session: &Session,
    rules: &Rules,
    position: &str,
    leave: Leave,
    fee: &str,
) -> Result<Step> {
    let id = parse_id(position, "--position")?;
    let (position, owner) = owned_position(session, id).await?;
    let (native_operation, released, kind) = match leave {
        Leave::Unbond if position.kind == StakePositionKindName::SelfBond => {
            bail!("A self-bond requires a validator exit, which also unbonds all delegations.")
        }
        Leave::Unbond if position.state == StakePositionState::Bonded => {
            (unbond(id, position.position_nonce), 0, "unstake")
        }
        Leave::Withdraw if position.state == StakePositionState::Withdrawable => (
            withdraw(id, position.position_nonce),
            position.principal.atoms(),
            "withdraw",
        ),
        Leave::Unbond => bail!(
            "position {} is {}, so it cannot start unbonding",
            id.to_hex(),
            position_state(position.state)
        ),
        Leave::Withdraw => bail!(
            "position {} is {}; it can be withdrawn once it is withdrawable{}",
            id.to_hex(),
            position_state(position.state),
            position
                .withdrawable_after_height
                .map(|height| format!(" after cut {height}"))
                .unwrap_or_default()
        ),
    };
    let policy = transfer::fee_policy(session, rules, fee).await?;
    let change = session.change_target()?;
    let request = Request {
        coins: &[],
        payments: Vec::new(),
        reserved: 0,
        released,
        change: change.lock,
        policy,
        payload: Vec::new(),
        operation: Some(native_operation),
        valid_from: rules.finalized_height,
        sweep: None,
        subtract_fee: false,
    };
    let planned = transfer::plan_spend(session, rules, &request).await?;
    let mut details = vec![
        ("position", id.to_hex()),
        ("principal", trai(position.principal.atoms())),
    ];
    if leave == Leave::Unbond {
        details.push(("unbonding", unbonding_period(session, &owner.address).await));
    }
    let outgoing = Outgoing {
        kind,
        sent: 0,
        signers: OperationSigners::owner(owner.path, owner.lock),
        details,
        request: None,
    };
    Ok((planned, outgoing))
}

pub(crate) async fn stake(
    session: &mut Session,
    operation: &OperationLock,
    validator: &str,
    amount: &str,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let (planned, outgoing) = stake_step(session, &rules, validator, amount, &submit.fee).await?;
    transfer::complete(
        session, &rules, &planned, outgoing, submit, format, operation,
    )
    .await
}

pub(crate) async fn leave(
    session: &mut Session,
    operation: &OperationLock,
    position: &str,
    leave: Leave,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let rules = transfer::rules(session).await?;
    let (planned, outgoing) = leave_step(session, &rules, position, leave, &submit.fee).await?;
    transfer::complete(
        session, &rules, &planned, outgoing, submit, format, operation,
    )
    .await
}

async fn unbonding_period(session: &Session, owner: &str) -> String {
    match session.service.unbonding(owner).await {
        Ok(unbonding) => format!(
            "withdrawable about {} after this transaction is final ({} cuts)",
            duration(unbonding.estimated_unbonding_millis),
            unbonding.unbonding_delay_cuts
        ),
        Err(_) => "the unbonding period starts once this transaction is final".to_owned(),
    }
}

fn withdrawal_wait(position: &StakePositionView) -> Option<String> {
    let cuts = position.cuts_until_withdrawable?;
    let millis = position.estimated_millis_until_withdrawable?;
    Some(match (cuts, position.state) {
        (0, _) => "now".to_owned(),
        (_, StakePositionState::ExitRequested) => format!(
            "about {} (expected, once the exit request is released)",
            duration(millis)
        ),
        _ => format!("about {}", duration(millis)),
    })
}

pub(crate) async fn positions_doc(session: &Session) -> Result<Doc> {
    let positions = session.account.positions(&session.service).await?;
    let total = |states: &[StakePositionState]| {
        trai(
            positions
                .iter()
                .filter(|position| states.contains(&position.state))
                .map(|position| position.principal.atoms())
                .sum(),
        )
    };
    let rows = positions
        .iter()
        .map(|position| position_row(session, position))
        .collect();
    Ok(Doc::new()
        .put("finalized_height", session.tip())
        .put("bonded", total(&[StakePositionState::Bonded]))
        .put(
            "unbonding",
            total(&[
                StakePositionState::ExitRequested,
                StakePositionState::Unbonding,
            ]),
        )
        .put("withdrawable", total(&[StakePositionState::Withdrawable]))
        .list("positions", rows))
}

pub(crate) async fn positions(session: &Session, format: Format) -> Result<()> {
    output::print(format, &positions_doc(session).await?);
    Ok(())
}

fn position_row(session: &Session, position: &StakePositionView) -> Doc {
    let kind = match position.kind {
        StakePositionKindName::SelfBond => "self_bond",
        StakePositionKindName::Delegated => "delegated",
    };
    Doc::new()
        .put("position", position.position_id.to_hex())
        .put("validator", position.validator_id.to_hex())
        .put("principal", trai(position.principal.atoms()))
        .put("state", position_state(position.state))
        .put("kind", kind)
        .put(
            "owned",
            session.account.owned(&position.owner_address).is_some(),
        )
        .put("owner", position.owner_address.clone())
        .put("rewards_to", position.reward_address.clone())
        .put("nonce", position.position_nonce)
        .put("withdrawable_after", position.withdrawable_after_height)
        .put("cuts_until_withdrawable", position.cuts_until_withdrawable)
        .put("withdrawable_in", withdrawal_wait(position))
}

pub(crate) async fn validators(service: &Service, format: Format) -> Result<()> {
    output::print(format, &validators_doc(service).await?);
    Ok(())
}

pub(crate) async fn validators_doc(service: &Service) -> Result<Doc> {
    let mut rows = Vec::new();
    let mut cursor: Option<String> = None;
    let mut first = None;
    for _ in 0..MAX_VALIDATOR_PAGES {
        let page = service.validators(cursor.as_deref()).await?;
        first.get_or_insert((
            page.finalized_height,
            page.total_bonded.atoms(),
            page.minimum_delegation.atoms(),
        ));
        rows.extend(page.validators.iter().map(validator_row));
        match page.next_cursor {
            Some(next) => cursor = Some(next.into_inner()),
            None => break,
        }
    }
    let (height, bonded, minimum) = first.unwrap_or_default();
    Ok(Doc::new()
        .put("finalized_height", height)
        .put("total_bonded", trai(bonded))
        .put("minimum_stake", trai(minimum))
        .list("validators", rows))
}

fn validator_row(validator: &tenrai_client_api::ValidatorView) -> Doc {
    let row = Doc::new()
        .put("validator", validator.validator_id.to_hex())
        .put("state", validator_state(validator.state))
        .put("is_active", validator.is_active)
        .put("accepting_delegations", validator.accepting_delegations)
        .put("positions", validator.live_positions)
        .put("owner", validator.owner_address.clone())
        .put("commission_bps", validator.commission_bps);
    let row = match validator.pending_commission {
        Some(pending) => row.doc(
            "pending_commission",
            Doc::new()
                .put("bps", pending.bps)
                .put("activate_after_epoch", pending.activate_after_epoch)
                .put("activate_after_height", pending.activate_after_height),
        ),
        None => row.put("pending_commission", Value::Null),
    };
    match &validator.pending_endpoint {
        Some(pending) => row.doc(
            "pending_endpoint",
            Doc::new()
                .put("overlay_endpoint_hex", pending.overlay_endpoint_hex.clone())
                .put("activate_after_epoch", pending.activate_after_epoch)
                .put("activate_after_height", pending.activate_after_height),
        ),
        None => row.put("pending_endpoint", Value::Null),
    }
}

pub(crate) const fn position_state(state: StakePositionState) -> &'static str {
    match state {
        StakePositionState::Bonded => "bonded",
        StakePositionState::ExitRequested => "exit_requested",
        StakePositionState::Unbonding => "unbonding",
        StakePositionState::Withdrawable => "withdrawable",
    }
}

pub(crate) const fn validator_state(state: ValidatorState) -> &'static str {
    match state {
        ValidatorState::Eligible => "eligible",
        ValidatorState::ExitRequested => "exit_requested",
    }
}

#[cfg(test)]
mod tests;
