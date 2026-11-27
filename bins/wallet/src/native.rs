use crate::{
    Online, Submit, follow, net,
    offline::parse_branch,
    output::{self, Doc, Format, trai},
    session::{OperationLock, Session, now_millis},
    store::{read_bounded, write_new},
    transfer,
};
use anyhow::{Result, anyhow, bail};
use clap::{Subcommand, ValueEnum};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use tenrai_client_api::{ApiVersion, FinalizedUtxoProofRequest, OutPointDto, UtxoPageAnchor};
use tenrai_primitives::{
    Address, AddressNetwork, AuthProfile, MAX_NATIVE_LOCK_DESCRIPTOR_BYTES,
    MAX_NATIVE_PREIMAGE_BYTES, NativeBranch, NativeLock, SpendLock,
    params::consensus::{MAX_TRANSACTION_VALIDITY_CUTS, MAX_WIRE_BYTES},
};
use tenrai_wallet::{
    DerivationPath, NativeCoin, NativeSweepRequest, Sent, build_native_sweep, load_finalized_utxos,
    sign_native_sweep,
};
use tenrai_wire::OutPoint;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Kind {
    Timelock,
    Hashlock,
    Htlc,
}

#[derive(Subcommand, Clone, Debug)]
pub(crate) enum Command {
    /// Register, inspect or cancel opt-in automatic HTLC refunds
    RefundWatch {
        #[command(subcommand)]
        command: crate::refund_watch::Command,
    },
    /// Save a public conditional-lock descriptor; keep it with the wallet backup
    Create {
        #[arg(long, value_enum)]
        kind: Kind,
        /// Direct ML-DSA-65 recipient address (claim address for an HTLC)
        #[arg(long)]
        owner: String,
        #[arg(long)]
        refund: Option<String>,
        /// Lower-case SHA-256 digest, shared unchanged with the other swap chain
        #[arg(long)]
        hash: Option<String>,
        /// Finalized-cut height, never a local-clock timestamp
        #[arg(long)]
        height: Option<u64>,
        #[arg(long)]
        descriptor: PathBuf,
    },
    Inspect {
        #[arg(long)]
        descriptor: PathBuf,
    },
    /// Validate and save an externally supplied canonical descriptor
    Import {
        #[arg(long)]
        descriptor_hex: String,
        #[arg(long)]
        descriptor: PathBuf,
    },
    /// Redeem finalized conditional outputs to one destination
    Sweep {
        #[command(flatten)]
        online: Online,
        #[command(flatten)]
        submit: Submit,
        #[arg(long)]
        descriptor: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long, default_value = "claim")]
        spend_branch: String,
        #[arg(long, default_value = "receive")]
        key_branch: String,
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// Raw secret bytes; avoid placing a secret directly in shell history
        #[arg(long)]
        preimage_file: Option<PathBuf>,
        #[arg(long)]
        valid_from: Option<u64>,
        #[arg(long)]
        valid_until: Option<u64>,
        #[arg(long, default_value_t = 8)]
        max_inputs: usize,
        /// Redeem this exact funding output without scanning other outputs at its address
        #[arg(long, value_name = "TXID:VOUT")]
        outpoint: Option<String>,
        /// Also save the signed wire transaction to a new file
        #[arg(long)]
        wire: Option<PathBuf>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DescriptorParams {
    pub(crate) descriptor_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SweepParams {
    pub(crate) descriptor_hex: String,
    pub(crate) to: String,
    #[serde(default = "claim_branch")]
    pub(crate) spend_branch: String,
    #[serde(default = "receive_branch")]
    pub(crate) key_branch: String,
    #[serde(default)]
    pub(crate) index: u32,
    #[serde(default)]
    pub(crate) preimage_hex: String,
    #[serde(default)]
    pub(crate) valid_from: Option<u64>,
    #[serde(default)]
    pub(crate) valid_until: Option<u64>,
    #[serde(default = "default_max_inputs")]
    pub(crate) max_inputs: usize,
    #[serde(default)]
    pub(crate) outpoint: Option<OutPointDto>,
    #[serde(default = "normal_fee")]
    pub(crate) fee: String,
    #[serde(default)]
    pub(crate) dry_run: bool,
}

fn claim_branch() -> String {
    "claim".into()
}
fn receive_branch() -> String {
    "receive".into()
}
fn normal_fee() -> String {
    "normal".into()
}
const fn default_max_inputs() -> usize {
    8
}

pub(crate) async fn run(command: Command, format: Format) -> Result<()> {
    match command {
        Command::RefundWatch { command } => crate::refund_watch::run(command, format).await?,
        Command::Create {
            kind,
            owner,
            refund,
            hash,
            height,
            descriptor,
        } => {
            let lock = create_descriptor(
                kind,
                &owner,
                refund.as_deref(),
                hash.as_deref(),
                height,
                net::address(),
            )?;
            write_descriptor(&descriptor, &lock)?;
            output::print(format, &descriptor_doc(&lock, net::address()));
        }
        Command::Inspect { descriptor } => {
            output::print(
                format,
                &descriptor_doc(&read_descriptor(&descriptor)?, net::address()),
            );
        }
        Command::Import {
            descriptor_hex,
            descriptor,
        } => {
            let lock = parse_descriptor(&descriptor_hex)?;
            write_descriptor(&descriptor, &lock)?;
            output::print(format, &descriptor_doc(&lock, net::address()));
        }
        Command::Sweep {
            online,
            submit,
            descriptor,
            to,
            spend_branch,
            key_branch,
            index,
            preimage_file,
            valid_from,
            valid_until,
            max_inputs,
            outpoint,
            wire,
        } => {
            if submit.wait && submit.dry_run {
                bail!("--wait requires submission");
            }
            let lock = read_descriptor(&descriptor)?;
            let preimage = preimage_file
                .as_deref()
                .map(|path| read_bounded(path, MAX_NATIVE_PREIMAGE_BYTES, "native preimage"))
                .transpose()?
                .unwrap_or_default();
            let mut session = Session::open(&online).await?;
            let operation = session.begin(false).await?;
            let params = SweepParams {
                descriptor_hex: hex::encode(lock.canonical_bytes()),
                to,
                spend_branch,
                key_branch,
                index,
                preimage_hex: hex::encode(preimage),
                valid_from,
                valid_until,
                max_inputs,
                outpoint: outpoint.as_deref().map(parse_outpoint).transpose()?,
                fee: submit.fee,
                dry_run: submit.dry_run,
            };
            let (document, id) = sweep(&mut session, &operation, params, wire.as_deref()).await?;
            output::print(format, &document);
            if submit.wait {
                follow::wait(&session.service, id, format).await?;
            }
        }
    }
    Ok(())
}

pub(crate) fn inspect_rpc(params: DescriptorParams, network: AddressNetwork) -> Result<Doc> {
    Ok(descriptor_doc(
        &parse_descriptor(&params.descriptor_hex)?,
        network,
    ))
}

pub(crate) fn parse_descriptor(value: &str) -> Result<NativeLock> {
    if value.len() > 2 * MAX_NATIVE_LOCK_DESCRIPTOR_BYTES || value != value.to_ascii_lowercase() {
        bail!("native descriptor must be bounded lower-case hexadecimal");
    }
    Ok(NativeLock::from_bytes(&hex::decode(value)?)?)
}

fn read_descriptor(path: &Path) -> Result<NativeLock> {
    Ok(NativeLock::from_bytes(&read_bounded(
        path,
        MAX_NATIVE_LOCK_DESCRIPTOR_BYTES,
        "native descriptor",
    )?)?)
}

pub(crate) fn parse_outpoint(value: &str) -> Result<OutPointDto> {
    let (transaction, index) = value
        .split_once(':')
        .ok_or_else(|| anyhow!("--outpoint must be TXID:VOUT"))?;
    if transaction.len() != 96
        || transaction != transaction.to_ascii_lowercase()
        || index.is_empty()
        || (index.len() > 1 && index.starts_with('0'))
        || !index.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("--outpoint requires a lower-case transaction ID and canonical output index");
    }
    Ok(OutPointDto {
        transaction_id: tenrai_client_api::Hash384Hex::new(tenrai_primitives::Hash384::from_hex(
            transaction,
        )?),
        output_index: index.parse::<u32>()?,
    })
}

fn write_descriptor(path: &Path, descriptor: &NativeLock) -> Result<()> {
    descriptor.validate()?;
    write_new(
        path,
        &descriptor.canonical_bytes(),
        MAX_NATIVE_LOCK_DESCRIPTOR_BYTES,
        "native descriptor",
    )
}

fn direct_owner(text: &str, network: AddressNetwork) -> Result<SpendLock> {
    let lock = transfer::recipient(text, network)?.lock();
    if lock.auth_profile() != AuthProfile::MlDsa65 {
        bail!("native V1 owners must be direct ML-DSA-65 addresses");
    }
    Ok(lock)
}

fn create_descriptor(
    kind: Kind,
    owner: &str,
    refund: Option<&str>,
    hash: Option<&str>,
    height: Option<u64>,
    network: AddressNetwork,
) -> Result<NativeLock> {
    let owner = direct_owner(owner, network)?;
    let digest = || -> Result<[u8; 32]> {
        let value = hash.ok_or_else(|| anyhow!("this lock requires --hash"))?;
        if value.len() != 64 || value != value.to_ascii_lowercase() {
            bail!("--hash must contain 64 lower-case SHA-256 hexadecimal characters");
        }
        hex::decode(value)?
            .try_into()
            .map_err(|_| anyhow!("invalid SHA-256 hash"))
    };
    let lock = match kind {
        Kind::Timelock => {
            if refund.is_some() || hash.is_some() {
                bail!("a timelock accepts owner and height only");
            }
            NativeLock::Timelock {
                owner,
                not_before_height: height.ok_or_else(|| anyhow!("a timelock requires --height"))?,
            }
        }
        Kind::Hashlock => {
            if refund.is_some() || height.is_some() {
                bail!("a hashlock accepts owner and hash only");
            }
            NativeLock::Hashlock {
                owner,
                hash: digest()?,
            }
        }
        Kind::Htlc => NativeLock::Htlc {
            claim: owner,
            refund: direct_owner(
                refund.ok_or_else(|| anyhow!("an HTLC requires --refund"))?,
                network,
            )?,
            hash: digest()?,
            refund_height: height.ok_or_else(|| anyhow!("an HTLC requires --height"))?,
        },
    };
    lock.validate()?;
    Ok(lock)
}

pub(crate) fn descriptor_doc(descriptor: &NativeLock, network: AddressNetwork) -> Doc {
    let doc = Doc::new()
        .put("descriptor_version", 1)
        .put("lock_profile", 3)
        .put("address", Address::new(descriptor.lock()).to_text(network))
        .put("lock", hex::encode(descriptor.lock().as_bytes()))
        .put("descriptor_hex", hex::encode(descriptor.canonical_bytes()));
    match descriptor {
        NativeLock::Timelock {
            owner,
            not_before_height,
        } => doc
            .put("kind", "timelock")
            .put("owner", Address::new(*owner).to_text(network))
            .put("not_before_height", *not_before_height),
        NativeLock::Hashlock { owner, hash } => doc
            .put("kind", "hashlock")
            .put("owner", Address::new(*owner).to_text(network))
            .put("hash", hex::encode(hash)),
        NativeLock::Htlc {
            claim,
            refund,
            hash,
            refund_height,
        } => doc
            .put("kind", "htlc")
            .put("claim", Address::new(*claim).to_text(network))
            .put("refund", Address::new(*refund).to_text(network))
            .put("hash", hex::encode(hash))
            .put("refund_height", *refund_height),
    }
}

pub(crate) async fn sweep(
    session: &mut Session,
    operation: &OperationLock,
    params: SweepParams,
    wire: Option<&Path>,
) -> Result<(Doc, tenrai_primitives::Hash384)> {
    session.ensure_public_coins_current()?;
    let permit = session.wallet.permit()?;
    let descriptor = parse_descriptor(&params.descriptor_hex)?;
    let branch = match params.spend_branch.as_str() {
        "claim" => NativeBranch::Claim,
        "refund" => NativeBranch::Refund,
        _ => bail!("spend_branch must be claim or refund"),
    };
    if params.preimage_hex.len() > 2 * MAX_NATIVE_PREIMAGE_BYTES {
        bail!("native preimage exceeds its protocol bound");
    }
    let preimage = hex::decode(&params.preimage_hex)?;
    let path = DerivationPath::new(
        session.account.account(),
        parse_branch(&params.key_branch)?,
        params.index,
    )?;
    let destination = transfer::recipient(&params.to, session.network())?.lock();
    let manifest = session.service.manifest().await?;
    permit.check()?;
    let rules = transfer::rules_from_manifest(&manifest, &session.info)?;
    let limits = manifest.wire_limits()?;
    let limit = params
        .max_inputs
        .min(limits.max_inputs as usize)
        .min(limits.max_witnesses as usize)
        .min(limits.max_signature_checks as usize);
    if limit == 0 {
        bail!("max_inputs must permit at least one native output");
    }
    let reserved = session.reserved();
    let (coins, has_more) = if let Some(outpoint) = params.outpoint {
        let selected = OutPoint {
            transaction_id: outpoint.transaction_id.hash(),
            output_index: outpoint.output_index,
        };
        if reserved.contains(&selected) {
            bail!("the selected native output is reserved by a pending transaction");
        }
        let records = session
            .service
            .finalized_utxo_records(&FinalizedUtxoProofRequest {
                api_version: ApiVersion::V1,
                anchor: manifest.finalized,
                outpoints: vec![outpoint],
            })
            .await?;
        permit.check()?;
        let record = records
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("the selected native output proof is missing"))?;
        if record.outpoint() != selected || record.lock() != descriptor.lock() {
            bail!("the selected funding output does not belong to this native descriptor");
        }
        (
            vec![NativeCoin {
                outpoint: selected,
                amount: record.amount(),
                lock: record.lock(),
                created_height: record.created_finalized_height(),
                descriptor,
                branch,
                preimage: preimage.clone(),
                path,
            }],
            None,
        )
    } else {
        let source = Address::new(descriptor.lock()).to_text(rules.network);
        let anchor = UtxoPageAnchor {
            height: manifest.finalized.height,
            cut_id: manifest.finalized.cut_id,
            state_root: manifest.finalized.state_root,
        };
        let snapshot =
            load_finalized_utxos(&session.service, &source, manifest.network, Some(anchor)).await?;
        permit.check()?;
        let mut eligible = snapshot.records.into_iter().filter(|record| {
            !reserved.contains(&OutPoint {
                transaction_id: record.outpoint.transaction_id.hash(),
                output_index: record.outpoint.output_index,
            })
        });
        let coins = eligible
            .by_ref()
            .take(limit)
            .map(|record| NativeCoin {
                outpoint: OutPoint {
                    transaction_id: record.outpoint.transaction_id.hash(),
                    output_index: record.outpoint.output_index,
                },
                amount: record.amount.atoms(),
                lock: descriptor.lock(),
                created_height: record.created_finalized_height,
                descriptor,
                branch,
                preimage: preimage.clone(),
                path,
            })
            .collect::<Vec<_>>();
        (coins, Some(!snapshot.complete || eligible.next().is_some()))
    };
    let from = params.valid_from.unwrap_or(
        rules
            .finalized_height
            .checked_add(1)
            .ok_or_else(|| anyhow!("finalized height overflow"))?,
    );
    let default_until = from
        .checked_add(MAX_TRANSACTION_VALIDITY_CUTS - 1)
        .ok_or_else(|| anyhow!("validity height overflow"))?;
    let default_until = match (descriptor, branch) {
        (NativeLock::Htlc { refund_height, .. }, NativeBranch::Claim) => {
            default_until.min(refund_height - 1)
        }
        _ => default_until,
    };
    let until = params.valid_until.unwrap_or(default_until);
    let policy = transfer::fee_policy(session, &rules, &params.fee).await?;
    permit.check()?;
    let plan = build_native_sweep(
        &rules,
        &NativeSweepRequest {
            coins: &coins,
            destination,
            policy,
            valid_from: from,
            valid_until: until,
            payload: vec![],
        },
    )?;
    let signed = sign_native_sweep(&rules, &plan, session.wallet.get()?)?;
    permit.check()?;
    let amount = plan.body().outputs()[0].amount;
    let document = descriptor_doc(&descriptor, rules.network)
        .put("transaction", signed.id.to_hex())
        .put("to", params.to)
        .put("amount", trai(amount))
        .put("fee", trai(plan.fee()))
        .put("mass", plan.mass())
        .put("inputs", coins.len())
        .put("has_more_outputs", has_more)
        .put(
            "selection",
            if params.outpoint.is_some() {
                "explicit_outpoint"
            } else {
                "address_scan"
            },
        )
        .put("valid_from", from)
        .put("valid_until", until)
        .put("spend_branch", params.spend_branch)
        .put("submitted", !params.dry_run);
    permit.check()?;
    session.remember(
        vec![Sent {
            transaction_id: signed.id,
            chain_id: rules.chain_id(),
            account: session.account.account(),
            kind: "native_sweep".into(),
            spends: coins.iter().map(|coin| coin.outpoint).collect(),
            sent: amount,
            fee: plan.fee(),
            change: vec![],
            valid_until: until,
            created_at_millis: now_millis(),
            wire: signed.bytes.clone(),
        }],
        operation,
    )?;
    if let Some(path) = wire {
        write_new(
            path,
            &signed.bytes,
            MAX_WIRE_BYTES,
            "signed native transaction",
        )?;
    }
    if params.dry_run {
        return Ok((
            document.put("wire_hex", hex::encode(&signed.bytes)),
            signed.id,
        ));
    }
    crate::ready::before_sending(&session.service, session.sync_wait).await?;
    permit.check()?;
    match session.service.submit(&signed.bytes).await {
        Ok(receipt) if receipt.transaction_id.hash() == signed.id => {}
        Err(error) if error.is_already_pooled() => {}
        Ok(_) => {
            return Err(anyhow!("the service acknowledged a different transaction")
                .context(transfer::OutcomeUnknown));
        }
        Err(error) => return Err(anyhow::Error::from(error).context(transfer::OutcomeUnknown)),
    }
    Ok((document, signed.id))
}

#[cfg(test)]
mod tests;
