use crate::{
    Endpoint, Vault, connect, net,
    offline::parse_branch,
    output::{self, Doc, Format, trai},
    secrets,
    store::{read_bounded, write_new},
    transfer,
};
use anyhow::{Result, anyhow, bail};
use std::{collections::BTreeSet, io::IsTerminal, path::Path};
use tenrai_client_api::{AdmissionAnchor, NodeInfo, TransactionManifest, UtxoPageAnchor};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, ThresholdDescriptor,
};
use tenrai_wallet::{
    DerivationPath, FinalizedMultisigCoin, MAX_MULTISIG_CONSOLIDATION_INPUTS,
    MAX_MULTISIG_DESCRIPTOR_BYTES, MAX_MULTISIG_PACKAGE_BYTES, MultisigCoin,
    MultisigConsolidationRequest, MultisigPackage, MultisigPaymentRequest, MultisigWitnessProfile,
    RegisteredKeyAvailability, Rules, build_multisig_consolidation_package,
    build_payment_package_with_profile, decode_multisig_descriptor, encode_multisig_descriptor,
    load_finalized_utxos,
};
use tenrai_wire::OutPoint;

const MULTISIG_SNAPSHOT_ATTEMPTS: usize = 5;

pub(crate) struct Member<'a> {
    pub(crate) account: u32,
    pub(crate) branch: &'a str,
    pub(crate) index: u32,
}

impl Member<'_> {
    fn path(&self) -> Result<DerivationPath> {
        Ok(DerivationPath::new(
            self.account,
            parse_branch(self.branch)?,
            self.index,
        )?)
    }
}

pub(crate) fn member(vault: &Vault, key: Member<'_>, format: Format) -> Result<()> {
    let wallet = secrets::open_wallet(vault)?;
    let path = key.path()?;
    let branch = key.branch;
    let public_key = wallet.public_key_at(path)?.to_bytes();
    output::print(
        format,
        &Doc::new()
            .put("public_key", hex::encode(public_key))
            .put("lock", hex::encode(wallet.lock_at(path)?.as_bytes()))
            .put("account", path.account())
            .put("branch", branch)
            .put("index", path.index()),
    );
    Ok(())
}

pub(crate) fn create(
    threshold: u8,
    member_keys: &[String],
    descriptor_path: &Path,
    format: Format,
) -> Result<()> {
    let network = net::address();
    let mut members = Vec::with_capacity(member_keys.len());
    for value in member_keys {
        members.push(parse_member_key(value)?);
    }
    let descriptor = ThresholdDescriptor::new(threshold, members)
        .map_err(|_| anyhow!("--threshold and --member-public-key must form 2-of-3 or 3-of-5"))?;
    write_new(
        descriptor_path,
        &encode_multisig_descriptor(&descriptor)?,
        MAX_MULTISIG_DESCRIPTOR_BYTES,
        "descriptor",
    )?;
    output::print(
        format,
        &descriptor_doc(&descriptor, network)
            .put("descriptor", descriptor_path.display().to_string()),
    );
    Ok(())
}

pub(crate) fn inspect_descriptor(descriptor_path: &Path, format: Format) -> Result<()> {
    let network = net::address();
    let descriptor = read_descriptor(descriptor_path)?;
    output::print(
        format,
        &descriptor_doc(&descriptor, network)
            .put("descriptor", descriptor_path.display().to_string()),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn build(
    endpoint: &Endpoint,
    descriptor_path: &Path,
    package_path: &Path,
    recipients: &[String],
    change: &str,
    fee: &str,
    payload: Vec<u8>,
    format: Format,
) -> Result<()> {
    let descriptor = read_descriptor(descriptor_path)?;
    let connected = connect::connect(endpoint, None).await?;
    let snapshot =
        finalized_multisig_snapshot(&connected.service, &connected.info, &descriptor).await?;
    if !snapshot.complete {
        bail!(
            "the multisig address has more finalized outputs than the bounded scan reads; build a consolidation package first"
        );
    }
    let rules = snapshot.rules;
    let coins = snapshot
        .coins
        .iter()
        .map(|coin| MultisigCoin {
            outpoint: coin.outpoint,
            amount: coin.amount,
        })
        .collect::<Vec<_>>();
    if coins.is_empty() {
        bail!("the multisig address has no finalized outputs");
    }
    let (payments, recipient_payloads) =
        transfer::batch_recipients(recipients, rules.network, rules.max_outputs())?;
    let payload = transfer::batch_payload(payload, &recipient_payloads)?;
    let amount = transfer::payment_total(&payments)?;
    let recipient_count = payments.len();
    let change = transfer::recipient(change, rules.network)?;
    let policy = transfer::fee_policy_for_service(&connected.service, &rules, fee).await?;
    let witness_profile = preferred_witness_profile(
        &connected.service,
        &descriptor,
        rules.network,
        snapshot.anchor,
    )
    .await;
    let planned = build_payment_package_with_profile(
        &rules,
        &MultisigPaymentRequest {
            descriptor: &descriptor,
            coins: &coins,
            payments,
            change: change.lock(),
            policy,
            payload,
            valid_from: rules.finalized_height,
        },
        witness_profile,
    )?;
    write_new(
        package_path,
        &planned.package.canonical_bytes()?,
        MAX_MULTISIG_PACKAGE_BYTES,
        "package",
    )?;
    output::print(
        format,
        &package_doc(&planned.package, rules.network)
            .put("package", package_path.display().to_string())
            .put("fee", trai(planned.fee))
            .put("mass", planned.mass)
            .put("recipients", recipient_count)
            .put("amount", trai(amount)),
    );
    Ok(())
}

pub(crate) async fn consolidate_build(
    endpoint: &Endpoint,
    descriptor_path: &Path,
    package_path: &Path,
    fee: &str,
    max_inputs: usize,
    format: Format,
) -> Result<()> {
    if !(2..=MAX_MULTISIG_CONSOLIDATION_INPUTS).contains(&max_inputs) {
        bail!(
            "--max-inputs must be between 2 and {MAX_MULTISIG_CONSOLIDATION_INPUTS} for an offline threshold consolidation"
        );
    }
    let descriptor = read_descriptor(descriptor_path)?;
    let connected = connect::connect(endpoint, None).await?;
    let snapshot =
        finalized_multisig_snapshot(&connected.service, &connected.info, &descriptor).await?;
    let policy = transfer::fee_policy_for_service(&connected.service, &snapshot.rules, fee).await?;
    let witness_profile = preferred_witness_profile(
        &connected.service,
        &descriptor,
        snapshot.rules.network,
        snapshot.anchor,
    )
    .await;
    let planned = build_multisig_consolidation_package(
        &snapshot.rules,
        &MultisigConsolidationRequest {
            descriptor: &descriptor,
            coins: &snapshot.coins,
            policy,
            witness_profile,
            valid_from: snapshot.rules.finalized_height,
            max_inputs,
        },
    )?;
    write_new(
        package_path,
        &planned.package.canonical_bytes()?,
        MAX_MULTISIG_PACKAGE_BYTES,
        "package",
    )?;
    output::print(
        format,
        &package_doc(&planned.package, snapshot.rules.network)
            .put("package", package_path.display().to_string())
            .put("fee", trai(planned.fee))
            .put("mass", planned.mass)
            .put("finalized_height", snapshot.anchor.height)
            .put("utxo_scan_complete", snapshot.complete)
            .put("scanned_outputs", snapshot.coins.len()),
    );
    Ok(())
}

fn member_key_addresses(descriptor: &ThresholdDescriptor, network: AddressNetwork) -> Vec<String> {
    descriptor
        .members()
        .iter()
        .map(|key| Address::from_mldsa65_public_key(key).to_text(network))
        .collect()
}

fn witness_profile_for_registered_members(
    descriptor: &ThresholdDescriptor,
    network: AddressNetwork,
    registered: &BTreeSet<String>,
) -> MultisigWitnessProfile {
    if member_key_addresses(descriptor, network)
        .iter()
        .all(|address| registered.contains(address))
    {
        MultisigWitnessProfile::referenced(descriptor)
    } else {
        MultisigWitnessProfile::Inline
    }
}

async fn preferred_witness_profile(
    service: &tenrai_wallet::Service,
    descriptor: &ThresholdDescriptor,
    network: AddressNetwork,
    anchor: UtxoPageAnchor,
) -> MultisigWitnessProfile {
    let member_addresses = member_key_addresses(descriptor, network);
    let Ok(availability) = service.registered_key_availability(&member_addresses).await else {
        return MultisigWitnessProfile::Inline;
    };
    witness_profile_for_admission(descriptor, network, anchor, &availability)
}

fn witness_profile_for_admission(
    descriptor: &ThresholdDescriptor,
    network: AddressNetwork,
    expected: UtxoPageAnchor,
    availability: &RegisteredKeyAvailability,
) -> MultisigWitnessProfile {
    if !admission_matches_snapshot(&availability.admission_anchor, expected) {
        return MultisigWitnessProfile::Inline;
    }
    witness_profile_for_registered_members(descriptor, network, &availability.addresses)
}

fn admission_matches_snapshot(admission: &AdmissionAnchor, snapshot: UtxoPageAnchor) -> bool {
    admission.height == snapshot.height
        && admission.cut_id == snapshot.cut_id
        && admission.work_ref == snapshot.cut_id
        && admission.state_root == snapshot.state_root
}

pub(crate) fn inspect_package(package_path: &Path, format: Format) -> Result<()> {
    let network = net::address();
    let package = read_package_offline(package_path)?;
    output::print(
        format,
        &package_doc(&package, network).put("package", package_path.display().to_string()),
    );
    Ok(())
}

pub(crate) fn sign(
    vault: &Vault,
    package_path: &Path,
    output_path: &Path,
    key: Member<'_>,
    approve_template: Option<Hash384>,
    format: Format,
) -> Result<()> {
    refuse_same_path(package_path, output_path)?;
    let network = net::address();
    let package = read_package_offline(package_path)?;
    if !approve_signing(&package, network, approve_template)? {
        output::note("Nothing was signed.");
        return Ok(());
    }
    let wallet = secrets::open_wallet(vault)?;
    let path = key.path()?;
    let package = package.sign_member(&wallet, path)?;
    write_new(
        output_path,
        &package.canonical_bytes()?,
        MAX_MULTISIG_PACKAGE_BYTES,
        "package",
    )?;
    output::print(
        format,
        &package_doc(&package, network)
            .put("package", output_path.display().to_string())
            .put("signed_account", path.account())
            .put("signed_branch", key.branch)
            .put("signed_index", path.index()),
    );
    Ok(())
}

pub(crate) fn combine(
    package_paths: &[std::path::PathBuf],
    output_path: &Path,
    format: Format,
) -> Result<()> {
    if package_paths.len() < 2 {
        bail!("--package must be given at least twice");
    }
    if package_paths.iter().any(|path| path == output_path) {
        bail!("the combined package must not overwrite an input package");
    }
    let network = net::address();
    let packages = package_paths
        .iter()
        .map(|path| read_package_offline(path))
        .collect::<Result<Vec<_>>>()?;
    let package = MultisigPackage::combine(packages)?;
    write_new(
        output_path,
        &package.canonical_bytes()?,
        MAX_MULTISIG_PACKAGE_BYTES,
        "package",
    )?;
    output::print(
        format,
        &package_doc(&package, network).put("package", output_path.display().to_string()),
    );
    Ok(())
}

pub(crate) async fn submit(endpoint: &Endpoint, package_path: &Path, format: Format) -> Result<()> {
    let local = read_package_offline(package_path)?;
    if !local.is_complete() {
        bail!(
            "the package is incomplete: {} signature(s) are still required",
            local.missing_signature_count()
        );
    }
    let connected = connect::connect(endpoint, None).await?;
    let rules = rules(&connected.service, &connected.info).await?;
    let package = read_package(package_path, &rules)?;
    if package.body().protocol_version() != rules.protocol_version()
        || package.body().chain_id() != rules.chain_id()
        || package.body().rules_hash() != rules.rules_hash()
        || package.body().valid_until_height() <= rules.finalized_height
    {
        bail!("the package does not apply to this chain at its current finalized height");
    }
    let signed = package.complete_with_descriptor_resolver(&rules)?;
    crate::ready::before_sending(&connected.service, connected.sync_wait).await?;
    let held = match connected.service.submit(&signed.bytes).await {
        Ok(receipt) if receipt.transaction_id.hash() != signed.id => {
            bail!("the service acknowledged a different transaction than the completed package");
        }
        Ok(_) => false,
        Err(error) if error.is_already_pooled() => true,
        Err(error) => return Err(error.into()),
    };
    if held {
        output::note("NOTE: the node already held this transaction; another signer sent it first.");
    }
    output::print(
        format,
        &package_doc(&package, rules.network)
            .put("package", package_path.display().to_string())
            .put("transaction", signed.id.to_hex())
            .put("mass", signed.mass)
            .put("submitted", true),
    );
    Ok(())
}

async fn rules(
    service: &tenrai_wallet::Service,
    info: &tenrai_client_api::NodeInfo,
) -> Result<Rules> {
    let manifest = service.manifest().await?;
    transfer::rules_from_manifest(&manifest, info)
}

struct FinalizedMultisigSnapshot {
    rules: Rules,
    anchor: UtxoPageAnchor,
    coins: Vec<FinalizedMultisigCoin>,
    complete: bool,
}

async fn finalized_multisig_snapshot(
    service: &tenrai_wallet::Service,
    info: &NodeInfo,
    descriptor: &ThresholdDescriptor,
) -> Result<FinalizedMultisigSnapshot> {
    for attempt in 0..MULTISIG_SNAPSHOT_ATTEMPTS {
        let manifest = service.manifest().await?;
        let rules = transfer::rules_from_manifest(&manifest, info)?;
        let source = Address::from_threshold_descriptor(descriptor).to_text(rules.network);
        let anchor = manifest_anchor(&manifest);
        match load_finalized_utxos(service, &source, manifest.network, Some(anchor)).await {
            Ok(snapshot) => {
                let lock = SpendLock::for_threshold_mldsa65(descriptor);
                let coins = snapshot
                    .records
                    .into_iter()
                    .map(|record| FinalizedMultisigCoin {
                        outpoint: OutPoint {
                            transaction_id: record.outpoint.transaction_id.hash(),
                            output_index: record.outpoint.output_index,
                        },
                        amount: record.amount.atoms(),
                        lock,
                    })
                    .collect();
                return Ok(FinalizedMultisigSnapshot {
                    rules,
                    anchor: snapshot.anchor,
                    coins,
                    complete: snapshot.complete,
                });
            }
            Err(error) if attempt + 1 < MULTISIG_SNAPSHOT_ATTEMPTS && error.is_snapshot_moved() => {
            }
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("a positive multisig snapshot attempt count always returns")
}

fn manifest_anchor(manifest: &TransactionManifest) -> UtxoPageAnchor {
    UtxoPageAnchor {
        height: manifest.finalized.height,
        cut_id: manifest.finalized.cut_id,
        state_root: manifest.finalized.state_root,
    }
}

fn descriptor_doc(descriptor: &ThresholdDescriptor, network: AddressNetwork) -> Doc {
    let members = descriptor
        .members()
        .iter()
        .enumerate()
        .map(|(index, member)| {
            Doc::new()
                .put("index", index)
                .put("public_key", hex::encode(member))
        })
        .collect();
    Doc::new()
        .put("threshold", descriptor.policy().threshold())
        .put("members", descriptor.policy().member_count())
        .put(
            "address",
            Address::from_threshold_descriptor(descriptor).to_text(network),
        )
        .put(
            "lock",
            hex::encode(SpendLock::for_threshold_mldsa65(descriptor).as_bytes()),
        )
        .list("member_keys", members)
}

fn package_doc(package: &MultisigPackage, network: AddressNetwork) -> Doc {
    let body = package.body();
    let outputs = body
        .outputs()
        .iter()
        .enumerate()
        .map(|(index, output)| {
            Doc::new()
                .put("index", index)
                .put("recipient", Address::new(output.lock).to_text(network))
                .put("lock", hex::encode(output.lock.as_bytes()))
                .put("amount", trai(output.amount))
        })
        .collect();
    Doc::new()
        .put("template", package.template_digest().to_hex())
        .put("transaction", body.transaction_id().to_hex())
        .put(
            "address",
            Address::from_threshold_descriptor(package.descriptor()).to_text(network),
        )
        .put("threshold", package.descriptor().policy().threshold())
        .put("members", package.descriptor().policy().member_count())
        .put("witness_profile", package.witness_profile().name())
        .put("inputs", package.input_count())
        .put("signatures", package.signature_count())
        .put("required_signatures", package.required_signature_count())
        .put("missing_signatures", package.missing_signature_count())
        .put("complete", package.is_complete())
        .list("outputs", outputs)
        .put("fee", trai(package.fee().unwrap_or_default()))
        .put("valid_until", body.valid_until_height())
}

fn approve_signing(
    package: &MultisigPackage,
    network: AddressNetwork,
    approve_template: Option<Hash384>,
) -> Result<bool> {
    let template = package.template_digest();
    if let Some(expected) = approve_template {
        if expected != template {
            bail!("--approve-template does not match this package template");
        }
        review_noninteractive_signing(package, network);
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        bail!(
            "multisig signing needs --approve-template {} without an interactive terminal",
            template.to_hex()
        );
    }
    output::print(Format::Text, &package_doc(package, network));
    crate::interactive::confirm("Sign this package?")
}

fn review_noninteractive_signing(package: &MultisigPackage, network: AddressNetwork) {
    output::note("Multisig package review before signing:");
    for line in package_doc(package, network).human(2) {
        output::note(&line);
    }
}

fn parse_member_key(value: &str) -> Result<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
    let value = value.trim();
    if value.len() != MLDSA65_PUBLIC_KEY_BYTES * 2 || value != value.to_ascii_lowercase() {
        bail!("--member-public-key must be lower-case ML-DSA-65 hexadecimal");
    }
    let bytes =
        hex::decode(value).map_err(|_| anyhow!("--member-public-key must be hexadecimal"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("--member-public-key has the wrong length"))
}

fn read_descriptor(path: &Path) -> Result<ThresholdDescriptor> {
    let bytes = read_bounded(path, MAX_MULTISIG_DESCRIPTOR_BYTES, "descriptor")?;
    decode_multisig_descriptor(&bytes).map_err(Into::into)
}

fn read_package_offline(path: &Path) -> Result<MultisigPackage> {
    let bytes = read_bounded(path, MAX_MULTISIG_PACKAGE_BYTES, "package")?;
    MultisigPackage::from_bytes_offline(&bytes).map_err(Into::into)
}

fn read_package(path: &Path, rules: &Rules) -> Result<MultisigPackage> {
    let bytes = read_bounded(path, MAX_MULTISIG_PACKAGE_BYTES, "package")?;
    MultisigPackage::from_bytes(&bytes, rules).map_err(Into::into)
}

fn refuse_same_path(input: &Path, output: &Path) -> Result<()> {
    if input == output {
        bail!("the signed package must not overwrite the input package");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
