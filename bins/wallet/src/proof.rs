use crate::{
    Vault,
    output::{self, Doc, Format, duration},
    secrets,
    session::{Session, now_millis},
    store::{read_bounded, write_new},
    transfer::family,
};
use anyhow::{Result, anyhow, bail};
use rand_core::{OsRng, RngCore};
use serde::{Serialize, de::DeserializeOwned};
use std::path::Path;
use tenrai_auth::{ADDRESS_PROOF_CHALLENGE_BYTES, verify_address_proof};
use tenrai_client_api::{AddressProofDocument, AddressProofRequest};
use tenrai_primitives::{
    Address, AddressNetwork, AuthProfile, NetworkAddress, address_verification_words,
    params::wallet::{MAX_ADDRESS_PROOF_VALID_FOR, MAX_TRACKED_ADDRESSES},
};
use tenrai_wallet::{AddressBranch, DerivationPath, Wallet, branch_name};

const MAX_DOCUMENT_BYTES: usize = 32 * 1024;

pub(crate) const WORDS_NOTE: &str =
    "NOTE: verification words are public and are not your recovery phrase.";

/// The six address verification words, separated by single spaces.
pub(crate) fn words(address: &Address, network: AddressNetwork) -> String {
    address_verification_words(address, network).join(" ")
}

fn parse(text: &str) -> Result<NetworkAddress> {
    let text = text.trim();
    let parsed = if text.contains(':') {
        Address::parse_payment_uri(text)
    } else {
        Address::parse(text)
    };
    parsed.map_err(|error| anyhow!("not a Tenrai address or payment URI: {error}"))
}

fn described(address: &Address, network: AddressNetwork) -> Doc {
    Doc::new()
        .put("address", address.to_text(network))
        .put("network", family(network))
        .put("verification_words", words(address, network))
}

fn now() -> u64 {
    now_millis() / 1_000
}

pub(crate) fn address_words(text: &str, format: Format) -> Result<()> {
    let NetworkAddress { address, network } = parse(text)?;
    output::print(format, &described(&address, network));
    output::note(WORDS_NOTE);
    Ok(())
}

/// A request with a fresh random challenge that can be answered for `valid_for` seconds.
pub(crate) fn new_request(text: &str, valid_for: u64) -> Result<AddressProofRequest> {
    let longest = MAX_ADDRESS_PROOF_VALID_FOR.as_secs();
    if valid_for == 0 || valid_for > longest {
        bail!("a proof request stays valid for 1 to {longest} seconds");
    }
    let NetworkAddress { address, network } = parse(text)?;
    if address.lock().auth_profile() != AuthProfile::MlDsa65 {
        bail!(
            "only an address with a single key can prove its owner; this one is a threshold address"
        );
    }
    let mut challenge = [0; ADDRESS_PROOF_CHALLENGE_BYTES];
    OsRng.fill_bytes(&mut challenge);
    Ok(AddressProofRequest::new(
        &address,
        network,
        challenge,
        now() + valid_for,
    ))
}

pub(crate) fn request(address: &str, valid_for: u64, file: &Path, format: Format) -> Result<()> {
    let request = new_request(address, valid_for)?;
    write(file, &request, "the proof request")?;
    let (target, _) = request.parts()?;
    output::print(
        format,
        &described(&target.address, target.network)
            .put("challenge", request.challenge.clone())
            .put("expires_at", request.expires_at)
            .put("request", file.display().to_string()),
    );
    Ok(())
}

/// The address and challenge of a request this wallet may still answer.
pub(crate) fn answerable(
    request: &AddressProofRequest,
) -> Result<(NetworkAddress, [u8; ADDRESS_PROOF_CHALLENGE_BYTES])> {
    let parts = request.parts()?;
    if request.expires_at <= now() {
        bail!("the proof request expired; ask the verifier for a new one");
    }
    Ok(parts)
}

/// Signs the request with the key at `path`, which must be the requested address's.
pub(crate) fn answer(
    wallet: &Wallet,
    path: DerivationPath,
    request: &AddressProofRequest,
) -> Result<AddressProofDocument> {
    let (target, challenge) = answerable(request)?;
    let proof = wallet.prove_address(path, target.network, challenge, request.expires_at)?;
    if proof.address != target.address {
        bail!("the key at this path does not belong to the requested address");
    }
    Ok(AddressProofDocument::from_proof(&proof))
}

fn locate(wallet: &Wallet, account: u32, address: &Address) -> Result<DerivationPath> {
    let limit = u32::try_from(MAX_TRACKED_ADDRESSES).unwrap_or(u32::MAX);
    for index in 0..limit {
        for branch in [AddressBranch::Receive, AddressBranch::Change] {
            let path = DerivationPath::new(account, branch, index)?;
            if wallet.address_at(path)? == *address {
                return Ok(path);
            }
        }
    }
    bail!(
        "the address is not among the first {limit} receive and change addresses of account {account}"
    )
}

fn summary(target: &NetworkAddress, path: DerivationPath) -> Doc {
    described(&target.address, target.network)
        .put("account", path.account())
        .put("branch", branch_name(path.branch()))
        .put("index", path.index())
}

pub(crate) fn prove(
    vault: &Vault,
    account: u32,
    request: &Path,
    proof: &Path,
    format: Format,
) -> Result<()> {
    let request: AddressProofRequest = read(request, "the proof request")?;
    let (target, _) = answerable(&request)?;
    let wallet = secrets::open_wallet(vault)?;
    let path = locate(&wallet, account, &target.address)?;
    write(
        proof,
        &answer(&wallet, path, &request)?,
        "the address proof",
    )?;
    output::print(
        format,
        &summary(&target, path)
            .put("expires_at", request.expires_at)
            .put("proof", proof.display().to_string()),
    );
    Ok(())
}

/// Shows which address the request asks about and signs once the user agrees.
pub(crate) fn prove_confirmed(session: &Session, request: &Path, proof: &Path) -> Result<()> {
    let request: AddressProofRequest = read(request, "the proof request")?;
    let (target, _) = answerable(&request)?;
    let path = match session
        .account
        .owned(&target.address.to_text(target.network))
    {
        Some(owned) => owned.path,
        None => locate(
            session.wallet.get()?,
            session.account.account(),
            &target.address,
        )?,
    };
    let left = request
        .expires_at
        .saturating_sub(now())
        .saturating_mul(1_000);
    output::print(
        Format::Human,
        &summary(&target, path).put("expires_in", duration(left)),
    );
    if !crate::interactive::confirm("Sign a proof that this wallet owns the address?")? {
        output::note("Nothing was signed.");
        return Ok(());
    }
    write(
        proof,
        &answer(session.wallet.get()?, path, &request)?,
        "the address proof",
    )?;
    println!("Wrote {}.", proof.display());
    Ok(())
}

/// Checks the signature and, given the request, that the proof answers that request.
pub(crate) fn verify(
    document: &AddressProofDocument,
    request: Option<&AddressProofRequest>,
) -> Result<Doc> {
    let proof = document.to_proof()?;
    if let Some(request) = request {
        request.parts()?;
        if !document.answers(request) {
            bail!("the proof answers another request: the address, challenge or expiry differ");
        }
    }
    verify_address_proof(&proof, now())?;
    Ok(described(&proof.address, proof.network)
        .put("valid", true)
        .put("challenge", document.challenge.clone())
        .put("expires_at", proof.expires_at))
}

pub(crate) fn verify_files(proof: &Path, request: Option<&Path>, format: Format) -> Result<()> {
    let document: AddressProofDocument = read(proof, "the address proof")?;
    let request = request
        .map(|path| read::<AddressProofRequest>(path, "the proof request"))
        .transpose()?;
    let checked = verify(&document, request.as_ref())
        .map_err(|error| anyhow!("the address proof does not hold: {error:#}"))?;
    output::print(format, &checked);
    if request.is_none() {
        output::note(
            "NOTE: only the signature was checked; compare the challenge with the one you sent, or pass --request.",
        );
    }
    Ok(())
}

fn read<T: DeserializeOwned>(path: &Path, label: &str) -> Result<T> {
    let bytes = read_bounded(path, MAX_DOCUMENT_BYTES, label)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| anyhow!("{} is not {label}: {error}", path.display()))
}

fn write<T: Serialize>(path: &Path, value: &T, label: &str) -> Result<()> {
    let text = format!("{}\n", serde_json::to_string_pretty(value)?);
    write_new(path, text.as_bytes(), MAX_DOCUMENT_BYTES, label)
}

#[cfg(test)]
mod tests;
