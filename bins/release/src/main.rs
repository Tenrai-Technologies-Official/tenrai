mod keys;
mod manifest;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use keys::{ReleasePartialSignature, ReleasePublicKeys, ReleaseSignatures};
use manifest::ReleaseManifest;
use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};
use tenrai_traidag::{Target, WorkRateProfile, calibrated_initial_target};

const MAX_DOCUMENT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "tenrai-release",
    about = "Tenrai release manifests and signatures"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    KeygenMldsa {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    KeygenSlhdsa {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    Keyset {
        #[arg(long)]
        mldsa_public_key: PathBuf,
        #[arg(long)]
        slhdsa_public_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    TrustAnchor,
    Manifest {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long)]
        commit: String,
        #[arg(long = "artifact", required = true)]
        artifacts: Vec<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    SignMldsa {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, value_name = "SHA384")]
        approve_manifest: Option<String>,
        #[arg(long)]
        output: PathBuf,
    },
    SignSlhdsa {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, value_name = "SHA384")]
        approve_manifest: Option<String>,
        #[arg(long)]
        output: PathBuf,
    },
    Combine {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        mldsa_partial: PathBuf,
        #[arg(long)]
        slhdsa_partial: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        signatures: PathBuf,
        #[arg(long)]
        public_keys: Option<PathBuf>,
        #[arg(long)]
        root: Option<PathBuf>,
    },
    DifficultyTarget {
        #[arg(long, value_enum)]
        network: DifficultyNetwork,
        #[arg(long)]
        starting_bps: u32,
        #[arg(long)]
        aggregate_hashes_per_second: u64,
        #[arg(long)]
        pow_limit: String,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DifficultyNetwork {
    Mainnet,
    Testnet,
    Testnet100,
}

impl DifficultyNetwork {
    const fn work_profile(self) -> WorkRateProfile {
        match self {
            Self::Mainnet | Self::Testnet => WorkRateProfile::release(),
            Self::Testnet100 => WorkRateProfile::testnet_100(),
        }
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::KeygenMldsa { key, public_key } => {
            keys::require_new_outputs(&[&key, &public_key])?;
            let generated = keys::generate_mldsa_key()?;
            keys::write_mldsa_key(&generated, &key)?;
            keys::write_mldsa_public_key(&generated, &public_key)?;
            println!("mldsa65_key={}", key.display());
            println!("mldsa65_public_key={}", public_key.display());
        }
        Command::KeygenSlhdsa { key, public_key } => {
            keys::require_new_outputs(&[&key, &public_key])?;
            let generated = keys::generate_slhdsa_key()?;
            keys::write_slhdsa_key(&generated, &key)?;
            keys::write_slhdsa_public_key(&generated, &public_key)?;
            println!("slhdsa192s_key={}", key.display());
            println!("slhdsa192s_public_key={}", public_key.display());
        }
        Command::Keyset {
            mldsa_public_key,
            slhdsa_public_key,
            output,
        } => {
            let public = keys::load_public_keys(&mldsa_public_key, &slhdsa_public_key)?;
            write_new_json(&output, &public)?;
            println!("keyset={}", output.display());
            println!("keyset_fingerprint={}", public.fingerprint_hex()?);
        }
        Command::TrustAnchor => {
            let public = keys::compiled_public_keys()?;
            println!("keyset_fingerprint={}", public.fingerprint_hex()?);
        }
        Command::Manifest {
            root,
            version,
            commit,
            artifacts,
            output,
        } => {
            let document = ReleaseManifest::build(&version, &commit, &root, &artifacts)?;
            write_new_json(&output, &document)?;
            println!("manifest={}", output.display());
            println!("artifacts={}", document.artifacts.len());
            println!("manifest_sha384={}", hex::encode(document.digest()?));
        }
        Command::SignMldsa {
            manifest,
            key,
            approve_manifest,
            output,
        } => {
            let document: ReleaseManifest = read_json(&manifest)?;
            let digest = approve_signing_manifest(&document, approve_manifest.as_deref())?;
            let public = keys::compiled_public_keys()?;
            let signing_key = keys::load_mldsa_key(&key)?;
            let partial = keys::sign_mldsa(&signing_key, digest, &public)?;
            write_new_json(&output, &partial)?;
            println!("mldsa_partial={}", output.display());
            println!("keyset_fingerprint={}", public.fingerprint_hex()?);
        }
        Command::SignSlhdsa {
            manifest,
            key,
            approve_manifest,
            output,
        } => {
            let document: ReleaseManifest = read_json(&manifest)?;
            let digest = approve_signing_manifest(&document, approve_manifest.as_deref())?;
            let public = keys::compiled_public_keys()?;
            let signing_key = keys::load_slhdsa_key(&key)?;
            let partial = keys::sign_slhdsa(&signing_key, digest, &public)?;
            write_new_json(&output, &partial)?;
            println!("slhdsa_partial={}", output.display());
            println!("keyset_fingerprint={}", public.fingerprint_hex()?);
        }
        Command::Combine {
            manifest,
            mldsa_partial,
            slhdsa_partial,
            output,
        } => {
            let document: ReleaseManifest = read_json(&manifest)?;
            let public = keys::compiled_public_keys()?;
            let mldsa_partial: ReleasePartialSignature = read_json(&mldsa_partial)?;
            let slhdsa_partial: ReleasePartialSignature = read_json(&slhdsa_partial)?;
            let signatures = keys::combine_partials(
                document.digest()?,
                &public,
                &mldsa_partial,
                &slhdsa_partial,
            )?;
            write_new_json(&output, &signatures)?;
            println!("signatures={}", output.display());
            println!("keyset_fingerprint={}", public.fingerprint_hex()?);
        }
        Command::Verify {
            manifest,
            signatures,
            public_keys,
            root,
        } => {
            let document: ReleaseManifest = read_json(&manifest)?;
            let signatures: ReleaseSignatures = read_json(&signatures)?;
            let compiled = keys::compiled_public_keys()?;
            if let Some(path) = public_keys {
                let supplied: ReleasePublicKeys = read_json(&path)?;
                keys::require_matching_keyset(&supplied, &compiled)?;
            }
            keys::verify(&document.signable()?, &signatures, &compiled)?;
            match root {
                Some(root) => {
                    document.verify_artifacts(&root)?;
                    println!("artifacts_verified={}", document.artifacts.len());
                }
                None => println!("artifacts_verified=0"),
            }
            println!("signatures_verified=mldsa65,slhdsa192s");
            println!("keyset_fingerprint={}", compiled.fingerprint_hex()?);
            println!("version={}", document.version);
            println!("commit={}", document.commit);
        }
        Command::DifficultyTarget {
            network,
            starting_bps,
            aggregate_hashes_per_second,
            pow_limit,
        } => {
            let profile = network.work_profile();
            let pow_limit = parse_target(&pow_limit)?;
            let target = calibrated_initial_target(
                profile,
                starting_bps,
                aggregate_hashes_per_second,
                pow_limit,
            )?;
            println!("network={network:?}");
            println!("nominal_bps={}", profile.work_blocks_per_second());
            println!("starting_bps={starting_bps}");
            println!("aggregate_hashes_per_second={aggregate_hashes_per_second}");
            println!("initial_target={}", hex::encode(target.to_be_bytes()));
        }
    }
    Ok(())
}

fn parse_target(value: &str) -> Result<Target> {
    let bytes = hex::decode(value).context("pow-limit must be hexadecimal")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("pow-limit must be exactly 32 bytes"))?;
    Target::from_be_bytes(bytes).context("pow-limit must be positive")
}

fn approve_signing_manifest(
    document: &ReleaseManifest,
    approval: Option<&str>,
) -> Result<[u8; keys::RELEASE_DIGEST_BYTES]> {
    let digest = document.digest()?;
    let digest_hex = hex::encode(digest);
    if let Some(approval) = approval {
        if approval != digest_hex {
            bail!("--approve-manifest does not match the canonical manifest SHA-384");
        }
        return Ok(digest);
    }

    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("non-interactive signing requires --approve-manifest <SHA-384>");
    }

    let total_bytes = document
        .artifacts
        .iter()
        .try_fold(0_u64, |total, artifact| {
            total
                .checked_add(artifact.bytes)
                .context("release artifact size total overflows u64")
        })?;
    println!("version={}", document.version);
    println!("commit={}", document.commit);
    println!("artifacts={}", document.artifacts.len());
    println!("artifact_bytes={total_bytes}");
    println!("manifest_sha384={digest_hex}");
    print!("Sign this manifest? Type yes: ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim() != "yes" {
        bail!("manifest signing was not approved");
    }
    Ok(digest)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let metadata = fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_DOCUMENT_BYTES {
        bail!("{} must be a regular JSON document", path.display());
    }
    let text = fs::read_to_string(path)?;
    serde_json::from_str(&text).with_context(|| format!("{} is malformed", path.display()))
}

fn write_new_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(value)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(format!("{text}\n").as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot persist {}", path.display()))
}

#[cfg(test)]
mod tests;
