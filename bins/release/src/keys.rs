use anyhow::{Context, Result, bail};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use slh_dsa::{Sha2_192s, Signature, SigningKey, VerifyingKey, signature::Keypair};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use tenrai_auth::{
    ML_DSA65_KEYGEN_SEED_BYTES, ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES,
    ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, MlDsa65PublicKey, MlDsa65Signature,
};
use zeroize::Zeroizing;

pub const SLH_DSA_SEED_BYTES: usize = 24;
pub const RELEASE_KEYSET_FORMAT: u16 = 1;
pub const RELEASE_SIGNATURE_FORMAT: u16 = 1;
pub const RELEASE_DIGEST_BYTES: usize = 48;

const COMPILED_KEYSET: &str = include_str!("../../../config/release-keyset.json");
const MLDSA_CONTEXT: &[u8] = b"TRAI/RELEASE/MLDSA65/1";
const SLHDSA_CONTEXT: &[u8] = b"TRAI/RELEASE/SLHDSA192S/1";
const KEYSET_FINGERPRINT_DOMAIN: &[u8] = b"TRAI/RELEASE/KEYSET/1";
const PARTIAL_BINDING_DOMAIN: &[u8] = b"TRAI/RELEASE/PARTIAL/1";
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

pub type SlhSigningKey = SigningKey<Sha2_192s>;
pub type SlhVerifyingKey = VerifyingKey<Sha2_192s>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseAlgorithm {
    Mldsa65,
    Slhdsa192s,
}

impl ReleaseAlgorithm {
    const fn tag(self) -> u8 {
        match self {
            Self::Mldsa65 => 1,
            Self::Slhdsa192s => 2,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Mldsa65 => "ML-DSA-65",
            Self::Slhdsa192s => "SLH-DSA-SHA2-192s",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleasePublicKeys {
    pub format: u16,
    pub mldsa65: String,
    pub slhdsa192s: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleasePartialSignature {
    pub format: u16,
    pub algorithm: ReleaseAlgorithm,
    pub manifest_sha384: String,
    pub keyset_fingerprint: String,
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseSignatures {
    pub format: u16,
    pub manifest_sha384: String,
    pub keyset_fingerprint: String,
    pub mldsa65: String,
    pub slhdsa192s: String,
}

impl ReleasePublicKeys {
    pub fn new(mldsa65: String, slhdsa192s: String) -> Result<Self> {
        let keys = Self {
            format: RELEASE_KEYSET_FORMAT,
            mldsa65,
            slhdsa192s,
        };
        keys.validate()?;
        Ok(keys)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != RELEASE_KEYSET_FORMAT {
            bail!("unsupported release keyset format {}", self.format);
        }
        self.mldsa_public_key()?;
        self.slhdsa_verifying_key()?;
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<[u8; RELEASE_DIGEST_BYTES]> {
        self.validate()?;
        let mldsa: [u8; ML_DSA65_PUBLIC_KEY_BYTES] = decode_fixed(&self.mldsa65)
            .context("ML-DSA-65 public key is not the expected length")?;
        let slhdsa = decode_hex(&self.slhdsa192s)
            .context("SLH-DSA public key is not canonical hexadecimal")?;
        let mut hasher = Sha384::new();
        hasher.update(KEYSET_FINGERPRINT_DOMAIN);
        hasher.update(self.format.to_be_bytes());
        hasher.update(mldsa);
        hasher.update(slhdsa);
        Ok(hasher.finalize().into())
    }

    pub fn fingerprint_hex(&self) -> Result<String> {
        Ok(hex::encode(self.fingerprint()?))
    }

    fn mldsa_public_key(&self) -> Result<MlDsa65PublicKey> {
        let bytes: [u8; ML_DSA65_PUBLIC_KEY_BYTES] = decode_fixed(&self.mldsa65)
            .context("ML-DSA-65 public key is not canonical hexadecimal")?;
        Ok(MlDsa65PublicKey::from_bytes(bytes))
    }

    fn slhdsa_verifying_key(&self) -> Result<SlhVerifyingKey> {
        let bytes = decode_hex(&self.slhdsa192s)
            .context("SLH-DSA public key is not canonical hexadecimal")?;
        SlhVerifyingKey::try_from(bytes.as_slice())
            .map_err(|_| anyhow::anyhow!("SLH-DSA public key is malformed"))
    }
}

pub fn compiled_public_keys() -> Result<ReleasePublicKeys> {
    parse_compiled_keyset(COMPILED_KEYSET)
}

pub fn require_matching_keyset(
    supplied: &ReleasePublicKeys,
    compiled: &ReleasePublicKeys,
) -> Result<()> {
    supplied.validate()?;
    compiled.validate()?;
    if supplied != compiled {
        bail!("supplied release keys do not match this build's compiled trust anchor");
    }
    Ok(())
}

pub fn generate_mldsa_key() -> Result<MlDsa65KeygenSeed> {
    let mut seed = Zeroizing::new([0_u8; ML_DSA65_KEYGEN_SEED_BYTES]);
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| anyhow::anyhow!("operating system randomness is unavailable"))?;
    Ok(MlDsa65KeygenSeed::from_bytes(*seed))
}

pub fn require_new_outputs(paths: &[&Path]) -> Result<()> {
    for path in paths {
        if path.exists() {
            bail!(
                "{} already exists; refusing to overwrite a release output",
                path.display()
            );
        }
    }
    Ok(())
}

pub fn generate_slhdsa_key() -> Result<SlhSigningKey> {
    let mut sk_seed = Zeroizing::new([0_u8; SLH_DSA_SEED_BYTES]);
    let mut sk_prf = Zeroizing::new([0_u8; SLH_DSA_SEED_BYTES]);
    let mut pk_seed = Zeroizing::new([0_u8; SLH_DSA_SEED_BYTES]);
    for seed in [&mut sk_seed, &mut sk_prf, &mut pk_seed] {
        OsRng
            .try_fill_bytes(&mut **seed)
            .map_err(|_| anyhow::anyhow!("operating system randomness is unavailable"))?;
    }
    Ok(SlhSigningKey::slh_keygen_internal(
        &*sk_seed, &*sk_prf, &*pk_seed,
    ))
}

pub fn write_mldsa_key(key: &MlDsa65KeygenSeed, path: &Path) -> Result<()> {
    write_new_secret(path, key.as_bytes())
}

pub fn write_slhdsa_key(key: &SlhSigningKey, path: &Path) -> Result<()> {
    write_new_secret(path, &key.to_bytes())
}

pub fn write_mldsa_public_key(key: &MlDsa65KeygenSeed, path: &Path) -> Result<()> {
    write_new_public(path, &mldsa_public_key_hex(key))
}

pub fn write_slhdsa_public_key(key: &SlhSigningKey, path: &Path) -> Result<()> {
    write_new_public(path, &slhdsa_public_key_hex(key))
}

pub fn load_mldsa_key(path: &Path) -> Result<MlDsa65KeygenSeed> {
    let bytes = read_key_file(path)?;
    if bytes.len() != ML_DSA65_KEYGEN_SEED_BYTES {
        bail!(
            "{} must hold exactly {ML_DSA65_KEYGEN_SEED_BYTES} seed bytes",
            path.display()
        );
    }
    let mut seed = Zeroizing::new([0_u8; ML_DSA65_KEYGEN_SEED_BYTES]);
    seed.copy_from_slice(&bytes);
    Ok(MlDsa65KeygenSeed::from_bytes(*seed))
}

pub fn load_slhdsa_key(path: &Path) -> Result<SlhSigningKey> {
    let bytes = read_key_file(path)?;
    SlhSigningKey::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("{} is not an SLH-DSA-SHA2-192s signing key", path.display()))
}

pub fn load_public_keys(mldsa_path: &Path, slhdsa_path: &Path) -> Result<ReleasePublicKeys> {
    ReleasePublicKeys::new(
        read_public_key(mldsa_path, "ML-DSA-65")?,
        read_public_key(slhdsa_path, "SLH-DSA")?,
    )
}

pub fn sign_mldsa(
    key: &MlDsa65KeygenSeed,
    manifest_digest: [u8; RELEASE_DIGEST_BYTES],
    public_keys: &ReleasePublicKeys,
) -> Result<ReleasePartialSignature> {
    public_keys.validate()?;
    if mldsa_public_key_hex(key) != public_keys.mldsa65 {
        bail!("ML-DSA-65 signing key does not match the trusted release keyset");
    }
    let keyset_fingerprint = public_keys.fingerprint()?;
    let message = partial_message(
        ReleaseAlgorithm::Mldsa65,
        manifest_digest,
        keyset_fingerprint,
    );
    let mut randomness = Zeroizing::new([0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES]);
    OsRng
        .try_fill_bytes(&mut *randomness)
        .map_err(|_| anyhow::anyhow!("operating system randomness is unavailable"))?;
    let signature = key
        .sign(&message, MLDSA_CONTEXT, *randomness)
        .map_err(|error| anyhow::anyhow!("ML-DSA-65 signing failed: {error}"))?;
    Ok(ReleasePartialSignature {
        format: RELEASE_SIGNATURE_FORMAT,
        algorithm: ReleaseAlgorithm::Mldsa65,
        manifest_sha384: hex::encode(manifest_digest),
        keyset_fingerprint: hex::encode(keyset_fingerprint),
        signature: hex::encode(signature.as_bytes()),
    })
}

pub fn sign_slhdsa(
    key: &SlhSigningKey,
    manifest_digest: [u8; RELEASE_DIGEST_BYTES],
    public_keys: &ReleasePublicKeys,
) -> Result<ReleasePartialSignature> {
    public_keys.validate()?;
    if slhdsa_public_key_hex(key) != public_keys.slhdsa192s {
        bail!("SLH-DSA signing key does not match the trusted release keyset");
    }
    let keyset_fingerprint = public_keys.fingerprint()?;
    let message = partial_message(
        ReleaseAlgorithm::Slhdsa192s,
        manifest_digest,
        keyset_fingerprint,
    );
    let mut randomness = Zeroizing::new([0_u8; SLH_DSA_SEED_BYTES]);
    OsRng
        .try_fill_bytes(&mut *randomness)
        .map_err(|_| anyhow::anyhow!("operating system randomness is unavailable"))?;
    let signature = key
        .try_sign_with_context(&message, SLHDSA_CONTEXT, Some(&*randomness))
        .map_err(|error| anyhow::anyhow!("SLH-DSA signing failed: {error}"))?;
    Ok(ReleasePartialSignature {
        format: RELEASE_SIGNATURE_FORMAT,
        algorithm: ReleaseAlgorithm::Slhdsa192s,
        manifest_sha384: hex::encode(manifest_digest),
        keyset_fingerprint: hex::encode(keyset_fingerprint),
        signature: hex::encode(signature.to_bytes()),
    })
}

pub fn combine_partials(
    manifest_digest: [u8; RELEASE_DIGEST_BYTES],
    public_keys: &ReleasePublicKeys,
    mldsa_partial: &ReleasePartialSignature,
    slhdsa_partial: &ReleasePartialSignature,
) -> Result<ReleaseSignatures> {
    let keyset_fingerprint = public_keys.fingerprint()?;
    verify_partial(
        mldsa_partial,
        ReleaseAlgorithm::Mldsa65,
        manifest_digest,
        keyset_fingerprint,
        public_keys,
    )?;
    verify_partial(
        slhdsa_partial,
        ReleaseAlgorithm::Slhdsa192s,
        manifest_digest,
        keyset_fingerprint,
        public_keys,
    )?;
    Ok(ReleaseSignatures {
        format: RELEASE_SIGNATURE_FORMAT,
        manifest_sha384: hex::encode(manifest_digest),
        keyset_fingerprint: hex::encode(keyset_fingerprint),
        mldsa65: mldsa_partial.signature.clone(),
        slhdsa192s: slhdsa_partial.signature.clone(),
    })
}

pub fn verify(
    canonical_manifest: &[u8],
    signatures: &ReleaseSignatures,
    public_keys: &ReleasePublicKeys,
) -> Result<()> {
    if signatures.format != RELEASE_SIGNATURE_FORMAT {
        bail!("unsupported release signature format {}", signatures.format);
    }
    let manifest_digest = manifest_digest(canonical_manifest);
    let keyset_fingerprint = public_keys.fingerprint()?;
    let mldsa_partial = ReleasePartialSignature {
        format: signatures.format,
        algorithm: ReleaseAlgorithm::Mldsa65,
        manifest_sha384: signatures.manifest_sha384.clone(),
        keyset_fingerprint: signatures.keyset_fingerprint.clone(),
        signature: signatures.mldsa65.clone(),
    };
    verify_partial(
        &mldsa_partial,
        ReleaseAlgorithm::Mldsa65,
        manifest_digest,
        keyset_fingerprint,
        public_keys,
    )?;
    let slhdsa_partial = ReleasePartialSignature {
        format: signatures.format,
        algorithm: ReleaseAlgorithm::Slhdsa192s,
        manifest_sha384: signatures.manifest_sha384.clone(),
        keyset_fingerprint: signatures.keyset_fingerprint.clone(),
        signature: signatures.slhdsa192s.clone(),
    };
    verify_partial(
        &slhdsa_partial,
        ReleaseAlgorithm::Slhdsa192s,
        manifest_digest,
        keyset_fingerprint,
        public_keys,
    )
}

pub fn manifest_digest(canonical_manifest: &[u8]) -> [u8; RELEASE_DIGEST_BYTES] {
    Sha384::digest(canonical_manifest).into()
}

pub fn mldsa_public_key_hex(key: &MlDsa65KeygenSeed) -> String {
    hex::encode(key.public_key().as_bytes())
}

pub fn slhdsa_public_key_hex(key: &SlhSigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn parse_compiled_keyset(source: &str) -> Result<ReleasePublicKeys> {
    if source.trim() == "UNSET" {
        bail!("compiled release keyset anchor is unset");
    }
    let keys: ReleasePublicKeys =
        serde_json::from_str(source).context("compiled release keyset anchor is malformed")?;
    keys.validate()
        .context("compiled release keyset anchor is invalid")?;
    Ok(keys)
}

fn verify_partial(
    partial: &ReleasePartialSignature,
    expected_algorithm: ReleaseAlgorithm,
    manifest_digest: [u8; RELEASE_DIGEST_BYTES],
    keyset_fingerprint: [u8; RELEASE_DIGEST_BYTES],
    public_keys: &ReleasePublicKeys,
) -> Result<()> {
    if partial.format != RELEASE_SIGNATURE_FORMAT {
        bail!(
            "unsupported release partial signature format {}",
            partial.format
        );
    }
    if partial.algorithm != expected_algorithm {
        bail!("expected a {} partial signature", expected_algorithm.name());
    }
    let declared_manifest = decode_digest(&partial.manifest_sha384, "partial manifest digest")?;
    if declared_manifest != manifest_digest {
        bail!("partial signature is for a different manifest");
    }
    let declared_keyset = decode_digest(&partial.keyset_fingerprint, "partial keyset fingerprint")?;
    if declared_keyset != keyset_fingerprint {
        bail!("partial signature is for a different release keyset");
    }
    let message = partial_message(expected_algorithm, manifest_digest, keyset_fingerprint);
    match expected_algorithm {
        ReleaseAlgorithm::Mldsa65 => {
            let key = public_keys.mldsa_public_key()?;
            let signature: [u8; ML_DSA65_SIGNATURE_BYTES] = decode_fixed(&partial.signature)
                .context("ML-DSA-65 partial signature is not the expected length")?;
            key.verify(
                &message,
                MLDSA_CONTEXT,
                &MlDsa65Signature::from_bytes(signature),
            )
            .map_err(|_| anyhow::anyhow!("ML-DSA-65 release partial signature is invalid"))?;
        }
        ReleaseAlgorithm::Slhdsa192s => {
            let key = public_keys.slhdsa_verifying_key()?;
            let signature = decode_hex(&partial.signature)
                .context("SLH-DSA partial signature is not canonical hexadecimal")?;
            let signature = Signature::<Sha2_192s>::try_from(signature.as_slice())
                .map_err(|_| anyhow::anyhow!("SLH-DSA partial signature is malformed"))?;
            key.try_verify_with_context(&message, SLHDSA_CONTEXT, &signature)
                .map_err(|_| anyhow::anyhow!("SLH-DSA release partial signature is invalid"))?;
        }
    }
    Ok(())
}

fn partial_message(
    algorithm: ReleaseAlgorithm,
    manifest_digest: [u8; RELEASE_DIGEST_BYTES],
    keyset_fingerprint: [u8; RELEASE_DIGEST_BYTES],
) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(PARTIAL_BINDING_DOMAIN.len() + 2 + 1 + RELEASE_DIGEST_BYTES * 2);
    message.extend_from_slice(PARTIAL_BINDING_DOMAIN);
    message.extend_from_slice(&RELEASE_SIGNATURE_FORMAT.to_be_bytes());
    message.push(algorithm.tag());
    message.extend_from_slice(&manifest_digest);
    message.extend_from_slice(&keyset_fingerprint);
    message
}

fn decode_digest(value: &str, label: &str) -> Result<[u8; RELEASE_DIGEST_BYTES]> {
    decode_fixed(value).with_context(|| format!("{label} is not canonical SHA-384 hexadecimal"))
}

fn decode_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || value
            .chars()
            .any(|character| character.is_ascii_uppercase())
    {
        return None;
    }
    hex::decode(value).ok()?.try_into().ok()
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_ascii_uppercase())
    {
        return None;
    }
    hex::decode(value).ok()
}

fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let file = tenrai_platform::open_private_read_file(path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    tenrai_platform::validate_private_file(&file)
        .with_context(|| format!("{} has unsafe local access controls", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot read {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_KEY_FILE_BYTES {
        bail!("{} must be a regular key file", path.display());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    let mut bounded = file.take(MAX_KEY_FILE_BYTES.saturating_add(1));
    bounded
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    if bytes.len() > MAX_KEY_FILE_BYTES as usize {
        bail!("{} must be a regular key file", path.display());
    }
    Ok(bytes)
}

fn read_public_key(path: &Path, label: &str) -> Result<String> {
    let metadata = fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_KEY_FILE_BYTES {
        bail!("{} must be a regular public-key file", path.display());
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let value = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        bail!(
            "{} does not contain one canonical {label} public key",
            path.display()
        );
    }
    Ok(value.to_owned())
}

fn write_new_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure_new_path(path)?;
    let mut file = tenrai_platform::create_private_file(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot sync {}", path.display()))
}

fn write_new_public(path: &Path, value: &str) -> Result<()> {
    let mut text = String::with_capacity(value.len() + 1);
    text.push_str(value);
    text.push('\n');
    write_new(path, text.as_bytes())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure_new_path(path)?;
    fs::write(path, bytes).with_context(|| format!("cannot write {}", path.display()))
}

fn ensure_new_path(path: &Path) -> Result<()> {
    if path.exists() {
        bail!(
            "{} already exists; refusing to overwrite a release output",
            path.display()
        );
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
