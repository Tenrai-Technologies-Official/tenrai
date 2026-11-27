use bincode::Options;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use super::{
    proving::{GateProfile, GateProof},
    statement::GateShape,
};
use crate::hash::shake256::Shake256384Hash;

const MAGIC: [u8; 4] = *b"TSP2";
const FORMAT_VERSION: u16 = 1;
const PROFILE_TAG_BYTES: usize = 16;
pub(crate) const HEADER_BYTES: usize = MAGIC.len() + 2 + PROFILE_TAG_BYTES;
/// Bounds what a verifier reads before it rejects; every supported profile fits well below it.
pub(crate) const MAX_ENCODED_PROOF_BYTES: u64 = 3 << 20;

fn options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_little_endian()
        .reject_trailing_bytes()
        .with_limit(MAX_ENCODED_PROOF_BYTES)
}

/// All a verifier holds per circuit. A release pins its digest in the consensus parameters.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct VerifierKey {
    pub(crate) shape: GateShape,
    pub(crate) preprocessed_root: Shake256384Hash,
}

impl VerifierKey {
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, String> {
        options()
            .serialize(self)
            .map_err(|error| format!("the key does not encode: {error}"))
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        options()
            .deserialize(bytes)
            .map_err(|error| format!("the key is malformed: {error}"))
    }

    pub(crate) fn digest(&self) -> Result<[u8; 48], String> {
        let mut xof = Shake256::default();
        xof.update(b"TSP2/NATIVE-GATE/VERIFIER-KEY");
        xof.update(&self.to_bytes()?);
        let mut digest = [0_u8; 48];
        xof.finalize_xof().read(&mut digest);
        Ok(digest)
    }
}

/// Identifies one protocol: its FRI parameters, its rounds and its blinding rows.
fn profile_tag(profile: &GateProfile) -> [u8; PROFILE_TAG_BYTES] {
    let fri = profile.fri;
    let mut xof = Shake256::default();
    xof.update(b"TSP2/NATIVE-GATE/PROOF-PROFILE");
    for word in [
        fri.pow_bits,
        fri.log_last_layer_degree_bound,
        fri.log_blowup_factor,
        fri.n_queries as u32,
        fri.fold_step,
    ] {
        xof.update(&word.to_le_bytes());
    }
    for word in profile.label() {
        xof.update(&word.to_le_bytes());
    }
    let mut tag = [0_u8; PROFILE_TAG_BYTES];
    xof.finalize_xof().read(&mut tag);
    tag
}

/// The bytes of a proof: magic, format version, profile tag, then the proof in fixed-width
/// little-endian fields.
pub(crate) fn encode_proof(proof: &GateProof, profile: &GateProfile) -> Result<Vec<u8>, String> {
    let body = options()
        .serialize(proof)
        .map_err(|error| format!("the proof does not encode: {error}"))?;
    let mut bytes = Vec::with_capacity(HEADER_BYTES + body.len());
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&profile_tag(profile));
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

/// Accepts only the encoding of a proof under `profile`: another format, another profile, a
/// non-canonical field element, a wrong length or any trailing byte is refused here, before the
/// verifier spends work on it.
pub(crate) fn decode_proof(bytes: &[u8], profile: &GateProfile) -> Result<GateProof, String> {
    if bytes.len() as u64 > HEADER_BYTES as u64 + MAX_ENCODED_PROOF_BYTES {
        return Err("the proof is too long".into());
    }
    let (header, body) = bytes
        .split_at_checked(HEADER_BYTES)
        .ok_or("the proof has no header")?;
    let (magic, rest) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err("the bytes are not a proof".into());
    }
    let (format, tag) = rest.split_at(2);
    if format != FORMAT_VERSION.to_le_bytes() {
        return Err("the proof has an unsupported format version".into());
    }
    if tag != profile_tag(profile) {
        return Err("the proof belongs to another profile".into());
    }
    options()
        .deserialize(body)
        .map_err(|error| format!("the proof is malformed: {error}"))
}
