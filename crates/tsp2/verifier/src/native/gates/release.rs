//! The one way a node verifies a private proof.

use core::fmt;

use stwo::core::fields::{m31::M31, qm31::QM31};

use super::{
    encoding::{HEADER_BYTES, MAX_ENCODED_PROOF_BYTES, VerifierKey, decode_proof},
    proving::{q1_profile, verify_gates_on},
};
use crate::hash::shake256::{Shake256384Channel, Shake256384MerkleChannel};

/// A SHA-384 statement digest, the only public input of every circuit.
pub const STATEMENT_DIGEST_BYTES: usize = 48;

/// The circuits of TSP-2. Each has its own verifier key; a proof verifies only under the key of
/// its circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tsp2Circuit {
    /// Two private notes to two private notes.
    Transfer,
    /// Transparent value to one private note.
    Enter1,
    /// Transparent value to two private notes.
    Enter2,
    /// One private note to one transparent output.
    Exit1,
    /// Two private notes to one transparent output.
    Exit2,
}

impl Tsp2Circuit {
    pub const ALL: [Self; 5] = [
        Self::Transfer,
        Self::Enter1,
        Self::Enter2,
        Self::Exit1,
        Self::Exit2,
    ];

    /// The digest of the one verifier key this release accepts for the circuit.
    pub const fn pinned_key_digest(self) -> [u8; 48] {
        match self {
            Self::Transfer => [
                0x6f, 0x56, 0x71, 0xc8, 0x71, 0x49, 0xa0, 0xc9, 0xbd, 0xb1, 0x0f, 0x59, 0xdb, 0x80,
                0x25, 0x9b, 0x1b, 0x84, 0xc6, 0x17, 0xe8, 0xf1, 0xcd, 0xb8, 0x0f, 0x0b, 0x78, 0xba,
                0x29, 0x90, 0xee, 0xd9, 0xf8, 0x8e, 0x4a, 0xa9, 0xc4, 0x84, 0xa0, 0xd0, 0x73, 0x69,
                0x9d, 0x69, 0xe5, 0xf4, 0xdd, 0xb1,
            ],
            Self::Enter1 => [
                0x9e, 0x14, 0xd7, 0x4c, 0xe8, 0xdf, 0x52, 0xae, 0xa6, 0xb4, 0x3c, 0x36, 0x95, 0x22,
                0xea, 0x29, 0x8c, 0xc8, 0x91, 0x70, 0x41, 0x6b, 0xa5, 0xba, 0xb6, 0x8a, 0x3a, 0xac,
                0x74, 0x10, 0x35, 0xc5, 0x9c, 0xdd, 0x3d, 0x0d, 0x54, 0xd7, 0xd9, 0x02, 0x16, 0x12,
                0x9f, 0x6d, 0xb4, 0xf6, 0xad, 0xc9,
            ],
            Self::Enter2 => [
                0xdc, 0xed, 0xff, 0x47, 0xdc, 0x27, 0x7f, 0xda, 0x46, 0x74, 0x7f, 0xc0, 0xfe, 0x15,
                0x6b, 0x9a, 0x4d, 0xb4, 0xec, 0x19, 0x11, 0x87, 0x6c, 0xd4, 0x4e, 0xc9, 0x81, 0xf2,
                0xce, 0x28, 0x1b, 0x7a, 0xdd, 0x3a, 0x0e, 0xb5, 0x5b, 0xa2, 0xd6, 0x66, 0xf6, 0xbb,
                0xac, 0x18, 0xb7, 0x67, 0x53, 0x91,
            ],
            Self::Exit1 => [
                0x44, 0xdc, 0x7a, 0x7a, 0xa0, 0x8a, 0x63, 0x0d, 0xd9, 0x6e, 0xd5, 0x7d, 0xca, 0x8b,
                0x22, 0xaa, 0x88, 0x3a, 0x16, 0xc0, 0x7e, 0xe7, 0xa2, 0x54, 0xf9, 0x46, 0xbb, 0x5b,
                0x6c, 0x30, 0xe8, 0xd9, 0x47, 0x55, 0xb9, 0xbf, 0x15, 0xae, 0x51, 0xf0, 0x24, 0x75,
                0x5e, 0xf4, 0xf9, 0xb9, 0x0d, 0xc8,
            ],
            Self::Exit2 => [
                0xa2, 0xb0, 0xd9, 0xae, 0xd4, 0x1f, 0x3b, 0x12, 0xaa, 0xdd, 0xf5, 0xcc, 0xe7, 0xfe,
                0x0b, 0x7c, 0x70, 0x9b, 0x41, 0xec, 0x61, 0x22, 0xc8, 0x40, 0xd4, 0xf1, 0x46, 0xef,
                0x5c, 0xa1, 0xc7, 0x20, 0x36, 0x1f, 0x4b, 0x25, 0xe9, 0x02, 0x5e, 0x27, 0xa4, 0x8e,
                0xa5, 0x72, 0x0d, 0xe0, 0x8a, 0x2d,
            ],
        }
    }

    /// The key this release carries for the circuit.
    fn pinned_key(self) -> &'static [u8] {
        match self {
            Self::Transfer => include_bytes!("../../../keys/transfer-verifier-key.bin"),
            Self::Enter1 => include_bytes!("../../../keys/enter-1-verifier-key.bin"),
            Self::Enter2 => include_bytes!("../../../keys/enter-2-verifier-key.bin"),
            Self::Exit1 => include_bytes!("../../../keys/exit-1-verifier-key.bin"),
            Self::Exit2 => include_bytes!("../../../keys/exit-2-verifier-key.bin"),
        }
    }
}

/// The profile tag every accepted proof carries; it binds the Q1 rounds, version and blinding.
const PINNED_PROFILE_TAG: [u8; 16] = [
    0x5b, 0x6e, 0xd1, 0xf0, 0x3c, 0x3e, 0x53, 0x00, 0xff, 0x11, 0x01, 0x38, 0x8e, 0x37, 0xcb, 0x8c,
];

/// The largest proof the decoder reads at all.
pub const MAX_PROOF_BYTES: usize = HEADER_BYTES + MAX_ENCODED_PROOF_BYTES as usize;

/// The verifier work a node charges for one proof, in logical units: one unit is a microsecond of
/// one core of the reference machine (Ryzen 5 5600X), where a proof verifies in a median of 31 to
/// 38 ms. A constant of the protocol, the same at every node, never a local measurement.
pub const VERIFIER_WORK_UNITS: u64 = 40_000;

/// The heap a node charges for one verification, valid or not. Measured (`tests/resources.rs`):
/// 1.8 MiB for a valid proof, 6.0 MiB for the longest input whose first vector claims all of it. A
/// decoded value takes at most three times its encoded bytes (a 24-byte vector for an 8-byte
/// length), a growing vector at most twice its length and briefly its old buffer as well, so no
/// input of at most [`MAX_PROOF_BYTES`] holds more than about 29 MiB.
pub const VERIFIER_SCRATCH_BYTES: u64 = 32 << 20;

/// The largest proof measured under the pinned keys of all circuits (qualification and node runs).
/// The size varies with the queries drawn from the transcript.
pub const LARGEST_MEASURED_PROOF_BYTES: u64 = 1_059_691;

const PUBLIC_WORDS: usize = 8;
const LIMBS_PER_WORD: usize = 4;
const LIMB_BYTES: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tsp2VerifyError {
    /// The key bytes do not decode.
    MalformedKey(String),
    /// The key is not the one this release pins.
    UnpinnedKey,
    /// The bytes are not the canonical encoding of a Q1 proof.
    MalformedProof(String),
    /// The proof does not verify for this statement.
    Rejected(String),
}

impl fmt::Display for Tsp2VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedKey(reason) => write!(formatter, "malformed verifier key: {reason}"),
            Self::UnpinnedKey => formatter.write_str("the verifier key is not the pinned one"),
            Self::MalformedProof(reason) => write!(formatter, "malformed proof: {reason}"),
            Self::Rejected(reason) => write!(formatter, "proof rejected: {reason}"),
        }
    }
}

impl std::error::Error for Tsp2VerifyError {}

/// The verifier of one circuit under the Q1 protocol and the key pinned for that circuit.
pub struct Tsp2Verifier {
    circuit: Tsp2Circuit,
    key: VerifierKey,
}

impl Tsp2Verifier {
    /// The verifier of `circuit` with the key this release carries for it (`keys/`).
    pub fn pinned(circuit: Tsp2Circuit) -> Result<Self, Tsp2VerifyError> {
        Self::from_pinned_key(circuit, circuit.pinned_key())
    }

    /// Accepts the key only if its digest is the one pinned for `circuit`.
    pub fn from_pinned_key(circuit: Tsp2Circuit, bytes: &[u8]) -> Result<Self, Tsp2VerifyError> {
        let key = VerifierKey::from_bytes(bytes).map_err(Tsp2VerifyError::MalformedKey)?;
        let digest = key.digest().map_err(Tsp2VerifyError::MalformedKey)?;
        if digest != circuit.pinned_key_digest() || key.shape.blinding != q1_profile().blinding {
            return Err(Tsp2VerifyError::UnpinnedKey);
        }
        Ok(Self { circuit, key })
    }

    pub const fn circuit(&self) -> Tsp2Circuit {
        self.circuit
    }

    /// Accepts exactly the canonical encoding of a Q1 proof for this statement digest. The
    /// public input is derived here, never taken from the proof.
    pub fn verify(
        &self,
        proof: &[u8],
        statement_digest: &[u8; STATEMENT_DIGEST_BYTES],
    ) -> Result<(), Tsp2VerifyError> {
        if proof.len() > MAX_PROOF_BYTES {
            return Err(Tsp2VerifyError::MalformedProof(
                "the proof is too long".to_owned(),
            ));
        }
        if proof.get(6..HEADER_BYTES) != Some(&PINNED_PROFILE_TAG[..]) {
            return Err(Tsp2VerifyError::MalformedProof(
                "the proof belongs to another profile".to_owned(),
            ));
        }
        let profile = q1_profile();
        let decoded = decode_proof(proof, &profile).map_err(Tsp2VerifyError::MalformedProof)?;
        let public = public_words(statement_digest);
        let channel = &mut Shake256384Channel::default();
        let (shape, root) = (&self.key.shape, self.key.preprocessed_root);
        verify_gates_on::<Shake256384MerkleChannel>(shape, decoded, &public, profile, root, channel)
            .map_err(Tsp2VerifyError::Rejected)
    }
}

/// The circuit's public outputs: the digest as 16 little-endian 24-bit limbs, four per word, then
/// zero words.
fn public_words(digest: &[u8; STATEMENT_DIGEST_BYTES]) -> [QM31; PUBLIC_WORDS] {
    let mut words = [QM31::from_m31_array([M31::from_u32_unchecked(0); 4]); PUBLIC_WORDS];
    for (word, chunk) in words
        .iter_mut()
        .zip(digest.as_chunks::<{ LIMBS_PER_WORD * LIMB_BYTES }>().0)
    {
        *word = QM31::from_m31_array(std::array::from_fn(|limb| {
            let bytes = &chunk[limb * LIMB_BYTES..(limb + 1) * LIMB_BYTES];
            M31::from_u32_unchecked(
                u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16),
            )
        }));
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_tag_is_the_tag_of_q1() {
        let mut header = Vec::from(&b"TSP2"[..]);
        header.extend_from_slice(&1_u16.to_le_bytes());
        header.extend_from_slice(&PINNED_PROFILE_TAG);
        let error = decode_proof(&header, &q1_profile()).expect_err("a header alone decodes");
        assert!(
            error.contains("malformed"),
            "the tag of Q1 is not the pinned one: {error}"
        );
    }

    #[test]
    fn the_public_words_hold_the_digest_in_24_bit_limbs() {
        let digest: [u8; 48] = std::array::from_fn(|index| index as u8);
        let words = public_words(&digest);
        assert_eq!(
            words[0].to_m31_array().map(|limb| limb.0),
            [0x020100, 0x050403, 0x080706, 0x0b0a09]
        );
        assert_eq!(
            words[3].to_m31_array().map(|limb| limb.0),
            [0x262524, 0x292827, 0x2c2b2a, 0x2f2e2d]
        );
        assert!(
            words[4..]
                .iter()
                .all(|word| word.to_m31_array().iter().all(|limb| limb.0 == 0))
        );
    }
}
