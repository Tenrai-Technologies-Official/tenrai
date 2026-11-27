use core::fmt;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use libcrux_ml_kem::mlkem768::{
    self, MlKem768Ciphertext as FipsMlKem768Ciphertext,
    MlKem768PrivateKey as FipsMlKem768PrivateKey, MlKem768PublicKey as FipsMlKem768PublicKey,
};
use rand_core::{CryptoRng, RngCore};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// FIPS 203 ML-KEM-768 public-key encoding length.
pub const ML_KEM768_PUBLIC_KEY_BYTES: usize = 1_184;
/// FIPS 203 ML-KEM-768 ciphertext encoding length.
pub const ML_KEM768_CIPHERTEXT_BYTES: usize = 1_088;
/// Width of one context and associated-data commitment for the bound
/// ML-KEM/XChaCha primitive.
pub const ML_KEM768_AEAD_BINDING_BYTES: usize = 48;
/// XChaCha20 nonce width used by the bound ML-KEM AEAD primitive.
pub const ML_KEM768_AEAD_NONCE_BYTES: usize = 24;
/// Poly1305 authentication-tag width appended to each sealed payload.
pub const ML_KEM768_AEAD_TAG_BYTES: usize = 16;
/// Bounds remote payload allocations before AEAD processing.
pub const ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES: usize = 4_096;
/// FIPS 203 ML-KEM-768 decapsulated shared-secret length.
const ML_KEM768_SHARED_SECRET_BYTES: usize = 32;
/// Private-key encoding length for the upstream FIPS 203 ABI.
const ML_KEM768_PRIVATE_KEY_BYTES: usize = 2_400;
/// FIPS 203 ML-KEM key-generation seed length.
const ML_KEM768_KEYGEN_SEED_BYTES: usize = libcrux_ml_kem::KEY_GENERATION_SEED_SIZE;
const MAX_ML_KEM768_AEAD_KDF_DOMAIN_BYTES: usize = 128;
const ML_KEM768_ENCAPSULATION_WITNESS_DOMAIN: &[u8] = b"TRAI_MLKEM768_ENCAPSULATION_WITNESS_V1";

const _: [(); 64] = [(); ML_KEM768_KEYGEN_SEED_BYTES];
const _: [(); ML_KEM768_SHARED_SECRET_BYTES] = [(); libcrux_ml_kem::ENCAPS_SEED_SIZE];
const _: [(); ML_KEM768_PUBLIC_KEY_BYTES] = [(); core::mem::size_of::<FipsMlKem768PublicKey>()];
const _: [(); ML_KEM768_CIPHERTEXT_BYTES] = [(); core::mem::size_of::<FipsMlKem768Ciphertext>()];
const _: [(); ML_KEM768_PRIVATE_KEY_BYTES] = [(); core::mem::size_of::<FipsMlKem768PrivateKey>()];
const _: [(); ML_KEM768_SHARED_SECRET_BYTES] =
    [(); core::mem::size_of::<libcrux_ml_kem::MlKemSharedSecret>()];

/// Internal FIPS key-generation seed retained by one opaque key pair.
#[derive(Zeroize, ZeroizeOnDrop)]
struct MlKem768KeygenSeed([u8; ML_KEM768_KEYGEN_SEED_BYTES]);

impl MlKem768KeygenSeed {
    fn generate(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        let mut bytes = Zeroizing::new([0; ML_KEM768_KEYGEN_SEED_BYTES]);
        rng.fill_bytes(&mut *bytes);
        Self(*bytes)
    }

    fn fips_input(&self) -> Zeroizing<[u8; ML_KEM768_KEYGEN_SEED_BYTES]> {
        Zeroizing::new(self.0)
    }

    #[cfg(test)]
    fn from_test_bytes(bytes: [u8; ML_KEM768_KEYGEN_SEED_BYTES]) -> Self {
        Self(bytes)
    }
}

/// Clears a libcrux private key on scope exit and during unwinding.
struct EphemeralMlKem768PrivateKey(FipsMlKem768PrivateKey);

impl Drop for EphemeralMlKem768PrivateKey {
    fn drop(&mut self) {
        self.0[..ML_KEM768_PRIVATE_KEY_BYTES].zeroize();
    }
}

/// A public key with canonical FIPS 203 encoding. Ownership and registration are separate checks.
#[derive(Clone, Eq, PartialEq)]
pub struct MlKem768PublicKey([u8; ML_KEM768_PUBLIC_KEY_BYTES]);

impl MlKem768PublicKey {
    /// Accepts a FIPS 203 canonical ML-KEM-768 public-key encoding.
    pub fn try_from_bytes(
        bytes: [u8; ML_KEM768_PUBLIC_KEY_BYTES],
    ) -> Result<Self, MlKem768PublicKeyError> {
        let key = FipsMlKem768PublicKey::from(&bytes);
        if !mlkem768::validate_public_key(&key) {
            return Err(MlKem768PublicKeyError::InvalidEncoding);
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; ML_KEM768_PUBLIC_KEY_BYTES] {
        &self.0
    }

    pub const fn to_bytes(&self) -> [u8; ML_KEM768_PUBLIC_KEY_BYTES] {
        self.0
    }

    /// Encapsulate a shared secret using fresh CSPRNG randomness.
    /// Authenticate the resulting protocol transcript separately.
    pub fn encapsulate(
        &self,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> (MlKem768Ciphertext, MlKem768SharedSecret) {
        let mut randomness = Zeroizing::new([0; ML_KEM768_SHARED_SECRET_BYTES]);
        rng.fill_bytes(&mut *randomness);
        self.encapsulate_with_randomness(&randomness)
    }

    /// Seal a bounded payload using a fresh ML-KEM secret. The caller binds the public
    /// transcript through the KDF `context` and XChaCha20-Poly1305 `aad`.
    pub fn seal_bound_payload(
        &self,
        rng: &mut (impl CryptoRng + RngCore),
        key_derivation_domain: &[u8],
        context: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        aad: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        plaintext: &[u8],
    ) -> Result<MlKem768SealedPayload, MlKem768SealedPayloadError> {
        validate_aead_kdf_domain(key_derivation_domain)?;
        if plaintext.len() > ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES {
            return Err(MlKem768SealedPayloadError::PayloadTooLarge);
        }

        let mut encapsulation_randomness = Zeroizing::new([0; ML_KEM768_SHARED_SECRET_BYTES]);
        let mut nonce = Zeroizing::new([0; ML_KEM768_AEAD_NONCE_BYTES]);
        rng.try_fill_bytes(&mut *encapsulation_randomness)
            .map_err(|_| MlKem768SealedPayloadError::Randomness)?;
        rng.try_fill_bytes(&mut *nonce)
            .map_err(|_| MlKem768SealedPayloadError::Randomness)?;
        self.seal_with_randomness(
            key_derivation_domain,
            context,
            aad,
            plaintext,
            encapsulation_randomness,
            *nonce,
        )
    }

    /// Give the callback the public ciphertext and nonce so it can derive the KDF context
    /// and AEAD associated data.
    pub fn seal_bound_payload_with_transcript(
        &self,
        rng: &mut (impl CryptoRng + RngCore),
        key_derivation_domain: &[u8],
        plaintext: &[u8],
        transcript: impl FnOnce(
            &MlKem768Ciphertext,
            &[u8; ML_KEM768_AEAD_NONCE_BYTES],
        ) -> (
            [u8; ML_KEM768_AEAD_BINDING_BYTES],
            [u8; ML_KEM768_AEAD_BINDING_BYTES],
        ),
    ) -> Result<MlKem768SealedPayload, MlKem768SealedPayloadError> {
        validate_aead_kdf_domain(key_derivation_domain)?;
        if plaintext.len() > ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES {
            return Err(MlKem768SealedPayloadError::PayloadTooLarge);
        }

        let mut encapsulation_randomness = Zeroizing::new([0; ML_KEM768_SHARED_SECRET_BYTES]);
        let mut nonce = Zeroizing::new([0; ML_KEM768_AEAD_NONCE_BYTES]);
        rng.try_fill_bytes(&mut *encapsulation_randomness)
            .map_err(|_| MlKem768SealedPayloadError::Randomness)?;
        rng.try_fill_bytes(&mut *nonce)
            .map_err(|_| MlKem768SealedPayloadError::Randomness)?;
        self.seal_bound_payload_with_transcript_from_randomness(
            key_derivation_domain,
            plaintext,
            &encapsulation_randomness,
            *nonce,
            transcript,
        )
    }

    /// Seal a payload and retain a local proof witness bound to its public bytes.
    /// Keep the opaque witness in memory until the proving step.
    pub fn seal_bound_payload_with_transcript_and_witness(
        &self,
        rng: &mut (impl CryptoRng + RngCore),
        key_derivation_domain: &[u8],
        plaintext: &[u8],
        transcript: impl FnOnce(
            &MlKem768Ciphertext,
            &[u8; ML_KEM768_AEAD_NONCE_BYTES],
        ) -> (
            [u8; ML_KEM768_AEAD_BINDING_BYTES],
            [u8; ML_KEM768_AEAD_BINDING_BYTES],
        ),
    ) -> Result<(MlKem768SealedPayload, MlKem768EncapsulationWitness), MlKem768SealedPayloadError>
    {
        validate_aead_kdf_domain(key_derivation_domain)?;
        if plaintext.len() > ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES {
            return Err(MlKem768SealedPayloadError::PayloadTooLarge);
        }

        let mut encapsulation_randomness = Zeroizing::new([0; ML_KEM768_SHARED_SECRET_BYTES]);
        let mut nonce = Zeroizing::new([0; ML_KEM768_AEAD_NONCE_BYTES]);
        rng.try_fill_bytes(&mut *encapsulation_randomness)
            .map_err(|_| MlKem768SealedPayloadError::Randomness)?;
        rng.try_fill_bytes(&mut *nonce)
            .map_err(|_| MlKem768SealedPayloadError::Randomness)?;
        let sealed = self.seal_bound_payload_with_transcript_from_randomness(
            key_derivation_domain,
            plaintext,
            &encapsulation_randomness,
            *nonce,
            transcript,
        )?;
        let witness = MlKem768EncapsulationWitness::new(encapsulation_randomness, &sealed);
        Ok((sealed, witness))
    }

    fn seal_bound_payload_with_transcript_from_randomness(
        &self,
        key_derivation_domain: &[u8],
        plaintext: &[u8],
        encapsulation_randomness: &Zeroizing<[u8; ML_KEM768_SHARED_SECRET_BYTES]>,
        nonce: [u8; ML_KEM768_AEAD_NONCE_BYTES],
        transcript: impl FnOnce(
            &MlKem768Ciphertext,
            &[u8; ML_KEM768_AEAD_NONCE_BYTES],
        ) -> (
            [u8; ML_KEM768_AEAD_BINDING_BYTES],
            [u8; ML_KEM768_AEAD_BINDING_BYTES],
        ),
    ) -> Result<MlKem768SealedPayload, MlKem768SealedPayloadError> {
        let (kem_ciphertext, shared_secret) =
            self.encapsulate_with_randomness(encapsulation_randomness);
        let (context, aad) = transcript(&kem_ciphertext, &nonce);
        seal_bound_payload_parts(
            kem_ciphertext,
            shared_secret,
            key_derivation_domain,
            &context,
            &aad,
            plaintext,
            nonce,
        )
    }

    fn encapsulate_with_randomness(
        &self,
        randomness: &Zeroizing<[u8; ML_KEM768_SHARED_SECRET_BYTES]>,
    ) -> (MlKem768Ciphertext, MlKem768SharedSecret) {
        let public_key = FipsMlKem768PublicKey::from(&self.0);
        let (ciphertext, shared_secret) = mlkem768::encapsulate(&public_key, **randomness);

        (
            MlKem768Ciphertext(<[u8; ML_KEM768_CIPHERTEXT_BYTES]>::from(ciphertext)),
            MlKem768SharedSecret(shared_secret),
        )
    }

    fn seal_with_randomness(
        &self,
        key_derivation_domain: &[u8],
        context: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        aad: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        plaintext: &[u8],
        encapsulation_randomness: Zeroizing<[u8; ML_KEM768_SHARED_SECRET_BYTES]>,
        nonce: [u8; ML_KEM768_AEAD_NONCE_BYTES],
    ) -> Result<MlKem768SealedPayload, MlKem768SealedPayloadError> {
        let (kem_ciphertext, shared_secret) =
            self.encapsulate_with_randomness(&encapsulation_randomness);
        seal_bound_payload_parts(
            kem_ciphertext,
            shared_secret,
            key_derivation_domain,
            context,
            aad,
            plaintext,
            nonce,
        )
    }

    #[cfg(test)]
    fn encapsulate_from_test_seed(
        &self,
        seed: [u8; ML_KEM768_SHARED_SECRET_BYTES],
    ) -> (MlKem768Ciphertext, MlKem768SharedSecret) {
        self.encapsulate_with_randomness(&Zeroizing::new(seed))
    }

    #[cfg(test)]
    fn seal_from_test_randomness(
        &self,
        key_derivation_domain: &[u8],
        context: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        aad: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        plaintext: &[u8],
        encapsulation_seed: [u8; ML_KEM768_SHARED_SECRET_BYTES],
        nonce: [u8; ML_KEM768_AEAD_NONCE_BYTES],
    ) -> Result<MlKem768SealedPayload, MlKem768SealedPayloadError> {
        self.seal_with_randomness(
            key_derivation_domain,
            context,
            aad,
            plaintext,
            Zeroizing::new(encapsulation_seed),
            nonce,
        )
    }
}

impl fmt::Debug for MlKem768PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlKem768PublicKey([PUBLIC])")
    }
}

fn seal_bound_payload_parts(
    kem_ciphertext: MlKem768Ciphertext,
    shared_secret: MlKem768SharedSecret,
    key_derivation_domain: &[u8],
    context: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
    aad: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
    plaintext: &[u8],
    nonce: [u8; ML_KEM768_AEAD_NONCE_BYTES],
) -> Result<MlKem768SealedPayload, MlKem768SealedPayloadError> {
    let key = shared_secret.derive_bound_aead_key(key_derivation_domain, context);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| MlKem768SealedPayloadError::Seal)?;
    MlKem768SealedPayload::from_parts(kem_ciphertext, nonce, ciphertext)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MlKem768PublicKeyError {
    #[error("ML-KEM-768 public key is not a canonical FIPS 203 encoding")]
    InvalidEncoding,
}

/// A fixed-width ML-KEM-768 ciphertext. Decapsulation uses implicit rejection.
/// Authenticate the derived payload before accepting it.
#[derive(Clone, Eq, PartialEq)]
pub struct MlKem768Ciphertext([u8; ML_KEM768_CIPHERTEXT_BYTES]);

impl MlKem768Ciphertext {
    /// Parses exactly one ciphertext from a wire buffer.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, MlKem768CiphertextError> {
        let bytes = bytes
            .try_into()
            .map_err(|_| MlKem768CiphertextError::InvalidLength)?;
        Ok(Self(bytes))
    }

    /// Wraps an exact-width ciphertext.
    pub const fn from_bytes(bytes: [u8; ML_KEM768_CIPHERTEXT_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; ML_KEM768_CIPHERTEXT_BYTES] {
        &self.0
    }

    pub const fn to_bytes(&self) -> [u8; ML_KEM768_CIPHERTEXT_BYTES] {
        self.0
    }
}

impl fmt::Debug for MlKem768Ciphertext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlKem768Ciphertext([PUBLIC])")
    }
}

/// Local encapsulation witness. Keep the seed out of backups, logs, storage and
/// network messages. The public binding ties it to the sealed payload.
pub struct MlKem768EncapsulationWitness {
    encapsulation_seed: Zeroizing<[u8; ML_KEM768_SHARED_SECRET_BYTES]>,
    sealed_payload_binding: [u8; ML_KEM768_AEAD_BINDING_BYTES],
}

impl MlKem768EncapsulationWitness {
    fn new(
        encapsulation_seed: Zeroizing<[u8; ML_KEM768_SHARED_SECRET_BYTES]>,
        sealed: &MlKem768SealedPayload,
    ) -> Self {
        Self {
            encapsulation_seed,
            sealed_payload_binding: sealed_payload_binding(sealed),
        }
    }

    /// Check the witness's binding to these sealed public bytes.
    /// The proof relation checks the encapsulation, KDF and AEAD.
    pub fn matches_sealed_payload(&self, sealed: &MlKem768SealedPayload) -> bool {
        self.sealed_payload_binding == sealed_payload_binding(sealed)
    }

    /// The encapsulation seed, for the input of the sender's local prover only, which proves the
    /// encapsulation from it.
    pub fn encapsulation_seed(&self) -> &[u8; ML_KEM768_SHARED_SECRET_BYTES] {
        &self.encapsulation_seed
    }
}

impl Drop for MlKem768EncapsulationWitness {
    fn drop(&mut self) {
        self.sealed_payload_binding.zeroize();
    }
}

impl fmt::Debug for MlKem768EncapsulationWitness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MlKem768EncapsulationWitness([SECRET])")
    }
}

fn sealed_payload_binding(sealed: &MlKem768SealedPayload) -> [u8; ML_KEM768_AEAD_BINDING_BYTES] {
    let ciphertext_bytes = u16::try_from(sealed.ciphertext().len())
        .expect("bounded ML-KEM sealed payload fits its canonical length field");
    let mut hasher = Shake256::default();
    hasher.update(ML_KEM768_ENCAPSULATION_WITNESS_DOMAIN);
    hasher.update(sealed.kem_ciphertext().as_bytes());
    hasher.update(sealed.nonce());
    hasher.update(&ciphertext_bytes.to_be_bytes());
    hasher.update(sealed.ciphertext());
    let mut binding = [0; ML_KEM768_AEAD_BINDING_BYTES];
    hasher.finalize_xof().read(&mut binding);
    binding
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MlKem768CiphertextError {
    #[error("ML-KEM-768 ciphertext must be exactly {ML_KEM768_CIPHERTEXT_BYTES} bytes")]
    InvalidLength,
}

/// Public ciphertext, nonce and sealed bytes. Bind all three to the protocol statement.
#[derive(Clone, Eq, PartialEq)]
pub struct MlKem768SealedPayload {
    kem_ciphertext: MlKem768Ciphertext,
    nonce: [u8; ML_KEM768_AEAD_NONCE_BYTES],
    ciphertext: Vec<u8>,
}

impl MlKem768SealedPayload {
    /// Reconstructs bounded public transport data after exact outer framing
    /// has been checked by its protocol.
    pub fn from_parts(
        kem_ciphertext: MlKem768Ciphertext,
        nonce: [u8; ML_KEM768_AEAD_NONCE_BYTES],
        ciphertext: Vec<u8>,
    ) -> Result<Self, MlKem768SealedPayloadError> {
        if ciphertext.len() < ML_KEM768_AEAD_TAG_BYTES {
            return Err(MlKem768SealedPayloadError::Malformed);
        }
        let plaintext_bytes = ciphertext
            .len()
            .checked_sub(ML_KEM768_AEAD_TAG_BYTES)
            .ok_or(MlKem768SealedPayloadError::Malformed)?;
        if plaintext_bytes > ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES {
            return Err(MlKem768SealedPayloadError::PayloadTooLarge);
        }
        Ok(Self {
            kem_ciphertext,
            nonce,
            ciphertext,
        })
    }

    /// Returns the exact public ML-KEM ciphertext.
    pub const fn kem_ciphertext(&self) -> &MlKem768Ciphertext {
        &self.kem_ciphertext
    }

    /// Returns the exact public XChaCha20 nonce.
    pub const fn nonce(&self) -> &[u8; ML_KEM768_AEAD_NONCE_BYTES] {
        &self.nonce
    }

    /// Returns the exact ciphertext-and-tag bytes.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

impl fmt::Debug for MlKem768SealedPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MlKem768SealedPayload")
            .field("kem_ciphertext", &"[PUBLIC]")
            .field("nonce", &"[PUBLIC]")
            .field("ciphertext_bytes", &self.ciphertext.len())
            .finish()
    }
}

/// Failures from the bounded ML-KEM/XChaCha transport primitive.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MlKem768SealedPayloadError {
    #[error("ML-KEM-768 bound payload has an invalid key-derivation domain")]
    InvalidKdfDomain,
    #[error("ML-KEM-768 bound payload exceeds its local size bound")]
    PayloadTooLarge,
    #[error("ML-KEM-768 bound payload framing is malformed")]
    Malformed,
    #[error("cryptographic randomness is unavailable")]
    Randomness,
    #[error("ML-KEM-768 bound payload sealing failed")]
    Seal,
    #[error("ML-KEM-768 bound payload could not be opened")]
    Open,
}

/// An opaque ML-KEM-768 key pair backed by its FIPS 203 seed.
/// Clear the expanded private key after each operation.
pub struct MlKem768KeyPair {
    keygen_seed: MlKem768KeygenSeed,
    public_key: MlKem768PublicKey,
}

impl MlKem768KeyPair {
    fn from_keygen_seed(keygen_seed: MlKem768KeygenSeed) -> Self {
        let public_key = {
            let (private_key, public_key) = Self::reconstruct_fips_key_pair(&keygen_seed);
            let public_key = MlKem768PublicKey(*public_key.as_slice());
            drop(private_key);
            public_key
        };

        Self {
            keygen_seed,
            public_key,
        }
    }

    /// The key pair of a derived FIPS 203 seed `d || z` (`ML-KEM.KeyGen_internal`); it keeps the
    /// seed opaque like any other.
    pub fn from_derived_keygen_seed(seed: Zeroizing<[u8; ML_KEM768_KEYGEN_SEED_BYTES]>) -> Self {
        Self::from_keygen_seed(MlKem768KeygenSeed(*seed))
    }

    /// Samples an opaque key pair from an explicit CSPRNG.
    pub fn generate(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        Self::from_keygen_seed(MlKem768KeygenSeed::generate(rng))
    }

    fn reconstruct_fips_key_pair(
        keygen_seed: &MlKem768KeygenSeed,
    ) -> (EphemeralMlKem768PrivateKey, FipsMlKem768PublicKey) {
        let seed = keygen_seed.fips_input();
        let key_pair = mlkem768::generate_key_pair(*seed);
        let (private_key, public_key) = key_pair.into_parts();

        (EphemeralMlKem768PrivateKey(private_key), public_key)
    }

    #[cfg(test)]
    fn from_test_keygen_seed(seed: [u8; ML_KEM768_KEYGEN_SEED_BYTES]) -> Self {
        Self::from_keygen_seed(MlKem768KeygenSeed::from_test_bytes(seed))
    }

    /// Returns the public recipient key.
    pub const fn public_key(&self) -> &MlKem768PublicKey {
        &self.public_key
    }

    /// Implicit rejection produces a secret for any ciphertext of the encoded width.
    /// Authenticate the derived payload before using it.
    pub fn decapsulate(&self, ciphertext: &MlKem768Ciphertext) -> MlKem768SharedSecret {
        let (private_key, _) = Self::reconstruct_fips_key_pair(&self.keygen_seed);
        let ciphertext = FipsMlKem768Ciphertext::from(&ciphertext.0);
        let shared_secret = mlkem768::decapsulate(&private_key.0, &ciphertext);

        MlKem768SharedSecret(shared_secret)
    }

    /// Authenticate the payload after decapsulation. Return an opaque error on open failure.
    pub fn open_bound_payload(
        &self,
        key_derivation_domain: &[u8],
        context: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        aad: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
        sealed: &MlKem768SealedPayload,
    ) -> Result<Zeroizing<Vec<u8>>, MlKem768SealedPayloadError> {
        validate_aead_kdf_domain(key_derivation_domain)?;
        let shared_secret = self.decapsulate(sealed.kem_ciphertext());
        let key = shared_secret.derive_bound_aead_key(key_derivation_domain, context);
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(sealed.nonce()),
                Payload {
                    msg: sealed.ciphertext(),
                    aad,
                },
            )
            .map_err(|_| MlKem768SealedPayloadError::Open)?;
        if plaintext.len() > ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES {
            return Err(MlKem768SealedPayloadError::Open);
        }
        Ok(Zeroizing::new(plaintext))
    }
}

/// Opaque shared secret for key derivation inside `tenrai-auth`.
pub struct MlKem768SharedSecret([u8; ML_KEM768_SHARED_SECRET_BYTES]);

impl MlKem768SharedSecret {
    /// The secret's bytes, so tests inside this crate can compare two secrets.
    #[cfg(test)]
    pub(crate) const fn test_bytes(&self) -> &[u8; ML_KEM768_SHARED_SECRET_BYTES] {
        &self.0
    }

    fn derive_bound_aead_key(
        &self,
        key_derivation_domain: &[u8],
        context: &[u8; ML_KEM768_AEAD_BINDING_BYTES],
    ) -> Zeroizing<[u8; ML_KEM768_SHARED_SECRET_BYTES]> {
        let mut hasher = Shake256::default();
        hasher.update(key_derivation_domain);
        hasher.update(&self.0);
        hasher.update(context);
        let mut key = Zeroizing::new([0; ML_KEM768_SHARED_SECRET_BYTES]);
        hasher.finalize_xof().read(&mut *key);
        key
    }
}

fn validate_aead_kdf_domain(
    key_derivation_domain: &[u8],
) -> Result<(), MlKem768SealedPayloadError> {
    if key_derivation_domain.is_empty()
        || key_derivation_domain.len() > MAX_ML_KEM768_AEAD_KDF_DOMAIN_BYTES
    {
        return Err(MlKem768SealedPayloadError::InvalidKdfDomain);
    }
    Ok(())
}

impl Drop for MlKem768SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests;
