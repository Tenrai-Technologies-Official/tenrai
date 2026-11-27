//! The recipient capsule: context, key derivation and authenticated encryption.

// SHAKE256-384 associated data from the same context wires as the KDF and the AEAD.
pub(crate) mod aad;
// Output opening, raw capsule, ML-KEM shared secret, KDF, AAD, XChaCha20 and Poly1305 in one context.
pub(crate) mod aead;
// The ten-block SHAKE256-384 capsule context.
pub(crate) mod context;
// SHA-384 of the raw capsule, header included.
pub(crate) mod digest;
// SHAKE256-256 AEAD key derivation from the private ML-KEM shared secret.
pub(crate) mod kdf;
// RFC 8439 Poly1305 over the AAD and the XChaCha ciphertext and tag.
pub(crate) mod poly1305;
pub(crate) mod witness;
// HChaCha20 and ChaCha20 stream; returns the Poly1305 one-time key on the same wires.
pub(crate) mod xchacha20;
