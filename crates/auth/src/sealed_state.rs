//! Encrypted state a client keeps on its own disk, under a key the client derives from its secrets.
//! Each seal takes a fresh random nonce, so the same key may seal again and again, and the context
//! binds the state to what it belongs to.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

pub const SEALED_STATE_KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;

/// `plaintext` under `key`, as the nonce followed by the ciphertext and its tag.
pub fn seal_state(
    key: &[u8; SEALED_STATE_KEY_BYTES],
    context: &[u8],
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Vec<u8> {
    let mut nonce = [0; NONCE_BYTES];
    rng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: context,
            },
        )
        .expect("the state fits the cipher's length limit");
    let mut sealed = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    sealed
}

/// The plaintext, if this key and context sealed exactly these bytes.
pub fn open_state(
    key: &[u8; SEALED_STATE_KEY_BYTES],
    context: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_BYTES)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: context,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests;
