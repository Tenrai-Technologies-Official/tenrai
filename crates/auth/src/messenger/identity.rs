use hmac::{Hmac, Mac};
use libcrux_ml_kem::mlkem512::{self, MlKem512KeyPair, MlKem512PrivateKey};
use sha2::{Digest, Sha384, Sha512};
use tenrai_primitives::Hash384;
use zeroize::Zeroizing;

use super::{MESSENGER_KEY_BYTES, MessengerError};
use crate::{WalletRoot, derivation::derive_messenger_secret};

const KEY_LABEL: &[u8] = b"TENRAI-MESSENGER-v1/KEY";
const ACCEPT_LABEL: &[u8] = b"TENRAI-MESSENGER-v1/ACCEPT";
const ID_DOMAIN: &[u8] = b"TENRAI-MESSENGER-v1/ID";

/// One ML-KEM-512 key per wallet, from its own hardened branch of the wallet root.
pub struct MessengerIdentity {
    secret: Zeroizing<[u8; 32]>,
    keys: MlKem512KeyPair,
}

impl MessengerIdentity {
    pub fn derive(root: &WalletRoot) -> Result<Self, MessengerError> {
        let secret = derive_messenger_secret(root).map_err(|_| MessengerError::Crypto)?;
        let randomness = mac(secret.as_slice(), &[KEY_LABEL])?;
        let keys = mlkem512::generate_key_pair(*randomness);
        Ok(Self { secret, keys })
    }

    pub fn public_key(&self) -> &[u8; MESSENGER_KEY_BYTES] {
        self.keys.pk()
    }

    pub fn id(&self) -> String {
        messenger_id(self.public_key())
    }

    pub(super) fn private_key(&self) -> &MlKem512PrivateKey {
        self.keys.private_key()
    }

    /// Every device of the wallet answers a request with the same capsule, so a restored wallet reads its chats.
    pub(super) fn accept_randomness(
        &self,
        request: &Hash384,
    ) -> Result<Zeroizing<[u8; 32]>, MessengerError> {
        let wide = mac(self.secret.as_slice(), &[ACCEPT_LABEL, &request.0])?;
        let mut randomness = Zeroizing::new([0; 32]);
        randomness.copy_from_slice(&wide[..32]);
        Ok(randomness)
    }
}

impl core::fmt::Debug for MessengerIdentity {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("MessengerIdentity([REDACTED])")
    }
}

/// `TRM-` and eight groups, 128 bits of the digest of a messenger key.
pub fn messenger_id(public_key: &[u8]) -> String {
    let digest = Sha384::new()
        .chain_update(ID_DOMAIN)
        .chain_update(public_key)
        .finalize();
    let (pairs, _) = digest[..16].as_chunks::<2>();
    let groups = pairs
        .iter()
        .map(|pair| format!("{:04X}", u16::from_be_bytes(*pair)))
        .collect::<Vec<_>>();
    format!("TRM-{}", groups.join("-"))
}

pub(super) fn mac(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 64]>, MessengerError> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).map_err(|_| MessengerError::Crypto)?;
    for part in parts {
        mac.update(part);
    }
    let mut output = Zeroizing::new([0; 64]);
    output.copy_from_slice(&mac.finalize().into_bytes());
    Ok(output)
}
