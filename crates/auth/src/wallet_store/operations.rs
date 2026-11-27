//! Local operational authority; never an account-view or private-prover witness key.
use super::*;
const RECORD_ID: &str = "native-operational-journal-v1";
/// Opaque wallet-wide authority. Only the full HD root can derive it; no raw-key export exists.
/// Context includes the independently trusted Genesis descriptor, never a peer-supplied value.
pub struct WalletOperationsKey {
    chain_id: [u8; WALLET_STORE_ID_BYTES],
    genesis_id: [u8; WALLET_STORE_ID_BYTES],
    key: Zeroizing<[u8; SEALED_STATE_KEY_BYTES]>,
    context: Vec<u8>,
}
pub fn derive_wallet_operations_key(
    root: &WalletRoot,
    chain_id: &[u8; WALLET_STORE_ID_BYTES],
    genesis_id: &[u8; WALLET_STORE_ID_BYTES],
) -> Result<WalletOperationsKey, WalletStoreRecordError> {
    // Reuse the existing hardened STORE_PURPOSE branch, with a new exact record context.
    // TSP2 account owner/scan/prover secrets cannot derive this sibling HD branch.
    let context = context(chain_id, genesis_id, 0, RECORD_ID)?;
    let key = key(root, 0, &context)?;
    Ok(WalletOperationsKey {
        chain_id: *chain_id,
        genesis_id: *genesis_id,
        key,
        context,
    })
}
impl WalletOperationsKey {
    pub const fn chain_id(&self) -> &[u8; WALLET_STORE_ID_BYTES] {
        &self.chain_id
    }
    pub const fn genesis_id(&self) -> &[u8; WALLET_STORE_ID_BYTES] {
        &self.genesis_id
    }
    pub fn seal(
        &self,
        bytes: &[u8],
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, WalletStoreRecordError> {
        if bytes.len() > WALLET_STORE_RECORD_MAX_BYTES {
            return Err(WalletStoreRecordError::Size);
        }
        Ok(seal_state(&self.key, &self.context, bytes, rng))
    }
    pub fn open(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletStoreRecordError> {
        if !(WALLET_STORE_RECORD_OVERHEAD_BYTES..=WALLET_STORE_RECORD_MAX_SEALED_BYTES)
            .contains(&sealed.len())
        {
            return Err(WalletStoreRecordError::Size);
        }
        open_state(&self.key, &self.context, sealed).ok_or(WalletStoreRecordError::Authentication)
    }
}
impl core::fmt::Debug for WalletOperationsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WalletOperationsKey([REDACTED])")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    #[test]
    fn operational_authority_is_reproducible_chain_root_and_purpose_bound() {
        let root = WalletRoot::new(&[51; 32], "").unwrap();
        let other = WalletRoot::new(&[52; 32], "").unwrap();
        let first = derive_wallet_operations_key(&root, &[7; 48], &[9; 48]).unwrap();
        let again = derive_wallet_operations_key(&root, &[7; 48], &[9; 48]).unwrap();
        let sealed = first.seal(b"private operation", &mut OsRng).unwrap();
        assert_eq!(&*again.open(&sealed).unwrap(), b"private operation");
        assert!(
            derive_wallet_operations_key(&root, &[8; 48], &[9; 48])
                .unwrap()
                .open(&sealed)
                .is_err()
        );
        assert!(
            derive_wallet_operations_key(&other, &[7; 48], &[9; 48])
                .unwrap()
                .open(&sealed)
                .is_err()
        );
        let different = seal_wallet_store_record(
            &root,
            &[7; 48],
            &[9; 48],
            0,
            "wallet:public-cache",
            b"private operation",
            &mut OsRng,
        )
        .unwrap();
        assert!(first.open(&different).is_err());
        assert!(
            derive_wallet_operations_key(&root, &[7; 48], &[10; 48])
                .unwrap()
                .open(&sealed)
                .is_err()
        );
        let account = crate::derive_tsp2_account_keys(&root, &[7; 48], 0).unwrap();
        assert_ne!(&*first.key, account.owner_authorization_secret());
        assert!(
            open_state(
                account.owner_authorization_secret(),
                &first.context,
                &sealed
            )
            .is_none()
        );
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(first.open(&tampered).is_err());
        assert!(!format!("{first:?}").contains("private operation"));
    }
}
