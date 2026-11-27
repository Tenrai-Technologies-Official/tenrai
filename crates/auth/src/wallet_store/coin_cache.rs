//! An advisory cache capability cannot authenticate an operational journal or spending witness.
use super::*;
const RECORD_ID: &str = "native-public-coin-cache-v1";
// Disjoint from addresses, messenger, private accounts, generic store records and operational keys.
const COIN_CACHE_PURPOSE: u32 = 0x4343;
const KEY_DOMAIN: &[u8] = b"TENRAI-WALLET-COIN-CACHE-KEY";

pub struct WalletCoinCacheKey {
    key: Zeroizing<[u8; SEALED_STATE_KEY_BYTES]>,
    context: Vec<u8>,
}

pub fn derive_wallet_coin_cache_key(
    root: &WalletRoot,
    chain_id: &[u8; WALLET_STORE_ID_BYTES],
    genesis_id: &[u8; WALLET_STORE_ID_BYTES],
    account: u32,
) -> Result<WalletCoinCacheKey, WalletStoreRecordError> {
    let context = context(chain_id, genesis_id, account, RECORD_ID)?;
    let secret = root.hardened_secret(&[COIN_CACHE_PURPOSE, TENRAI_COIN_TYPE, account])?;
    let mut xof = Shake256::default();
    xof.update(KEY_DOMAIN);
    xof.update(&[FORMAT]);
    xof.update(&(context.len() as u32).to_be_bytes());
    xof.update(&context);
    xof.update(&*secret);
    let mut key = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    xof.finalize_xof().read(&mut *key);
    Ok(WalletCoinCacheKey { key, context })
}
impl WalletCoinCacheKey {
    /// Private placement prevents a remote gift sender from grinding one hot cache bucket.
    /// The native store uses16bits, browser stores may use20; this is never a consensus value.
    pub fn bucket(&self, outpoint: &[u8; 52]) -> [u8; 3] {
        use hmac::{Hmac, Mac};
        use sha2::Sha512;
        let mut derive = Hmac::<Sha512>::new_from_slice(&*self.key)
            .expect("HMAC accepts every fixed-length key");
        Mac::update(&mut derive, b"TENRAI-WALLET-COIN-CACHE-BUCKET/1");
        Mac::update(&mut derive, &(self.context.len() as u32).to_be_bytes());
        Mac::update(&mut derive, &self.context);
        let digest = derive.finalize().into_bytes();
        let mut subkey = Zeroizing::new([0u8; 64]);
        subkey.copy_from_slice(&digest);
        let mut assign =
            Hmac::<Sha512>::new_from_slice(&*subkey).expect("HMAC accepts every fixed-length key");
        Mac::update(&mut assign, outpoint);
        let digest = assign.finalize().into_bytes();
        [digest[0], digest[1], digest[2]]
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
impl core::fmt::Debug for WalletCoinCacheKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WalletCoinCacheKey([REDACTED])")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    #[test]
    fn advisory_key_is_account_chain_genesis_wallet_and_operational_purpose_separated() {
        let root = WalletRoot::new(&[37; 32], "").unwrap();
        let other = WalletRoot::new(&[38; 32], "").unwrap();
        let cache = derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 0).unwrap();
        let sealed = cache.seal(b"completed advisory cache", &mut OsRng).unwrap();
        assert_eq!(
            &*derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 0)
                .unwrap()
                .open(&sealed)
                .unwrap(),
            b"completed advisory cache"
        );
        for key in [
            derive_wallet_coin_cache_key(&other, &[7; 48], &[9; 48], 0).unwrap(),
            derive_wallet_coin_cache_key(&root, &[8; 48], &[9; 48], 0).unwrap(),
            derive_wallet_coin_cache_key(&root, &[7; 48], &[10; 48], 0).unwrap(),
            derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 1).unwrap(),
        ] {
            assert!(key.open(&sealed).is_err())
        }
        let operations = derive_wallet_operations_key(&root, &[7; 48], &[9; 48]).unwrap();
        assert!(operations.open(&sealed).is_err());
        let authority = operations
            .seal(b"operational authority", &mut OsRng)
            .unwrap();
        assert!(cache.open(&authority).is_err());
        let generic = seal_wallet_store_record(
            &root,
            &[7; 48],
            &[9; 48],
            0,
            RECORD_ID,
            b"completed advisory cache",
            &mut OsRng,
        )
        .unwrap();
        assert!(cache.open(&generic).is_err());
        assert!(
            open_wallet_store_record(&root, &[7; 48], &[9; 48], 0, RECORD_ID, &sealed).is_err()
        );
        assert!(!format!("{cache:?}").contains("completed advisory cache"));
    }
    #[test]
    fn bucket_assignment_is_reproducible_and_context_keyed_without_exporting_the_key() {
        let root = WalletRoot::new(&[37; 32], "").unwrap();
        let other = WalletRoot::new(&[38; 32], "").unwrap();
        let point = [9; 52];
        let key = derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 0).unwrap();
        let again = derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 0).unwrap();
        assert_eq!(key.bucket(&point), again.bucket(&point));
        let alternatives = [
            derive_wallet_coin_cache_key(&other, &[7; 48], &[9; 48], 0).unwrap(),
            derive_wallet_coin_cache_key(&root, &[8; 48], &[9; 48], 0).unwrap(),
            derive_wallet_coin_cache_key(&root, &[7; 48], &[10; 48], 0).unwrap(),
            derive_wallet_coin_cache_key(&root, &[7; 48], &[9; 48], 1).unwrap(),
        ];
        assert!(
            alternatives
                .iter()
                .any(|other| other.bucket(&point) != key.bucket(&point))
        );
        assert!((0..16u8).any(|suffix| {
            let mut changed = point;
            changed[51] = suffix;
            key.bucket(&changed) != key.bucket(&point)
        }));
    }
}
