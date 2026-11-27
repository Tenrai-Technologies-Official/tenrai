//! A dedicated full-root context; generic page-chosen store record IDs cannot emulate it.
use super::*;
const DOMAIN: &[u8] = b"TENRAI-WALLET-SHARED-FINALITY-V1";
const MAX_SEALED: usize = 65_536;
const PURPOSE: u32 = 0x4647; // FG, separate from generic STORE and coin-cache CC.
fn binding(chain: &[u8; 48], genesis: &[u8; 48]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 96);
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(chain);
    bytes.extend_from_slice(genesis);
    bytes
}
fn private_key(
    root: &WalletRoot,
    context: &[u8],
) -> Result<Zeroizing<[u8; SEALED_STATE_KEY_BYTES]>, WalletStoreRecordError> {
    let secret = root.hardened_secret(&[PURPOSE, TENRAI_COIN_TYPE, 0])?;
    let mut derive = Shake256::default();
    derive.update(DOMAIN);
    derive.update(context);
    derive.update(secret.as_ref());
    let mut key = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    derive.finalize_xof().read(&mut *key);
    Ok(key)
}
pub fn seal_wallet_finality_guard(
    root: &WalletRoot,
    chain: &[u8; 48],
    genesis: &[u8; 48],
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<Vec<u8>, WalletStoreRecordError> {
    if plaintext.len() > MAX_SEALED - WALLET_STORE_RECORD_OVERHEAD_BYTES {
        return Err(WalletStoreRecordError::Size);
    }
    let context = binding(chain, genesis);
    let secret = private_key(root, &context)?;
    Ok(seal_state(&secret, &context, plaintext, rng))
}
pub fn open_wallet_finality_guard(
    root: &WalletRoot,
    chain: &[u8; 48],
    genesis: &[u8; 48],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletStoreRecordError> {
    if !(WALLET_STORE_RECORD_OVERHEAD_BYTES..=MAX_SEALED).contains(&sealed.len()) {
        return Err(WalletStoreRecordError::Size);
    }
    let context = binding(chain, genesis);
    let secret = private_key(root, &context)?;
    open_state(&secret, &context, sealed).ok_or(WalletStoreRecordError::Authentication)
}
#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    #[test]
    fn a_page_selected_record_id_cannot_create_or_open_an_opaque_finality_guard() {
        let root = WalletRoot::new(&[69; 32], "").unwrap();
        let chain = [7; 48];
        let genesis = [9; 48];
        let guard =
            seal_wallet_finality_guard(&root, &chain, &genesis, b"verified Rust facts", &mut OsRng)
                .unwrap();
        assert_eq!(
            &*open_wallet_finality_guard(&root, &chain, &genesis, &guard).unwrap(),
            b"verified Rust facts"
        );
        for id in [
            "wallet:shared-finality-v1",
            "native-operational-journal-v1",
            "TENRAI-WALLET-SHARED-FINALITY-V1",
        ] {
            assert!(open_wallet_store_record(&root, &chain, &genesis, 0, id, &guard).is_err());
            let arbitrary = seal_wallet_store_record(
                &root,
                &chain,
                &genesis,
                0,
                id,
                b"unverified page flags",
                &mut OsRng,
            )
            .unwrap();
            assert!(open_wallet_finality_guard(&root, &chain, &genesis, &arbitrary).is_err());
        }
        assert!(open_wallet_finality_guard(&root, &[8; 48], &genesis, &guard).is_err());
        assert!(open_wallet_finality_guard(&root, &chain, &[10; 48], &guard).is_err());
        assert!(
            open_wallet_finality_guard(
                &WalletRoot::new(&[70; 32], "").unwrap(),
                &chain,
                &genesis,
                &guard
            )
            .is_err()
        );
    }
}
