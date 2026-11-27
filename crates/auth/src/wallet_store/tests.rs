use super::*;
use rand_core::OsRng;

const CHAIN: [u8; WALLET_STORE_ID_BYTES] = [0x31; WALLET_STORE_ID_BYTES];
const GENESIS: [u8; WALLET_STORE_ID_BYTES] = [0x41; WALLET_STORE_ID_BYTES];
const RECORD: &str = "wallet:automation";

#[test]
fn a_store_record_authenticates_the_full_root_and_exact_context() {
    let root = WalletRoot::new(&[51; 32], "full passphrase").unwrap();
    let restored = WalletRoot::new(&[51; 32], "full passphrase").unwrap();
    let other_passphrase = WalletRoot::new(&[51; 32], "another passphrase").unwrap();
    let other_root = WalletRoot::new(&[52; 32], "full passphrase").unwrap();
    let plain = br#"{"sweep_to":"account","mode":"never","text":"private draft"}"#;
    let sealed =
        seal_wallet_store_record(&root, &CHAIN, &GENESIS, 3, RECORD, plain, &mut OsRng).unwrap();
    assert_eq!(
        sealed.len(),
        plain.len() + WALLET_STORE_RECORD_OVERHEAD_BYTES
    );
    assert!(!sealed.windows(plain.len()).any(|window| window == plain));
    assert_eq!(
        open_wallet_store_record(&restored, &CHAIN, &GENESIS, 3, RECORD, &sealed)
            .unwrap()
            .as_slice(),
        plain
    );
    let aad = context(&CHAIN, &GENESIS, 3, RECORD).unwrap();
    assert!(open_state(&[0; SEALED_STATE_KEY_BYTES], &aad, &sealed).is_none());
    for wrong_root in [&other_passphrase, &other_root] {
        assert!(matches!(
            open_wallet_store_record(wrong_root, &CHAIN, &GENESIS, 3, RECORD, &sealed),
            Err(WalletStoreRecordError::Authentication)
        ));
    }
    for (chain, genesis, account, record) in [
        ([0x32; WALLET_STORE_ID_BYTES], GENESIS, 3, RECORD),
        (CHAIN, [0x42; WALLET_STORE_ID_BYTES], 3, RECORD),
        (CHAIN, GENESIS, 4, RECORD),
        (CHAIN, GENESIS, 3, "wallet:confirm"),
        (CHAIN, GENESIS, 3, "wallet:automation "),
    ] {
        assert!(matches!(
            open_wallet_store_record(&root, &chain, &genesis, account, record, &sealed),
            Err(WalletStoreRecordError::Authentication)
        ));
    }
}

#[test]
fn store_records_use_fresh_nonces_and_refuse_mutation_and_truncation() {
    let root = WalletRoot::new(&[53; 32], "").unwrap();
    let first =
        seal_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, b"draft", &mut OsRng).unwrap();
    let second =
        seal_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, b"draft", &mut OsRng).unwrap();
    assert_ne!(&first[..24], &second[..24]);
    assert_ne!(first, second);
    for position in [0, 23, 24, first.len() - 1] {
        let mut changed = first.clone();
        changed[position] ^= 1;
        assert!(open_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, &changed).is_err());
    }
    for length in 0..first.len() {
        assert!(
            open_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, &first[..length]).is_err()
        );
    }
    let mut extended = first.clone();
    extended.push(0);
    assert!(open_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, &extended).is_err());
    let empty =
        seal_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, b"", &mut OsRng).unwrap();
    assert_eq!(empty.len(), WALLET_STORE_RECORD_OVERHEAD_BYTES);
    assert!(
        open_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, &empty)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn store_record_context_and_size_limits_are_enforced() {
    let root = WalletRoot::new(&[54; 32], "").unwrap();
    let too_long = "x".repeat(WALLET_STORE_RECORD_ID_MAX_BYTES + 1);
    for record in ["", "newline\n", "nul\0", "nonascii\u{e4}", &too_long] {
        assert_eq!(
            seal_wallet_store_record(&root, &CHAIN, &GENESIS, 0, record, b"", &mut OsRng),
            Err(WalletStoreRecordError::RecordId)
        );
    }
    assert!(matches!(
        seal_wallet_store_record(&root, &CHAIN, &GENESIS, 1 << 31, RECORD, b"", &mut OsRng),
        Err(WalletStoreRecordError::Derivation(
            Mldsa65DerivationError::PathComponent
        ))
    ));
    let record = "x".repeat(WALLET_STORE_RECORD_ID_MAX_BYTES);
    let mut plain = vec![0x5a; WALLET_STORE_RECORD_MAX_BYTES];
    let sealed =
        seal_wallet_store_record(&root, &CHAIN, &GENESIS, 0, &record, &plain, &mut OsRng).unwrap();
    assert_eq!(sealed.len(), WALLET_STORE_RECORD_MAX_SEALED_BYTES);
    assert_eq!(
        open_wallet_store_record(&root, &CHAIN, &GENESIS, 0, &record, &sealed)
            .unwrap()
            .as_slice(),
        plain
    );
    plain.push(0);
    assert_eq!(
        seal_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, &plain, &mut OsRng),
        Err(WalletStoreRecordError::Size)
    );
    let mut oversized = sealed;
    oversized.push(0);
    assert!(matches!(
        open_wallet_store_record(&root, &CHAIN, &GENESIS, 0, RECORD, &oversized),
        Err(WalletStoreRecordError::Size)
    ));
}
