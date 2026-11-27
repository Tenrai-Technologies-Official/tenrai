use super::*;

#[test]
fn every_network_has_its_own_wallet_folder() {
    let profile = Path::new("profile").join("Tenrai");
    assert_eq!(
        wallet_file_in(Some(&profile), "mainnet"),
        profile.join("wallet").join("mainnet").join("wallet.vault")
    );
    assert_ne!(
        wallet_file_in(Some(&profile), "mainnet"),
        wallet_file_in(Some(&profile), "testnet")
    );
}

#[test]
fn without_a_profile_folder_the_wallet_is_in_the_working_directory() {
    assert_eq!(
        wallet_file_in(None, "mainnet"),
        PathBuf::from("wallet.vault")
    );
}

#[test]
fn companion_files_keep_the_wallet_file_name() {
    assert_eq!(
        beside(Path::new("dir/wallet.vault"), ".pass"),
        PathBuf::from("dir/wallet.vault.pass")
    );
}
