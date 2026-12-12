use super::*;
use rand_core::RngCore;
use std::path::PathBuf;
use tenrai_client_api::{AtomAmount, Hash384Hex, OutPointDto, UtxoRecord};

pub(super) struct Fixture {
    pub directory: PathBuf,
    pub vault: PathBuf,
    pub wallet: Wallet,
    pub trust: TrustedGenesisFinalityBundle,
}
impl Fixture {
    pub fn new() -> Self {
        let parent = std::env::var_os("TENRAI_TEST_CWD")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let mut nonce = [0; 16];
        OsRng.try_fill_bytes(&mut nonce).unwrap();
        let directory = parent.join(format!("retained-coins-{}", hex::encode(nonce)));
        tenrai_platform::create_private_directory(&directory).unwrap();
        let directory = std::fs::canonicalize(directory).unwrap();
        let vault = directory.join("wallet");
        let wallet = Wallet::create(
            &vault,
            b"correct horse battery staple",
            crate::MnemonicWords::TwentyFour,
            "",
        )
        .unwrap()
        .into_wallet();
        let trust = tenrai_traidag::compiled_mainnet_trusted_genesis_finality_bundle().unwrap();
        Self {
            directory,
            vault,
            wallet,
            trust,
        }
    }
    pub fn scope(&self, account: u32) -> Scope {
        Scope::new(&self.wallet, &self.vault, self.trust, account).unwrap()
    }
    pub fn key(&self) -> WalletCoinCacheKey {
        self.wallet
            .coin_cache_key(
                self.trust.rules().chain_id(),
                self.trust.descriptor().genesis_id(),
                0,
            )
            .unwrap()
    }
    pub fn fresh(&self, account: u32) -> Account {
        let mut value = Account {
            account,
            network: self.trust.rules().network().address_network(),
            owned: BTreeMap::new(),
            active: BTreeSet::new(),
            last_receive: None,
            last_change: None,
            holdings: inventory::Inventory::temporary().unwrap(),
            checkpoint: None,
            ready: false,
            totals: checked_totals::CheckedTotals::default(),
            crowded: Vec::new(),
            synced: BTreeMap::new(),
            names: BTreeMap::new(),
            indexed_height: 0,
            spent: Vec::new(),
            room: Default::default(),
        };
        value
            .derive(&self.wallet, AddressBranch::Receive, 0)
            .unwrap();
        value
            .derive(&self.wallet, AddressBranch::Change, 0)
            .unwrap();
        value
    }
    pub async fn attach(&self, account: &mut Account) -> bool {
        self.try_attach(account).await.unwrap()
    }
    pub async fn try_attach(&self, account: &mut Account) -> Result<bool, AccountError> {
        let scope = self.scope(account.account);
        let inventory = inventory::Inventory::retained_in(
            &self.directory,
            scope.namespace().unwrap(),
            Arc::new(
                self.wallet
                    .coin_cache_key(
                        self.trust.rules().chain_id(),
                        self.trust.descriptor().genesis_id(),
                        account.account,
                    )
                    .unwrap(),
            ),
        )
        .unwrap();
        account
            .attach_retained(
                &self.wallet,
                scope,
                Arc::new(
                    self.wallet
                        .coin_cache_key(
                            self.trust.rules().chain_id(),
                            self.trust.descriptor().genesis_id(),
                            account.account,
                        )
                        .unwrap(),
                ),
                inventory,
            )
            .await
    }
    pub async fn seed(&self, account: &mut Account) {
        account.begin_cache_update().await.unwrap();
        let first = account
            .at(&self.wallet, AddressBranch::Receive, 0)
            .unwrap()
            .address;
        account.hold(&first, &record(1, 100, 3)).unwrap();
        account.hold(&first, &record(2, 200, 4)).unwrap();
        for address in account.addresses() {
            account.synced.insert(address, 5);
        }
        account.indexed_height = 5;
        account.last_receive = Some(0);
        account.active.insert(first);
        account.finish_cache_update().await.unwrap();
        account.ready = true;
    }
    pub fn database(&self, account: u32) -> PathBuf {
        self.directory
            .join("tenrai-retained-public-coins-v1")
            .join(self.scope(account).namespace().unwrap().to_hex())
            .join("coins.sqlite")
    }
    pub fn metadata(&self) -> Completed {
        let db = rusqlite::Connection::open(self.database(0)).unwrap();
        let sealed: Vec<u8> = db
            .query_row("SELECT sealed FROM checkpoint", [], |r| r.get(0))
            .unwrap();
        serde_json::from_slice(&self.key().open(&sealed).unwrap()).unwrap()
    }
    pub fn replace_metadata(&self, metadata: &Completed) {
        let bytes = serde_json::to_vec(metadata).unwrap();
        let sealed = self.key().seal(&bytes, &mut OsRng).unwrap();
        rusqlite::Connection::open(self.database(0))
            .unwrap()
            .execute("UPDATE checkpoint SET sealed=?1", [sealed])
            .unwrap();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Delete only the fixed cache names and vault created by this fixture, never recursively.
        let root = self.directory.join("tenrai-retained-public-coins-v1");
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    for file in ["coins.sqlite", "coins.sqlite-journal", "owner.lock"] {
                        let _ = std::fs::remove_file(path.join(file));
                    }
                    let _ = std::fs::remove_dir(path);
                }
            }
            let _ = std::fs::remove_file(root.join(".maintenance.lock"));
            let _ = std::fs::remove_dir(root);
        }
        let _ = std::fs::remove_file(&self.vault);
        let _ = std::fs::remove_dir(&self.directory);
    }
}
pub(super) fn record(marker: u8, atoms: u128, height: u64) -> UtxoRecord {
    UtxoRecord {
        outpoint: OutPointDto {
            transaction_id: Hash384Hex::new(Hash384([marker; 48])),
            output_index: 0,
        },
        amount: AtomAmount::new(atoms),
        source: UtxoSource::Regular,
        created_finalized_height: height,
    }
}
