//! Opaque advisory checkpoint capability. It cannot authorize spends or operational receipts.
use super::*;
use serde::{Deserialize, Serialize};
use tenrai_auth::WalletCoinCacheKey;
const PROGRESS: usize = 4 * 1024 * 1024;
const SEALED: usize = 16 * 1024 * 1024;
const PURPOSE: &str = "browser-public-coin-resume-v1";
const SAFE: u64 = 9_007_199_254_740_991;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Checkpoint {
    generation: String,
    root: String,
    coin_count: u64,
    total_atoms: String,
    progress: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    purpose: String,
    scope: String,
    checkpoint: Checkpoint,
}
fn valid(checkpoint: &Checkpoint) -> Result<(), ApiError> {
    if checkpoint.generation.len() != 32
        || checkpoint
            .generation
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        || checkpoint.root.len() != 96
        || checkpoint
            .root
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        || checkpoint.coin_count > SAFE
        || checkpoint.progress.len() > PROGRESS
    {
        return Err(ApiError::Field("public coin checkpoint"));
    }
    let amount = crate::text::canonical_u128(&checkpoint.total_atoms, "public coin total")?;
    if (amount == 0) != (checkpoint.coin_count == 0) || amount < u128::from(checkpoint.coin_count) {
        return Err(ApiError::Field("public coin checkpoint total"));
    }
    serde_json::from_str::<serde::de::IgnoredAny>(&checkpoint.progress)
        .map_err(|_| ApiError::Field("public coin progress"))?;
    Ok(())
}
struct Cache {
    key: WalletCoinCacheKey,
    scope: String,
    chain: String,
}
impl Cache {
    fn new(
        root: &tenrai_auth::WalletRoot,
        network: &str,
        manifest: Option<&str>,
        account: u32,
    ) -> Result<Self, ApiError> {
        let trust = private_scan::trust_root(network, manifest)?;
        let chain = trust.rules().chain_id();
        let genesis = trust.descriptor().genesis_id();
        let key = tenrai_auth::derive_wallet_coin_cache_key(
            root,
            chain.as_bytes(),
            genesis.as_bytes(),
            account,
        )
        .map_err(|_| ApiError::Derivation)?;
        let scope = format!(
            "tenrai-public-cache:{}:{}:{}:{account}",
            hd::wallet_fingerprint(root)?,
            chain.to_hex(),
            genesis.to_hex()
        );
        Ok(Self {
            key,
            scope,
            chain: chain.to_hex(),
        })
    }
    fn bucket(&self, point: &str) -> Result<String, ApiError> {
        if point.len() != 104
            || point
                .bytes()
                .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        {
            return Err(ApiError::Field("public outpoint"));
        }
        let bytes: [u8; 52] = hex::decode(point)
            .map_err(|_| ApiError::Field("public outpoint"))?
            .try_into()
            .map_err(|_| ApiError::Field("public outpoint"))?;
        Ok(hex::encode(self.key.bucket(&bytes))[..5].to_owned())
    }
    fn hash(&self, domain: &str, bytes: &[u8]) -> Result<String, ApiError> {
        let valid = match domain {
            "coin_row" => (1..=1024).contains(&bytes.len()),
            "coin_chain" => bytes.is_empty() || bytes.len() == 96,
            "coin_end" => bytes.len() == 56,
            "coin_branch" => bytes.len() == 256 * 48,
            "coin_root" => bytes.len() == 16 * 48,
            _ => false,
        };
        if !valid {
            return Err(ApiError::Field("public cache hash domain or bounded input"));
        }
        Ok(tenrai_primitives::sha384_domain_hash(
            b"TENRAI_PUBLIC_COIN_CACHE_HASH_V1",
            &[domain.as_bytes(), bytes],
        )
        .to_hex())
    }
    fn seal(&self, text: &str) -> Result<Vec<u8>, ApiError> {
        let checkpoint: Checkpoint = crate::text::parse_json(text, SEALED)?;
        valid(&checkpoint)?;
        let envelope = Envelope {
            version: 1,
            purpose: PURPOSE.into(),
            scope: self.scope.clone(),
            checkpoint,
        };
        let plain = serde_json::to_vec(&envelope).map_err(|_| ApiError::Response)?;
        if plain.len() > SEALED - 40 {
            return Err(ApiError::Range("public checkpoint"));
        }
        self.key
            .seal(&plain, &mut rand_core::OsRng)
            .map_err(|_| ApiError::Unlock)
    }
    fn open(&self, sealed: &[u8]) -> Result<String, ApiError> {
        if !(40..=SEALED).contains(&sealed.len()) {
            return Err(ApiError::Range("public checkpoint"));
        }
        let plain = self.key.open(sealed).map_err(|_| ApiError::Unlock)?;
        let text =
            std::str::from_utf8(&plain).map_err(|_| ApiError::Field("public checkpoint UTF8"))?;
        let envelope: Envelope = crate::text::parse_json(text, SEALED)?;
        if envelope.version != 1 || envelope.purpose != PURPOSE || envelope.scope != self.scope {
            return Err(ApiError::Field("public checkpoint scope or format"));
        }
        valid(&envelope.checkpoint)?;
        serde_json::to_string(&envelope.checkpoint).map_err(|_| ApiError::Response)
    }
}
#[wasm_bindgen(js_name=PublicCoinCache)]
pub struct JsPublicCoinCache(Cache);
#[wasm_bindgen(js_class=PublicCoinCache)]
impl JsPublicCoinCache {
    #[wasm_bindgen(constructor)]
    pub fn new(
        root: &JsWalletRoot,
        network: &str,
        manifest: Option<String>,
        account: u32,
    ) -> Result<Self, JsError> {
        Cache::new(&root.0, network, manifest.as_deref(), account)
            .map(Self)
            .map_err(js_error)
    }
    #[wasm_bindgen(getter)]
    pub fn scope(&self) -> String {
        self.0.scope.clone()
    }
    #[wasm_bindgen(getter,js_name=chainId)]
    pub fn chain_id(&self) -> String {
        self.0.chain.clone()
    }
    pub fn bucket(&self, point: &str) -> Result<String, JsError> {
        self.0.bucket(point).map_err(js_error)
    }
    pub fn hash(&self, domain: &str, bytes: &[u8]) -> Result<String, JsError> {
        self.0.hash(domain, bytes).map_err(js_error)
    }
    pub fn seal(&self, checkpoint: &str) -> Result<Vec<u8>, JsError> {
        self.0.seal(checkpoint).map_err(js_error)
    }
    pub fn open(&self, sealed: &[u8]) -> Result<String, JsError> {
        self.0.open(sealed).map_err(js_error)
    }
}
#[cfg(test)]
mod tests;
