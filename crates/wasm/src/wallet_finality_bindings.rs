//! No raw head or caller-provided conflict flag is accepted by these bindings.
use super::*;
#[wasm_bindgen(js_class=WalletRoot)]
impl JsWalletRoot {
    #[wasm_bindgen(js_name=finalityScope)]
    pub fn finality_scope(
        &self,
        network: &str,
        manifest: Option<String>,
    ) -> Result<String, JsError> {
        wallet_finality::Shared::scope(&self.0, network, manifest.as_deref()).map_err(js_error)
    }
    #[wasm_bindgen(js_name=restoreFinalityState)]
    pub fn restore_finality_state(
        &self,
        network: &str,
        manifest: Option<String>,
        sealed: &[u8],
    ) -> Result<(), JsError> {
        self.1
            .restore(&self.0, network, manifest.as_deref(), sealed)
            .map_err(js_error)
    }
    #[wasm_bindgen(js_name=sealFinalityState)]
    pub fn seal_finality_state(
        &self,
        network: &str,
        manifest: Option<String>,
    ) -> Result<Vec<u8>, JsError> {
        self.1
            .seal(&self.0, network, manifest.as_deref())
            .map_err(js_error)
    }
    #[wasm_bindgen(js_name=acknowledgeFinalityState)]
    pub fn acknowledge_finality_state(
        &self,
        network: &str,
        manifest: Option<String>,
        sealed: &[u8],
    ) -> Result<(), JsError> {
        self.1
            .acknowledge(network, manifest.as_deref(), sealed)
            .map_err(js_error)
    }
    #[wasm_bindgen(js_name=finalityDirty)]
    pub fn finality_dirty(&self, network: &str, manifest: Option<String>) -> Result<bool, JsError> {
        self.1.dirty(network, manifest.as_deref()).map_err(js_error)
    }
    #[wasm_bindgen(js_name=finalityHeight)]
    pub fn finality_height(&self, network: &str, manifest: Option<String>) -> Result<u64, JsError> {
        let trust = private_scan::trust_root(network, manifest.as_deref()).map_err(js_error)?;
        Ok(self.1.highest(trust))
    }
    #[wasm_bindgen(js_name=assertFinalitySafe)]
    pub fn assert_finality_safe(
        &self,
        network: &str,
        manifest: Option<String>,
    ) -> Result<(), JsError> {
        let trust = private_scan::trust_root(network, manifest.as_deref()).map_err(js_error)?;
        self.1.ready(trust).map_err(js_error)
    }
    #[wasm_bindgen(js_name=finalityHalted)]
    pub fn finality_halted(
        &self,
        network: &str,
        manifest: Option<String>,
    ) -> Result<bool, JsError> {
        self.1
            .halted(network, manifest.as_deref())
            .map_err(js_error)
    }
}
