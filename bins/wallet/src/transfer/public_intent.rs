//! One canonical semantic request for CLI and daemon; transport and presentation never enter it.
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use tenrai_primitives::{
    AddressNetwork, Hash384,
    params::consensus::{MAX_OUTPUTS, MAX_TRANSPARENT_PAYLOAD_BYTES},
    parse_trai_amount, sha384_domain_hash,
};
#[derive(Clone)]
pub(crate) struct PublicIntent(Value);
fn fee(value: &str) -> Result<Value> {
    let value = value.trim();
    Ok(match value {
        "minimum" | "normal" | "priority" => json!({"priority":value}),
        _ => {
            json!({"total_atoms":parse_trai_amount(value).map_err(|_|anyhow!("invalid fee policy"))?.to_string()})
        }
    })
}
impl PublicIntent {
    fn payments(
        method: &str,
        payments: &[tenrai_wire::TxOutput],
        payload: &[u8],
        policy: &str,
        subtract: bool,
        compound: bool,
    ) -> Result<Self> {
        ensure!(
            payload.len() <= MAX_TRANSPARENT_PAYLOAD_BYTES,
            "payment payload exceeds its limit"
        );
        let payments = payments
            .iter()
            .map(|output| {
                json!({"lock":hex::encode(output.lock.as_bytes()),
            "amount_atoms":output.amount.to_string()})
            })
            .collect::<Vec<_>>();
        Ok(Self(
            json!({"method":method,"payments":payments,"payload_hex":hex::encode(payload),
            "fee":fee(policy)?,"subtract_fee":subtract,"compound_first":compound}),
        ))
    }
    pub(crate) fn send(
        network: AddressNetwork,
        to: &str,
        amount: &str,
        policy: &str,
        payload: &[u8],
        subtract: bool,
        compound: bool,
    ) -> Result<Self> {
        let address = super::recipient(to, network)?;
        let amount = parse_trai_amount(amount.trim())?;
        ensure!(amount > 0, "payment amount must be positive");
        Self::payments(
            "send",
            &[tenrai_wire::TxOutput {
                amount,
                lock: address.lock(),
            }],
            payload,
            policy,
            subtract,
            compound,
        )
    }
    pub(crate) fn burn(amount: &str, policy: &str) -> Result<Self> {
        let amount = parse_trai_amount(amount.trim())?;
        ensure!(amount > 0, "burn amount must be positive");
        Self::payments(
            "burn",
            &[tenrai_wire::TxOutput {
                amount,
                lock: tenrai_primitives::SpendLock::BURN,
            }],
            &[],
            policy,
            false,
            false,
        )
    }
    pub(crate) fn many(
        network: AddressNetwork,
        recipients: &[String],
        policy: &str,
        payload: &[u8],
        subtract: bool,
        compound: bool,
    ) -> Result<Self> {
        let (payments, per_recipient) = super::batch_recipients(recipients, network, MAX_OUTPUTS)?;
        let payload = super::batch_payload(payload.to_vec(), &per_recipient)?;
        Self::payments("send_many", &payments, &payload, policy, subtract, compound)
    }
    pub(crate) fn sweep(network: AddressNetwork, to: Option<&str>, policy: &str) -> Result<Self> {
        let destination = to.map(|to| super::recipient(to, network)).transpose()?;
        Ok(Self(
            json!({"method":"sweep","to_lock":destination.map(|address|hex::encode(address.lock().as_bytes())),
            "compound":to.is_none(),"fee":fee(policy)?}),
        ))
    }
    /// A retry cannot silently remove or change the caller's signing budget.
    pub(crate) fn with_fee_cap(mut self, maximum: Option<u128>) -> Self {
        if let Some(maximum) = maximum {
            self.0["maximum_fee_atoms"] = json!(maximum.to_string());
        }
        self
    }
    pub(crate) fn primary_kind(&self) -> &'static str {
        match self.0["method"].as_str() {
            Some("send") => "payment",
            Some("send_many") => "batch_payment",
            Some("burn") => "burn",
            Some("sweep") if self.0["compound"] == true => "compound",
            Some("sweep") => "sweep",
            _ => unreachable!("constructors fix the request method"),
        }
    }
    pub(crate) fn fingerprint(&self, chain: Hash384, account: u32) -> Result<String> {
        let bytes =
            serde_json::to_vec(&json!({"chain":chain.to_hex(),"account":account,"intent":self.0}))?;
        Ok(sha384_domain_hash(b"TRAI/WALLET/PUBLIC-INTENT/V1", &[&bytes]).to_hex())
    }
}
#[cfg(test)]
mod tests;
