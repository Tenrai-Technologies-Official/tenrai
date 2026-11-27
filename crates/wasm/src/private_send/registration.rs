//! Browser registration uses the same explicit capped plan as the native wallet.
use super::*;
use tenrai_traidag::tsp2::wallet::{Tsp2RegistrationFundingCoin, Tsp2RegistrationFundingPlan};

mod inspect;
use tenrai_traidag::tsp2::{
    TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES, Tsp2RecipientRegistryAuthorization,
};
use tenrai_traidag::{FeeRules, LedgerRules, PaymentRules};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePath {
    account: String,
    branch: String,
    index: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationRequest {
    coins: Vec<EnterCoin>,
    change: ChangePath,
    maximum_fee_atoms: String,
    #[serde(default)]
    owner_authorization: Option<String>,
}

#[derive(Serialize)]
struct RegistrationSummary {
    kind: &'static str,
    route: &'static str,
    digest: String,
    funding_transaction_id: String,
    owner: String,
    authorization_id: String,
    owner_authorization: String,
    fee_atoms: String,
    maximum_fee_atoms: String,
    change_atoms: String,
    change_address: String,
    anchor_height: u64,
    valid_until_height: u64,
    inputs: Vec<InputJson>,
    input_amount_atoms: Vec<String>,
    sources: Vec<u64>,
}

/// The complete signed frame and reviewed metadata. The caller persists both before POST.
pub(crate) struct PreparedRegistration {
    frame: Vec<u8>,
    summary: String,
}

impl PreparedRegistration {
    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }
    pub(crate) fn frame(&self) -> Vec<u8> {
        self.frame.clone()
    }
}

struct FundingPlan {
    plan: Tsp2RegistrationFundingPlan,
    coins: Vec<EnterCoin>,
    summary: String,
}

fn funding_error(error: impl ToString) -> ApiError {
    ApiError::PrivateScan(error.to_string())
}

impl PrivateScan {
    /// Public owner identity for selecting its bounded registry proof before any funding plan.
    pub(crate) fn authorization_owner(&self, authorization_hex: &str) -> Result<String, ApiError> {
        let bytes = lower_hex::<TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES>(
            authorization_hex,
            "owner_authorization",
        )?;
        let authorization =
            Tsp2RecipientRegistryAuthorization::from_bytes(&bytes).map_err(funding_error)?;
        authorization.verify().map_err(funding_error)?;
        if authorization.chain_id() != self.account.chain_id() {
            return Err(ApiError::ChainBinding);
        }
        Ok(Address::new(authorization.owner()).to_text(self.network))
    }

    /// Quote exact fees/change for selected coins, without signing any sponsor inputs.
    pub(crate) fn plan_registration(
        &self,
        root: &WalletRoot,
        manifest: &Context,
        request: &str,
    ) -> Result<String, ApiError> {
        Ok(self.registration_plan(root, manifest, request)?.summary)
    }

    /// Sign only the funding plan bounded by the explicitly supplied positive fee cap.
    pub(crate) fn prepare_registration(
        &self,
        root: &WalletRoot,
        manifest: &Context,
        request: &str,
    ) -> Result<PreparedRegistration, ApiError> {
        self.money_ready()?;
        let prepared = self.registration_plan(root, manifest, request)?;
        let mut witnesses = Vec::with_capacity(prepared.coins.len());
        for (index, coin) in prepared.coins.iter().enumerate() {
            let anchor = &prepared.plan.coins()[index];
            let message = prepared
                .plan
                .body()
                .spend_message(index as u32, anchor.amount_atoms, anchor.lock)
                .map_err(funding_error)?;
            let signature = sign_wallet_authorization(
                root,
                &coin.account,
                &coin.branch,
                &coin.index,
                message.as_bytes(),
                SigningPurpose::Spend,
            )?;
            let signature = signature.try_into().map_err(|_| ApiError::Authorization)?;
            witnesses.push(Witness::inline(anchor.public_key, signature));
        }
        let funding =
            WireTransaction::new(prepared.plan.body().clone(), witnesses, manifest.limits)
                .map_err(funding_error)?;
        let frame = prepared.plan.finish(funding).map_err(funding_error)?;
        Ok(PreparedRegistration {
            frame: frame.canonical_bytes(),
            summary: prepared.summary,
        })
    }

    fn registration_plan(
        &self,
        root: &WalletRoot,
        manifest: &Context,
        request: &str,
    ) -> Result<FundingPlan, ApiError> {
        let request: RegistrationRequest = parse_json(request, MAX_PLAN_JSON_BYTES)?;
        let maximum_fee = canonical_u128(&request.maximum_fee_atoms, "maximum_fee_atoms")?;
        if maximum_fee == 0 {
            return Err(ApiError::Field("maximum_fee_atoms"));
        }
        if request.coins.is_empty()
            || request.coins.len()
                > tenrai_traidag::tsp2::registration_frame::TSP2_REGISTRATION_MAX_INPUTS as usize
        {
            return Err(ApiError::Field("coins"));
        }
        let anchor = self.verified_head_anchor()?;
        if manifest.manifest.chain_id.hash() != self.account.chain_id()
            || manifest.manifest.params_hash.hash() != anchor.rules_hash()
            || manifest.network != self.network
        {
            return Err(ApiError::ChainBinding);
        }
        let authorization = if let Some(text) = &request.owner_authorization {
            let bytes = lower_hex::<TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES>(
                text,
                "owner_authorization",
            )?;
            Tsp2RecipientRegistryAuthorization::from_bytes(&bytes).map_err(funding_error)?
        } else {
            Tsp2RecipientRegistryAuthorization::from_bytes(&self.registration()?)
                .map_err(funding_error)?
        };
        authorization
            .verify_for(self.account.chain_id(), anchor.rules_hash())
            .map_err(funding_error)?;
        // Rebuild the authenticated record log before checking registration.
        // This catches an omitted owner before the sponsor pays for a duplicate registration.
        let owner_address = Address::new(authorization.owner()).to_text(self.network);
        if self.registered(Some(&owner_address))? {
            return Err(ApiError::PrivateScan(
                "this private account is already registered".to_owned(),
            ));
        }
        let ledger = LedgerRules::new(
            manifest.limits,
            manifest.mass,
            FeeRules {
                minimum_fee_per_mass: manifest.manifest.minimum_fee_per_mass.atoms(),
            },
        )
        .map_err(funding_error)?;
        let payment = PaymentRules::new(
            self.account.chain_id(),
            manifest.manifest.protocol_version,
            ledger,
        )
        .map_err(funding_error)?;
        let change_key = derive_wallet_public_key(
            root,
            &request.change.account,
            &request.change.branch,
            &request.change.index,
        )?;
        let change_lock = SpendLock::for_mldsa65(change_key.as_bytes());
        let mut ordered = Vec::with_capacity(request.coins.len());
        for coin in request.coins {
            let outpoint = OutPoint {
                transaction_id: Hash384(lower_hex::<48>(&coin.transaction_id, "transaction_id")?),
                output_index: canonical_u32(&coin.output_index, "output_index")?,
            };
            let key = derive_wallet_public_key(root, &coin.account, &coin.branch, &coin.index)?;
            let funding_coin = Tsp2RegistrationFundingCoin {
                outpoint,
                amount_atoms: canonical_u128(&coin.amount, "amount")?,
                lock: SpendLock::for_mldsa65(key.as_bytes()),
                public_key: key.to_bytes(),
            };
            ordered.push((funding_coin, coin));
        }
        ordered.sort_unstable_by_key(|(funding, _)| funding.outpoint);
        let (funding_coins, coins): (Vec<_>, Vec<_>) = ordered.into_iter().unzip();
        let height = anchor.height();
        let from = height.checked_add(1).ok_or(ApiError::Value)?;
        let until = height
            .checked_add(TSP2_STATEMENT_VALIDITY_CUTS)
            .ok_or(ApiError::Value)?;
        let owner = Address::new(authorization.owner()).to_text(self.network);
        let authorization_id = hex::encode(authorization.id().as_bytes());
        let owner_authorization = hex::encode(authorization.encode());
        let plan = Tsp2RegistrationFundingPlan::new(
            authorization,
            anchor.rules_hash(),
            payment,
            funding_coins,
            change_lock,
            from,
            until,
            maximum_fee,
        )
        .map_err(funding_error)?;
        let txid = hex::encode(plan.body().transaction_id().as_bytes());
        let summary = serde_json::to_string(&RegistrationSummary {
            kind: "private_register",
            route: "registrations",
            digest: txid.clone(),
            funding_transaction_id: txid,
            owner,
            authorization_id,
            owner_authorization,
            fee_atoms: plan.fee_atoms().to_string(),
            maximum_fee_atoms: maximum_fee.to_string(),
            change_atoms: plan.change_atoms().to_string(),
            change_address: Address::new(change_lock).to_text(self.network),
            anchor_height: height,
            valid_until_height: until,
            inputs: plan
                .coins()
                .iter()
                .map(|coin| InputJson {
                    transaction_id: hex::encode(coin.outpoint.transaction_id.as_bytes()),
                    output_index: coin.outpoint.output_index,
                })
                .collect(),
            input_amount_atoms: plan
                .coins()
                .iter()
                .map(|coin| coin.amount_atoms.to_string())
                .collect(),
            sources: Vec::new(),
        })
        .map_err(|_| ApiError::Response)?;
        Ok(FundingPlan {
            plan,
            coins,
            summary,
        })
    }
}
