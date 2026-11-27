//! Validate the complete restored publication before trusting its reservation metadata.
use super::*;
use tenrai_traidag::tsp2::{
    Tsp2RegistrationFrame, registration_frame::TSP2_REGISTRATION_MAX_FRAME_BYTES,
    registration_funding::tsp2_registration_fee_quote,
};
use tenrai_wire::AnchorInput;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationValues {
    input_amount_atoms: Vec<String>,
    maximum_fee_atoms: String,
}

#[derive(Serialize)]
struct RestoredRegistration {
    class: &'static str,
    digest: String,
    funding_transaction_id: String,
    frame_id: String,
    owner: String,
    authorization_id: String,
    fee_atoms: String,
    maximum_fee_atoms: String,
    change_atoms: String,
    change_address: Option<String>,
    valid_from_height: u64,
    valid_until_height: u64,
    inputs: Vec<InputJson>,
    input_amount_atoms: Vec<String>,
    output_commitments: Vec<String>,
}

impl PrivateScan {
    /// Read the signed input amounts from the sealed request. The wire carries
    /// only outpoints.
    pub(crate) fn registration_frame_info(
        &self,
        frame_hex: &str,
        metadata: &str,
    ) -> Result<String, ApiError> {
        if frame_hex.is_empty() || frame_hex.len() > 2 * TSP2_REGISTRATION_MAX_FRAME_BYTES {
            return Err(ApiError::RequestTooLarge);
        }
        if !frame_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ApiError::Field("frame"));
        }
        let metadata: ReservationValues = parse_json(metadata, MAX_PLAN_JSON_BYTES)?;
        let cap = canonical_u128(&metadata.maximum_fee_atoms, "maximum_fee_atoms")?;
        if cap == 0 {
            return Err(ApiError::Field("maximum_fee_atoms"));
        }
        let rules = self.state.finality().rules();
        let limits = rules.largest(|profile| {
            profile
                .execution_rules()
                .ledger()
                .transaction_limits()
                .max_wire_bytes
        });
        let mut transaction_limits = rules
            .genesis()
            .execution_rules()
            .ledger()
            .transaction_limits();
        transaction_limits.max_wire_bytes = limits;
        let bytes = hex::decode(frame_hex).map_err(|_| ApiError::Field("frame"))?;
        let frame = Tsp2RegistrationFrame::from_canonical_bytes(&bytes, transaction_limits)
            .map_err(funding_error)?;
        let funding = frame.funding();
        let body = funding.body();
        let profile = rules.at(body.valid_from_height());
        let payment = PaymentRules::from_execution_rules(profile.execution_rules());
        if body.chain_id() != self.account.chain_id()
            || body.protocol_version() != payment.protocol_version()
            || body.rules_hash() != payment.ledger().hash()
            || profile.tsp2_parameters().private_profile().is_none()
        {
            return Err(ApiError::ChainBinding);
        }
        frame
            .authorization()
            .verify_for(self.account.chain_id(), profile.params_hash())
            .map_err(funding_error)?;
        if body.inputs().len() != metadata.input_amount_atoms.len()
            || funding.witnesses().len() != body.inputs().len()
            || body.outputs().len() > 1
        {
            return Err(ApiError::Field("input_amount_atoms"));
        }
        let mut anchors = Vec::with_capacity(body.inputs().len());
        let mut total = 0_u128;
        for (witness, amount) in funding.witnesses().iter().zip(&metadata.input_amount_atoms) {
            let amount = canonical_u128(amount, "input_amount_atoms")?;
            let public_key = witness.inline_public_key().ok_or(ApiError::Witness)?;
            if amount == 0 {
                return Err(ApiError::Field("input_amount_atoms"));
            }
            total = total.checked_add(amount).ok_or(ApiError::Value)?;
            anchors.push(AnchorInput {
                amount,
                lock: SpendLock::for_mldsa65(public_key),
            });
        }
        tenrai_wire::verify_input_authorizations(funding, &anchors).map_err(funding_error)?;
        let change = body
            .outputs()
            .iter()
            .try_fold(0_u128, |sum, output| sum.checked_add(output.amount))
            .ok_or(ApiError::Value)?;
        let fee = total.checked_sub(change).ok_or(ApiError::Value)?;
        let quote = tsp2_registration_fee_quote(funding, payment).map_err(funding_error)?;
        if fee < quote.minimum_fee_atoms || fee > cap {
            return Err(ApiError::Field("maximum_fee_atoms"));
        }
        let txid = hex::encode(funding.transaction_id().as_bytes());
        serde_json::to_string(&RestoredRegistration {
            class: "private_register",
            digest: txid.clone(),
            funding_transaction_id: txid,
            frame_id: hex::encode(frame.id().as_bytes()),
            owner: Address::new(frame.authorization().owner()).to_text(self.network),
            authorization_id: hex::encode(frame.authorization().id().as_bytes()),
            fee_atoms: fee.to_string(),
            maximum_fee_atoms: cap.to_string(),
            change_atoms: change.to_string(),
            change_address: body
                .outputs()
                .first()
                .map(|output| Address::new(output.lock).to_text(self.network)),
            valid_from_height: body.valid_from_height(),
            valid_until_height: body.valid_until_height(),
            inputs: body
                .inputs()
                .iter()
                .map(|point| InputJson {
                    transaction_id: hex::encode(point.transaction_id.as_bytes()),
                    output_index: point.output_index,
                })
                .collect(),
            input_amount_atoms: metadata.input_amount_atoms,
            output_commitments: Vec::new(),
        })
        .map_err(|_| ApiError::Response)
    }
}
