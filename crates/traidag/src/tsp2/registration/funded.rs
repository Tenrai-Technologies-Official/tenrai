//! Verified owner authorization and transparent funding of one recipient registration.

use tenrai_primitives::{Hash384, SpendLock};
use tenrai_wire::{AnchorInput, OutPoint, WireTransaction};

use super::Tsp2RecipientRecord;
use super::chain::Tsp2ArtifactError;
use super::class_admission::Tsp2TransparentInputs;
use super::recipient_registry_bundle::ensure_recipient_sampler_eligible;
use super::registration_frame::Tsp2RegistrationFrame;
use super::registration_funding::tsp2_registration_fee_quote;
use crate::{KeyRegistryRecord, PaymentRules};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2AdmittedRegistration {
    frame: Tsp2RegistrationFrame,
    id: Hash384,
    inputs: Vec<AnchorInput>,
    key_records: Vec<KeyRegistryRecord>,
    fee_atoms: u128,
    payment_rules: PaymentRules,
}

fn refused(error: impl ToString) -> Tsp2ArtifactError {
    Tsp2ArtifactError::Malformed(error.to_string())
}

impl Tsp2AdmittedRegistration {
    pub fn admit_funded(
        frame: Tsp2RegistrationFrame,
        chain_id: Hash384,
        rules_hash: Hash384,
        rules: PaymentRules,
        current_height: u64,
        inputs: &impl Tsp2TransparentInputs,
    ) -> Result<Self, Tsp2ArtifactError> {
        let authorization = frame.authorization();
        ensure_recipient_sampler_eligible(authorization.record()).map_err(refused)?;
        authorization
            .verify_for(chain_id, rules_hash)
            .map_err(refused)?;
        frame
            .funding()
            .validate(rules.ledger().transaction_limits())
            .map_err(refused)?;
        let body = frame.funding().body();
        if body.chain_id() != rules.chain_id()
            || body.chain_id() != chain_id
            || body.protocol_version() != rules.protocol_version()
            || body.rules_hash() != rules.ledger().hash()
        {
            return Err(refused(
                "registration funding belongs to another chain or ledger rules",
            ));
        }
        if body.valid_until_height() < current_height {
            return Err(refused("registration funding has expired"));
        }
        let mut records = Vec::with_capacity(body.inputs().len());
        let mut total = 0_u128;
        for outpoint in body.inputs() {
            let input = inputs
                .unspent(*outpoint)
                .map_err(refused)?
                .ok_or(Tsp2ArtifactError::InputSpent)?;
            total = total
                .checked_add(input.amount)
                .ok_or_else(|| refused("registration inputs overflow"))?;
            records.push(input);
        }
        let change = body.outputs().iter().try_fold(0_u128, |total, output| {
            total
                .checked_add(output.amount)
                .ok_or_else(|| refused("registration change overflows"))
        })?;
        let fee_atoms = total
            .checked_sub(change)
            .ok_or_else(|| refused("registration change exceeds its inputs"))?;
        let quote = tsp2_registration_fee_quote(frame.funding(), rules).map_err(refused)?;
        if fee_atoms < quote.minimum_fee_atoms {
            return Err(refused(
                "registration funding is below its pinned fee floor",
            ));
        }
        let key_records = inputs
            .verify_funding_witnesses(frame.funding(), &records)
            .map_err(refused)?;
        Ok(Self {
            id: frame.id(),
            frame,
            inputs: records,
            key_records,
            fee_atoms,
            payment_rules: rules,
        })
    }

    pub const fn id(&self) -> Hash384 {
        self.id
    }
    pub fn authorization_id(&self) -> Hash384 {
        self.frame.authorization().id()
    }
    pub const fn owner(&self) -> SpendLock {
        self.frame.authorization().owner()
    }
    pub const fn record(&self) -> &Tsp2RecipientRecord {
        self.frame.authorization().record()
    }
    pub const fn chain_id(&self) -> Hash384 {
        self.frame.authorization().chain_id()
    }
    pub const fn rules_hash(&self) -> Hash384 {
        self.frame.authorization().rules_hash()
    }
    pub const fn funding(&self) -> &WireTransaction {
        self.frame.funding()
    }
    pub fn inputs(&self) -> &[OutPoint] {
        self.frame.funding().body().inputs()
    }
    pub(crate) fn anchor_inputs(&self) -> &[AnchorInput] {
        &self.inputs
    }
    pub(crate) fn key_records(&self) -> &[KeyRegistryRecord] {
        &self.key_records
    }
    pub const fn fee_atoms(&self) -> u128 {
        self.fee_atoms
    }
    pub fn valid_from_height(&self) -> u64 {
        self.funding().body().valid_from_height()
    }
    pub fn valid_until_height(&self) -> u64 {
        self.funding().body().valid_until_height()
    }
    pub fn encode(&self) -> Vec<u8> {
        self.frame.canonical_bytes()
    }

    pub fn runs_with(&self, rules: PaymentRules) -> bool {
        self.payment_rules == rules
    }

    pub(crate) fn require_execution(
        &self,
        predecessor: &super::Tsp2StateRecord,
    ) -> Result<(), super::cut_transition::Tsp2CutTransitionError> {
        let height = predecessor.height().checked_add(1).ok_or_else(|| {
            super::cut_transition::Tsp2CutTransitionError::Registry(
                "registration height overflows".to_owned(),
            )
        })?;
        if self.chain_id() != predecessor.chain_id()
            || self.rules_hash() != predecessor.rules_hash()
            || self.funding().body().protocol_version() != predecessor.protocol_version()
            || height < self.valid_from_height()
            || height > self.valid_until_height()
        {
            return Err(super::cut_transition::Tsp2CutTransitionError::Registry(
                "registration funding belongs to another execution context".to_owned(),
            ));
        }
        Ok(())
    }

    pub(crate) fn effect(&self) -> Tsp2CutRegistrationFunding {
        Tsp2CutRegistrationFunding {
            registration_id: self.id,
            authorization_id: self.authorization_id(),
            owner: self.owner(),
            transaction: self.funding().clone(),
            anchor_inputs: self.anchor_inputs().to_vec(),
            key_records: self.key_records().to_vec(),
            fee_atoms: self.fee_atoms,
            payment_rules: self.payment_rules,
        }
    }
}

/// Transparent effects authorized by a verified funded registration. The cut applies them in
/// the same staged update as the registry append; a failed input never leaves a charged owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2CutRegistrationFunding {
    registration_id: Hash384,
    authorization_id: Hash384,
    owner: SpendLock,
    transaction: WireTransaction,
    anchor_inputs: Vec<AnchorInput>,
    key_records: Vec<KeyRegistryRecord>,
    fee_atoms: u128,
    payment_rules: PaymentRules,
}

impl Tsp2CutRegistrationFunding {
    pub const fn registration_id(&self) -> Hash384 {
        self.registration_id
    }
    pub const fn authorization_id(&self) -> Hash384 {
        self.authorization_id
    }
    pub const fn owner(&self) -> SpendLock {
        self.owner
    }
    pub const fn transaction(&self) -> &WireTransaction {
        &self.transaction
    }
    pub fn inputs(&self) -> &[OutPoint] {
        self.transaction.body().inputs()
    }
    pub fn anchor_inputs(&self) -> &[AnchorInput] {
        &self.anchor_inputs
    }
    pub fn key_records(&self) -> &[KeyRegistryRecord] {
        &self.key_records
    }
    pub const fn fee_atoms(&self) -> u128 {
        self.fee_atoms
    }

    pub(crate) fn require_payment_rules(&self, rules: PaymentRules) -> bool {
        let body = self.transaction.body();
        self.payment_rules == rules
            && body.chain_id() == rules.chain_id()
            && body.protocol_version() == rules.protocol_version()
            && body.rules_hash() == rules.ledger().hash()
            && tsp2_registration_fee_quote(&self.transaction, rules)
                .is_ok_and(|quote| self.fee_atoms >= quote.minimum_fee_atoms)
    }
}
