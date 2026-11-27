//! Pool-only reservation commit. All cryptography and finalized-state reads run before this.
use super::*;
use tenrai_wire::AnchorInput;

#[expect(
    clippy::large_enum_variant,
    reason = "one item an admission, handed straight to the pool"
)]
enum VerifiedItem {
    Transfer(Tsp2AdmittedTransfer),
    Enter(Tsp2AdmittedEnter),
    Exit(Tsp2AdmittedExit),
    Registration(Tsp2AdmittedRegistration),
}
/// The object cannot be constructed from unverified bytes or a caller-supplied digest.
pub struct Tsp2PreparedPoolItem {
    value: VerifiedItem,
    bytes: u64,
}
impl Tsp2PreparedPoolItem {
    pub fn transfer(value: Tsp2AdmittedTransfer) -> Self {
        let bytes = value.wire_len();
        Self {
            value: VerifiedItem::Transfer(value),
            bytes,
        }
    }
    pub fn enter(value: Tsp2AdmittedEnter) -> Self {
        let bytes = value.frame_bytes().len() as u64;
        Self {
            value: VerifiedItem::Enter(value),
            bytes,
        }
    }
    pub fn exit(value: Tsp2AdmittedExit) -> Self {
        let bytes = value.frame_bytes().len() as u64;
        Self {
            value: VerifiedItem::Exit(value),
            bytes,
        }
    }
    pub fn registration(value: Tsp2AdmittedRegistration) -> Self {
        let bytes = value.encode().len() as u64;
        Self {
            value: VerifiedItem::Registration(value),
            bytes,
        }
    }
    pub fn id(&self) -> Tsp2ItemId {
        match &self.value {
            VerifiedItem::Transfer(v) => Tsp2ItemId::Statement(Tsp2StatementId {
                class: Tsp2StatementClass::Transfer,
                digest: v.statement_digest(),
            }),
            VerifiedItem::Enter(v) => Tsp2ItemId::Statement(Tsp2StatementId {
                class: Tsp2StatementClass::Enter,
                digest: v.statement_digest(),
            }),
            VerifiedItem::Exit(v) => Tsp2ItemId::Statement(Tsp2StatementId {
                class: Tsp2StatementClass::Exit,
                digest: v.statement_digest(),
            }),
            VerifiedItem::Registration(v) => Tsp2ItemId::Registration(v.id()),
        }
    }
    pub fn rules(&self) -> crate::RuleSetId {
        match &self.value {
            VerifiedItem::Transfer(v) => v.rules(),
            VerifiedItem::Enter(v) => v.statement().prefix().rules(),
            VerifiedItem::Exit(v) => v.statement().prefix().rules(),
            VerifiedItem::Registration(v) => crate::RuleSetId {
                protocol_version: v.funding().body().protocol_version(),
                params_hash: v.rules_hash(),
            },
        }
    }
    pub fn validity(&self) -> (u64, u64) {
        match &self.value {
            VerifiedItem::Transfer(v) => (v.valid_from_height(), v.valid_until_height()),
            VerifiedItem::Enter(v) => (
                v.statement().prefix().valid_from_height,
                v.statement().prefix().valid_until_height,
            ),
            VerifiedItem::Exit(v) => (
                v.statement().prefix().valid_from_height,
                v.statement().prefix().valid_until_height,
            ),
            VerifiedItem::Registration(v) => (v.valid_from_height(), v.valid_until_height()),
        }
    }
    pub fn nullifiers(&self) -> Vec<Tsp2NoteNullifier> {
        match &self.value {
            VerifiedItem::Transfer(v) => v.nullifiers().to_vec(),
            VerifiedItem::Exit(v) => v.nullifiers().to_vec(),
            _ => Vec::new(),
        }
    }
    pub fn inputs(&self) -> &[OutPoint] {
        match &self.value {
            VerifiedItem::Enter(v) => v.inputs(),
            VerifiedItem::Registration(v) => v.inputs(),
            _ => &[],
        }
    }
    pub fn anchor_inputs(&self) -> &[AnchorInput] {
        match &self.value {
            VerifiedItem::Enter(v) => v.anchor_inputs(),
            VerifiedItem::Registration(v) => v.anchor_inputs(),
            _ => &[],
        }
    }
    pub fn owner(&self) -> Option<SpendLock> {
        match &self.value {
            VerifiedItem::Registration(v) => Some(v.owner()),
            _ => None,
        }
    }
    pub fn matches_payments(&self, rules: PaymentRules) -> bool {
        match &self.value {
            VerifiedItem::Enter(v) => {
                v.funding().body().protocol_version() == rules.protocol_version()
                    && v.funding().body().rules_hash() == rules.ledger().hash()
            }
            VerifiedItem::Registration(v) => v.runs_with(rules),
            _ => true,
        }
    }
}

impl Tsp2PrivatePool {
    /// Cheap local count/byte/conflict checks. A named due item may evict only after verification.
    pub fn preflight_prepared(
        &self,
        item: &Tsp2PreparedPoolItem,
        due: bool,
    ) -> Result<(), Tsp2PoolError> {
        self.preflight_candidate(
            item.id(),
            item.bytes,
            item.owner(),
            &item.nullifiers(),
            item.inputs(),
            due,
        )
    }
    pub fn preflight_candidate(
        &self,
        id: Tsp2ItemId,
        bytes: u64,
        owner: Option<SpendLock>,
        nullifiers: &[Tsp2NoteNullifier],
        inputs: &[OutPoint],
        due: bool,
    ) -> Result<(), Tsp2PoolError> {
        if self.holds(id) {
            return Err(Tsp2PoolError::Known);
        }
        if bytes > self.limits.max_bytes {
            return Err(Tsp2PoolError::Full);
        }
        if due {
            return Ok(());
        }
        if let Some(owner) = owner {
            if self.registrations.contains_key(&owner) {
                return Err(Tsp2PoolError::Known);
            }
            if self.registrations.len() >= self.limits.max_registrations {
                return Err(Tsp2PoolError::Full);
            }
            if self.bytes.saturating_add(bytes) > self.limits.max_bytes {
                return Err(Tsp2PoolError::Full);
            }
        } else {
            self.check_budget(bytes)?;
        }
        if inputs
            .iter()
            .any(|input| self.enter_inputs.contains_key(input))
        {
            return Err(Tsp2PoolError::InputInPool);
        }
        if nullifiers.iter().any(|nf| self.spenders.contains_key(nf)) {
            return Err(Tsp2PoolError::SpentInPool);
        }
        Ok(())
    }
    /// The caller rechecked the opaque capability against an unchanged finalized-state token.
    /// No cryptography, database access, or proof parsing occurs in this reservation section.
    pub fn commit_prepared(
        &mut self,
        item: Tsp2PreparedPoolItem,
        due: bool,
    ) -> Result<Tsp2ItemId, Tsp2PoolError> {
        self.preflight_prepared(&item, due)?;
        if due {
            self.remove_spent(item.nullifiers());
            self.remove_spending(item.inputs().iter().copied());
            if let Some(owner) = item.owner() {
                self.remove_registered([owner]);
            }
            while self.preflight_prepared(&item, false).is_err() {
                let Some(oldest) = self.oldest_statement() else {
                    return Err(Tsp2PoolError::Full);
                };
                if !self.remove(oldest) {
                    return Err(Tsp2PoolError::Full);
                }
            }
        }
        let id = item.id();
        let bytes = item.bytes;
        match item.value {
            VerifiedItem::Transfer(value) => {
                self.insert(value);
            }
            VerifiedItem::Enter(value) => {
                let digest = value.statement_digest();
                for point in value.inputs() {
                    self.enter_inputs.insert(*point, digest);
                }
                let sequence = self.next();
                self.bytes += bytes;
                self.enters.insert(
                    digest,
                    Pooled {
                        statement: value,
                        sequence,
                        bytes,
                    },
                );
            }
            VerifiedItem::Exit(value) => {
                let digest = value.statement_digest();
                for nf in value.nullifiers() {
                    self.spenders.insert(*nf, digest);
                }
                let sequence = self.next();
                self.bytes += bytes;
                self.exits.insert(
                    digest,
                    Pooled {
                        statement: value,
                        sequence,
                        bytes,
                    },
                );
            }
            VerifiedItem::Registration(value) => {
                let owner = value.owner();
                for point in value.inputs() {
                    self.enter_inputs.insert(*point, value.id());
                }
                self.registration_ids.insert(value.id(), owner);
                let sequence = self.next();
                self.bytes += bytes;
                self.registrations.insert(
                    owner,
                    Pooled {
                        statement: value,
                        sequence,
                        bytes,
                    },
                );
            }
        }
        Ok(id)
    }
}
