//! Account-sealed request identities; never use an advisory response as a terminal outcome.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_wire::OutPoint;

pub(super) const MAX_ACTIVE: usize = 64;
pub(super) const MAX_GLOBAL: usize = 256 * 1024;
pub(super) const MAX_META: usize = 16 * 1024;
pub(super) const MAX_FRAME: usize = 2 * 1024 * 1024;
pub(super) const ROLE: &str = "tenrai-native-private-journal-v1";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicInput {
    pub(crate) transaction: String,
    pub(crate) index: u32,
    pub(crate) amount: u128,
}
impl PublicInput {
    pub(crate) fn point(&self) -> Result<OutPoint> {
        Ok(OutPoint {
            transaction_id: hash(&self.transaction)?,
            output_index: self.index,
        })
    }
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Enter,
    Transfer,
    Exit,
}
impl Kind {
    pub(crate) const fn route(self) -> &'static str {
        match self {
            Self::Enter => "enters",
            Self::Transfer => "transfers",
            Self::Exit => "exits",
        }
    }
    pub(crate) const fn class(self) -> tenrai_traidag::tsp2::cut_items::Tsp2StatementClass {
        use tenrai_traidag::tsp2::cut_items::Tsp2StatementClass as C;
        match self {
            Self::Enter => C::Enter,
            Self::Transfer => C::Transfer,
            Self::Exit => C::Exit,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) kind: Kind,
    /// Canonical network address. Amount is the user's denomination, not selected change.
    pub(crate) destination: String,
    pub(crate) amount: u128,
    /// Explicit EXIT leaves, empty for automatically selected ENTER/TRANSFER sources.
    pub(crate) leaves: Vec<u64>,
}
impl Request {
    pub(crate) fn fingerprint(&self) -> Result<String> {
        ensure!(
            self.destination.len() <= 256 && self.leaves.len() <= 2,
            "private request is oversized"
        );
        Ok(digest(
            b"TRAI/WALLET/PRIVATE-REQUEST",
            &serde_json::to_vec(self)?,
        ))
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Phase {
    Preparing,
    Prepared {
        frame_hash: String,
    },
    Executed {
        height: u64,
        cut_id: String,
        frame_hash: String,
    },
    /// No frame was persisted or posted; the immutable request ID remains closed.
    Aborted,
    ExpiredUnused {
        head: String,
        frame_hash: String,
    },
    Unknown {
        head: String,
        frame_hash: String,
    },
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) role: String,
    pub(crate) archive: String,
    pub(crate) request_id: String,
    pub(crate) account: u32,
    pub(crate) fingerprint: String,
    pub(crate) request: Request,
    pub(crate) kind: Kind,
    pub(crate) digest: String,
    pub(crate) valid_from: u64,
    pub(crate) valid_until: u64,
    pub(crate) public: Vec<PublicInput>,
    pub(crate) leaves: Vec<u64>,
    pub(crate) amount: u128,
    pub(crate) fee: u128,
    pub(crate) phase: Phase,
}
impl Entry {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn intent(
        id: String,
        request: &Request,
        digest: Hash384,
        from: u64,
        until: u64,
        public: Vec<PublicInput>,
        leaves: Vec<u64>,
        amount: u128,
        fee: u128,
    ) -> Result<Self> {
        Ok(Self {
            role: ROLE.to_owned(),
            archive: String::new(),
            request_id: id,
            account: 0,
            fingerprint: request.fingerprint()?,
            request: request.clone(),
            kind: request.kind,
            digest: digest.to_hex(),
            valid_from: from,
            valid_until: until,
            public,
            leaves,
            amount,
            fee,
            phase: Phase::Preparing,
        })
    }
    pub(crate) fn active(&self) -> bool {
        matches!(self.phase, Phase::Preparing | Phase::Prepared { .. })
    }
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.role == ROLE && self.archive.len() == 64,
            "invalid private journal role"
        );
        crate::journal::check_request_id(&self.request_id)?;
        ensure!(self.account < 1 << 31, "invalid private intent account");
        hash(&self.fingerprint)?;
        ensure!(
            self.request.kind == self.kind && self.request.fingerprint()? == self.fingerprint,
            "private receipt intent fingerprint differs from its original request"
        );
        hash(&self.digest)?;
        ensure!(
            self.valid_from <= self.valid_until && self.public.len() <= 8 && self.leaves.len() <= 2,
            "invalid private intent bounds"
        );
        let mut points = std::collections::BTreeSet::new();
        for input in &self.public {
            ensure!(
                input.amount > 0 && points.insert(input.point()?),
                "duplicate or zero private funding input"
            );
        }
        for pair in self.public.windows(2) {
            ensure!(
                pair[0].point()? < pair[1].point()?,
                "private funding outpoints must be strictly ordered"
            );
        }
        let unique = self
            .leaves
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        ensure!(
            unique.len() == self.leaves.len(),
            "duplicate private source leaf"
        );
        ensure!(
            match self.kind {
                Kind::Enter => !self.public.is_empty() && self.leaves.is_empty(),
                Kind::Transfer => self.public.is_empty() && self.leaves.len() == 2,
                Kind::Exit => self.public.is_empty() && !self.leaves.is_empty(),
            },
            "private sources do not match the request class"
        );
        match &self.phase {
            Phase::Prepared { frame_hash } => {
                hash(frame_hash)?;
            }
            Phase::ExpiredUnused { head, frame_hash } | Phase::Unknown { head, frame_hash } => {
                hash(frame_hash)?;
                let bytes = hex::decode(head)?;
                let h = tenrai_traidag::FinalizedHead::decode_record(&bytes)?;
                ensure!(
                    h.height() > self.valid_until,
                    "private expiry receipt precedes signed expiry"
                );
            }
            Phase::Executed {
                height,
                cut_id,
                frame_hash,
            } => {
                hash(frame_hash)?;
                ensure!(
                    (self.valid_from..=self.valid_until).contains(height),
                    "execution is outside signed validity"
                );
                hash(cut_id)?;
            }
            _ => {}
        }
        Ok(())
    }
}
pub(super) fn hash(text: &str) -> Result<Hash384> {
    let value = Hash384::from_hex(text)?;
    ensure!(value.to_hex() == text, "noncanonical private journal hash");
    Ok(value)
}
pub(super) fn digest(domain: &[u8], bytes: &[u8]) -> String {
    sha384_domain_hash(domain, &[bytes]).to_hex()
}
pub(super) fn request_key(account: u32, id: &str) -> Result<String> {
    crate::journal::check_request_id(id)?;
    Ok(digest(
        b"TRAI/WALLET/OPERATION-REQUEST-KEY",
        &[&account.to_be_bytes()[..], id.as_bytes()].concat(),
    ))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicRequestFence {
    pub(super) role: String,
    pub(super) archive: String,
    pub(crate) request_id: String,
    pub(crate) account: u32,
    pub(crate) fingerprint: String,
    pub(crate) transactions: Vec<String>,
    pub(crate) artifacts: Vec<String>,
    #[serde(deserialize_with = "required_budget_rejection")]
    pub(crate) budget_rejection: Option<BudgetRejection>,
}
fn required_budget_rejection<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BudgetRejection>, D::Error> {
    Option::<BudgetRejection>::deserialize(deserializer)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct BudgetRejection {
    pub(crate) maximum_fee_atoms: u128,
    pub(crate) planned_fee_atoms: u128,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublicBudgetRejection {
    pub(crate) request_id: String,
    pub(crate) request_archive_id: String,
    pub(crate) account: u32,
    pub(crate) chain_id: String,
    pub(crate) fingerprint: String,
    pub(crate) maximum_fee_atoms: u128,
    pub(crate) planned_fee_atoms: u128,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ClosedOutcome {
    Finalized { height: u64 },
    ExpiredUnused,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClosedPoint {
    pub(crate) transaction_id: String,
    pub(crate) output_index: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClosedChange {
    pub(crate) address: String,
    pub(crate) amount: u128,
    pub(crate) change_index: Option<u32>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublicClosedReceipt {
    pub(super) role: String,
    pub(super) archive: String,
    pub(crate) transaction_id: String,
    pub(crate) chain_id: String,
    pub(crate) account: u32,
    pub(crate) kind: String,
    pub(crate) sent: u128,
    pub(crate) fee: u128,
    pub(crate) valid_until: u64,
    pub(crate) created_at_millis: u64,
    pub(crate) spends: Vec<ClosedPoint>,
    pub(crate) change: Vec<ClosedChange>,
    pub(crate) artifact_hash: String,
    pub(crate) frame_id: Option<String>,
    pub(crate) head: Vec<u8>,
    pub(crate) outcome: ClosedOutcome,
}
impl PublicClosedReceipt {
    pub(super) fn from_original(
        archive: String,
        sent: &tenrai_wallet::Sent,
        head: Vec<u8>,
        outcome: ClosedOutcome,
    ) -> Result<Self> {
        Ok(Self {
            role: "tenrai-native-public-closed-v1".into(),
            archive,
            transaction_id: sent.transaction_id.to_hex(),
            chain_id: sent.chain_id.to_hex(),
            account: sent.account,
            kind: sent.kind.clone(),
            sent: sent.sent,
            fee: sent.fee,
            valid_until: sent.valid_until,
            created_at_millis: sent.created_at_millis,
            spends: sent
                .spends
                .iter()
                .map(|p| ClosedPoint {
                    transaction_id: p.transaction_id.to_hex(),
                    output_index: p.output_index,
                })
                .collect(),
            change: sent
                .change
                .iter()
                .map(|c| ClosedChange {
                    address: c.address.clone(),
                    amount: c.amount,
                    change_index: c.change_index,
                })
                .collect(),
            artifact_hash: digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &sent.request_artifact()?),
            frame_id: sent.registration_frame()?.map(|f| f.id().to_hex()),
            head,
            outcome,
        })
    }
    pub(crate) fn matches(&self, sent: &tenrai_wallet::Sent) -> Result<()> {
        ensure!(
            self.transaction_id == sent.transaction_id.to_hex()
                && self.chain_id == sent.chain_id.to_hex()
                && self.account == sent.account
                && self.kind == sent.kind
                && self.sent == sent.sent
                && self.fee == sent.fee
                && self.valid_until == sent.valid_until
                && self.artifact_hash
                    == digest(b"TRAI/WALLET/PUBLIC-ARTIFACT", &sent.request_artifact()?),
            "closed summary does not match this exact original artifact"
        );
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub(crate) enum PublicRecovery {
    Active(tenrai_wallet::Sent),
    Closed(PublicClosedReceipt),
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicHalt {
    pub(super) chain_id: String,
    pub(super) genesis_id: String,
    pub(super) accepted: Vec<u8>,
    pub(super) conflicting: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct PrivateExpiredUnused;
impl core::fmt::Display for PrivateExpiredUnused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the original private frame is cryptographically expired unused")
    }
}
impl std::error::Error for PrivateExpiredUnused {}
