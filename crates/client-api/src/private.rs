use crate::{ApiVersion, AtomAmount, Hash384Hex, InputView, OutPointDto};
use serde::{Deserialize, Serialize};

/// Private-lane activation, proof profile, fee and resource limits, and authenticated
/// state counters. The note tree is append-only and spends record nullifiers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateTransferStatus {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    /// False until a rule-set version activates private transfers.
    pub active: bool,
    pub protocol: PrivateProofProtocol,
    pub limits: PrivateTransferLimits,
    pub fees: PrivateFeeRule,
    pub capacity: PrivateCapacity,
    pub notes: PrivateNoteCounts,
    pub pool: PrivatePoolCounts,
}

/// What the chain can run privately, apart from its transparent budget, and how much recent
/// cuts used: at most `statements_per_minute` statements at the target cut interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCapacity {
    pub cut_interval_millis: u64,
    pub statements_per_minute: u64,
    /// The last finalized cuts under private rules counted, and what they ran.
    pub recent_cuts: u64,
    pub recent_statements: u64,
    pub recent_registrations: u64,
}

/// One certified bridge from an epoch end to the next, which a client verifies from its own
/// last verified anchor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityBridge {
    pub api_version: ApiVersion,
    pub source_height: u64,
    pub target_height: u64,
    /// The canonical bridge, hexadecimal.
    pub bytes: String,
}

/// A finalized cut with the quorum that finalized it and the proof of the committee behind
/// that quorum, for a client to verify from the epoch end before the cut.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizedCutProofAnswer {
    pub api_version: ApiVersion,
    pub height: u64,
    /// The canonical proof, hexadecimal.
    pub proof: String,
}

/// The nullifiers from a height on with the nodes that prove them on top of the root the
/// client named. The client inserts them itself and compares the result with the root of a
/// finalized cut, so no spend can stay hidden.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateNullifierUpdate {
    pub api_version: ApiVersion,
    /// The canonical proof, hexadecimal.
    pub proof: String,
    /// Where the next page starts, none once the proof reaches the height asked for.
    pub next_height: Option<u64>,
}

/// The one proof protocol the node's verifier accepts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateProofProtocol {
    pub name: String,
    /// The commitment to the pinned verifier keys of all circuits, which the rule set's
    /// parameter hash takes, hexadecimal.
    pub verifier_keys_digest: String,
    /// Every circuit with the digest of its pinned verifier key; a proof verifies only under the
    /// key of its own circuit.
    pub circuits: Vec<PrivateCircuitKey>,
    /// The security level the protocol is designed for. A target, not a
    /// completed qualification: see `security_qualification`.
    pub target_security_bits: u16,
    pub security_qualification: PrivateSecurityQualification,
    /// Steps of the security argument still open for review.
    pub open_review_items: Vec<String>,
    /// Verifier work charged per proof, in microseconds of one reference core.
    pub verifier_work_units: u64,
    /// Heap charged per verification.
    pub verifier_scratch_bytes: u64,
    /// The largest proof of this protocol measured so far; sizes vary with the
    /// queries drawn from the transcript.
    pub largest_measured_proof_bytes: u64,
    /// False while measured proofs exceed `limits.max_proof_bytes`: the
    /// protocol cannot be used under these limits.
    pub fits_consensus_limits: bool,
}

/// One circuit of the protocol: `transfer`, `enter-1`, `enter-2`, `exit-1` or `exit-2`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCircuitKey {
    pub circuit: String,
    /// The digest of the circuit's pinned verifier key, hexadecimal.
    pub verifier_key_digest: String,
}

/// How far the security argument for the target level has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivateSecurityQualification {
    /// Internal qualification has open steps.
    Incomplete,
    /// Internal code review and the required proof qualification have completed.
    /// Independent review is separate from this state.
    InternallyQualified,
    /// Complete and independently reviewed.
    Complete,
}

/// The consensus limits of one private transfer; while private transfers are
/// inactive, those of the prepared release profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateTransferLimits {
    pub max_proof_bytes: u64,
    pub max_wire_bytes: u64,
    pub sources: u8,
    pub outputs: u8,
    /// Private statements of all classes together, and recipient registrations, one cut runs
    /// at most.
    pub statements_per_cut: u16,
    pub registrations_per_cut: u16,
}

/// The fee of a private transfer is its logical mass times the minimum fee per
/// mass times `multiplier`; `burned_percent` of every fee is burned. The values
/// of an active resource schedule are absent while none is active. ENTERs and
/// EXITs follow the same rule.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateFeeRule {
    pub multiplier: u64,
    pub burned_percent: u8,
    pub schedule_digest: Option<String>,
    pub minimum_fee_per_mass: Option<AtomAmount>,
    pub minimum_note_value: Option<AtomAmount>,
    /// The fee of a statement at the schedule's limits, which covers any transfer, ENTER or
    /// EXIT; wallets pay it, so a fee never depends on the size a proof turns out to have.
    pub transfer_fee: Option<AtomAmount>,
    /// What each resource adds to `transfer_fee`; empty while no schedule is active.
    pub components: Vec<PrivateFeeComponent>,
    /// Atomic recipient-publication funding; absent while no private profile is active.
    #[serde(default)]
    pub registration: Option<crate::PrivateRegistrationFeeRule>,
}

/// One resource of a statement at the schedule's limits: the mass counts `units` of it at
/// `mass_per_unit`, and `fee` is that mass times the minimum fee per mass times the multiplier.
/// The resources are `wire_bytes`, `proof_bytes`, `verifier_work`, `scratch_kib`, `queue_bytes`,
/// `note_appends`, `nullifiers` and `recovery_bytes`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateFeeComponent {
    pub resource: String,
    pub units: u64,
    pub mass_per_unit: u64,
    pub fee: AtomAmount,
}

/// One private statement as anyone may see it: what it spent and created in public. Never the
/// amounts it moved privately, its owners, or who paid whom.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateStatement {
    pub api_version: ApiVersion,
    /// `transfer`, `enter` or `exit`.
    pub class: String,
    pub digest: Hash384Hex,
    /// The finalized cut that ran it; none while it waits in the node's pool.
    pub height: Option<u64>,
    pub cut_id: Option<Hash384Hex>,
    /// The cuts from the one that ran it to the head; 0 while it waits.
    pub confirmations: u64,
    /// Work blocks registered since, as far as the node counts them.
    pub work_confirmations: Option<u64>,
    pub finalized_at_millis: Option<u64>,
    /// None where the node no longer keeps the statement's bytes.
    pub details: Option<PrivateStatementDetails>,
}

/// Private statements, newest first: those waiting in the node's pool on the first page, then the
/// ones finalized cuts ran, whole cuts at a time. Nothing but their class and where they ran.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateStatementList {
    pub api_version: ApiVersion,
    pub statements: Vec<PrivateStatementRow>,
    /// Asks for the next page as `before`; none at the end of what this node keeps.
    pub next_before: Option<u64>,
}

/// One statement of a [`PrivateStatementList`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateStatementRow {
    /// `transfer`, `enter` or `exit`.
    pub class: String,
    pub digest: Hash384Hex,
    /// The finalized cut that ran it; none while it waits in the node's pool.
    pub height: Option<u64>,
    pub confirmations: u64,
    pub finalized_at_millis: Option<u64>,
}

/// The public content of a private statement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateStatementDetails {
    /// Bytes of the statement with its proof, and of the proof alone.
    pub bytes: u64,
    pub proof_bytes: u64,
    pub fee: AtomAmount,
    pub anchor_height: u64,
    pub valid_from_height: u64,
    pub valid_until_height: u64,
    /// The nullifiers it made permanent.
    pub nullifiers: Vec<Hash384Hex>,
    /// The notes it appended.
    pub notes: Vec<PrivateStatementNote>,
    /// An ENTER: the transparent outputs it spent and the value it brought in.
    pub spent: Vec<InputView>,
    pub entered: Option<AtomAmount>,
    /// An EXIT: the output it created, the address it pays and the value it paid out.
    pub created: Option<OutPointDto>,
    pub address: Option<String>,
    pub exited: Option<AtomAmount>,
}

/// The private items a finalized cut ran, in the order it ran them: recipient registrations by
/// their ID, then statements by class and digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCutItems {
    pub api_version: ApiVersion,
    pub height: u64,
    pub registrations: Vec<Hash384Hex>,
    pub statements: Vec<PrivateCutStatement>,
}

/// One statement a cut ran: `transfer`, `enter` or `exit`, and its digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCutStatement {
    pub class: String,
    pub digest: Hash384Hex,
}

/// A note a statement appended: its commitment and the digest of its capsule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateStatementNote {
    pub commitment: Hash384Hex,
    pub capsule_digest: Hash384Hex,
}

/// The finalized private state: the notes of the note tree, the registered recipients and the
/// value the notes hold. A spent note stays in the tree; only its nullifier marks it spent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateNoteCounts {
    pub appended: u64,
    /// Leaves the note tree can hold, as a decimal string (2^64).
    pub capacity: String,
    pub records: u64,
    pub confidential_atoms: AtomAmount,
}

/// Verified private statements (transfers, ENTERs and EXITs) and recipient registrations
/// waiting in the node's pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivatePoolCounts {
    pub statements: u64,
    pub registrations: u64,
    pub bytes: u64,
}

/// One private statement or recipient registration for the node's pool: the lowercase hex of its
/// canonical bytes (a transfer artifact, an ENTER or EXIT frame, or a funded registration frame).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateSubmission {
    pub bytes: String,
}

/// What the node pooled after it verified the submission: the statement digest, or for a
/// registration the owner lock, both as lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateSubmissionReceipt {
    pub api_version: ApiVersion,
    pub id: String,
}

/// The finalized cut a wallet anchors its private statements to, as the canonical bytes it
/// checks against each other: the head record, the state commitment, the TSP-2 state record and
/// the recipient registry state, all lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateAnchor {
    pub api_version: ApiVersion,
    pub height: u64,
    pub head: String,
    pub state: String,
    pub record: String,
    pub registry: String,
    /// Notes in the note log and records in the record log at this cut.
    pub notes: u64,
    pub records: u64,
    /// The value private notes hold at this cut.
    pub confidential_atoms: AtomAmount,
}

/// One note of the finalized note log: its entry and its capsule, lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateNote {
    pub leaf_index: u64,
    pub entry: String,
    pub capsule: String,
}

/// Notes in leaf order; `next` is where the following page starts, none at the end of the log.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateNotePage {
    pub api_version: ApiVersion,
    pub notes: Vec<PrivateNote>,
    pub next: Option<u64>,
}

/// One nullifier a finalized cut made permanent, lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateNullifier {
    pub height: u64,
    pub nullifier: String,
}

/// Nullifiers of whole cuts in height order. A wallet compares them with its notes locally, so
/// no node learns which notes it asks about; `next_height` is where the following page starts,
/// none at the end.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateNullifierPage {
    pub api_version: ApiVersion,
    pub nullifiers: Vec<PrivateNullifier>,
    pub next_height: Option<u64>,
}

/// One recipient record of the finalized record log with its owner lock, lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateRecord {
    pub record_index: u64,
    pub owner: String,
    pub record: String,
}

/// Records in index order; `next` as for notes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateRecordPage {
    pub api_version: ApiVersion,
    pub records: Vec<PrivateRecord>,
    pub next: Option<u64>,
}

/// Public hashed nullifier keys at a certified cut, in strict Patricia-key order.
/// A cursor may advance across later keys without returning them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateNullifierKeyPage {
    pub api_version: ApiVersion,
    pub at_height: u64,
    pub keys: Vec<crate::Hash384Hex>,
    pub next: Option<crate::Hash384Hex>,
}
