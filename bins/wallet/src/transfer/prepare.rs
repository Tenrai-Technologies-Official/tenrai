use super::Outgoing;
use crate::{
    journal::Receipt,
    output::{Doc, Format, trai},
    proof,
    session::{Session, now_millis},
};
use anyhow::Result;
use tenrai_primitives::{Address, Hash384, SpendLock};
use tenrai_wallet::{
    AddressBranch, ChangeOutput, Owned, Plan, Rules, Sent, payload_preview,
    sign_with_operation_signers,
};

pub(crate) struct Prepared {
    pub(super) selected: Vec<tenrai_wallet::Coin>,
    pub(crate) review: Doc,
    /// The rows a person decides on; the review holds every detail.
    pub(super) summary: Doc,
    pub(crate) id: Hash384,
    pub(crate) bytes: Vec<u8>,
    pub(super) pays_others: bool,
    pub(super) sent: Sent,
    pub(super) request: Option<String>,
    pub(super) receipt: Receipt,
    pub(super) signing: crate::signing::SigningPermit,
}

impl Prepared {
    pub(super) fn shown(&self, format: Format) -> &Doc {
        if format == Format::Human {
            &self.summary
        } else {
            &self.review
        }
    }
}

pub(crate) fn prepare(
    session: &Session,
    rules: &Rules,
    planned: &Plan,
    outgoing: Outgoing,
) -> Result<Prepared> {
    let signing = session.wallet.permit()?;
    let signed =
        sign_with_operation_signers(rules, planned, session.wallet.get()?, outgoing.signers)?;
    signing.check()?;
    let network = session.network();
    let mut outputs = Vec::new();
    let mut returning = Vec::new();
    let mut paid = Vec::new();
    for output in planned.body.outputs() {
        let address = Address::new(output.lock).to_text(network);
        let owned = session
            .account
            .owned(&address)
            .cloned()
            .or_else(|| change_match(session, output.lock));
        let words = proof::words(&Address::new(output.lock), network);
        outputs.push(
            Doc::new()
                .put("address", address.clone())
                .put("amount", trai(output.amount))
                .put("mine", owned.is_some())
                .put("verification_words", words.clone()),
        );
        if owned.is_none() && output.lock != SpendLock::BURN {
            paid.push((address.clone(), trai(output.amount), words));
        }
        if let Some(owned) = owned {
            let change_index =
                (owned.path.branch() == AddressBranch::Change).then_some(owned.path.index());
            returning.push(ChangeOutput {
                address,
                amount: output.amount,
                change_index,
            });
        }
    }
    let pays_others = !paid.is_empty();
    let payload = payload_preview(planned.body.payload().as_bytes());
    let mut review = Doc::new().put("kind", outgoing.kind);
    let mut summary = Doc::new().put("type", title(outgoing.kind));
    for (key, value) in &outgoing.details {
        review = review.put(key, value.clone());
        summary = summary.put(key, value.clone());
        if *key == "to"
            && let [(address, _, words)] = paid.as_slice()
            && address == value
        {
            summary = summary.put("verification_words", words.clone());
        }
    }
    if paid.len() > 1 {
        let rows = paid
            .into_iter()
            .map(|(address, amount, words)| {
                Doc::new()
                    .put("address", address)
                    .put("amount", amount)
                    .put("verification_words", words)
            })
            .collect();
        summary = summary.list("pays", rows);
    }
    summary = summary.put("fee", trai(planned.fee));
    if outgoing.sent > 0 {
        let total = outgoing
            .sent
            .checked_add(planned.fee)
            .ok_or_else(|| anyhow::anyhow!("the payment total cannot be represented"))?;
        summary = summary.put("total", trai(total));
    }
    if !planned.body.payload().as_bytes().is_empty() {
        summary = summary.put("payload", payload.clone());
    }
    let summary = summary.put("transaction", signed.id.to_hex());
    let review = review
        .list("outputs", outputs)
        .put("fee", trai(planned.fee))
        .put(
            "fee_per_mass",
            (planned.fee / u128::from(planned.mass.max(1))).to_string(),
        )
        .put("mass", signed.mass)
        .put("wire_bytes", signed.bytes.len())
        .put("inputs", planned.inputs.len())
        .put("valid_until", planned.body.valid_until_height())
        .put("network", session.info.network.as_str())
        .put("payload", payload)
        .put("request_id", outgoing.request.clone())
        .put("transaction", signed.id.to_hex());
    Ok(Prepared {
        selected: planned.inputs.clone(),
        signing,
        review,
        summary,
        id: signed.id,
        pays_others,
        receipt: Receipt {
            transaction: signed.id.to_hex(),
            kind: outgoing.kind.to_owned(),
            amount: trai(outgoing.sent),
            fee: trai(planned.fee),
            valid_until: planned.body.valid_until_height(),
            artifact: None,
        },
        sent: Sent {
            transaction_id: signed.id,
            chain_id: session.chain_id(),
            account: session.account.account(),
            kind: outgoing.kind.to_owned(),
            spends: planned.inputs.iter().map(|coin| coin.outpoint).collect(),
            sent: outgoing.sent,
            fee: planned.fee,
            change: returning,
            valid_until: planned.body.valid_until_height(),
            created_at_millis: now_millis(),
            wire: signed.bytes.clone(),
        },
        request: outgoing.request,
        bytes: signed.bytes,
    })
}

/// `batch_payment` reads as "Batch payment".
pub(super) fn title(kind: &str) -> String {
    let words = kind.replace('_', " ");
    let mut letters = words.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => words,
    }
}

fn change_match(session: &Session, lock: SpendLock) -> Option<Owned> {
    session
        .change_target()
        .ok()
        .filter(|owned| owned.lock == lock)
}
