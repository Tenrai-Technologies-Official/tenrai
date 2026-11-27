use super::load_fixture::Spender;
use tenrai_primitives::SpendLock;
use tenrai_traidag::transaction::{SPEND_CONTEXT, TransactionBody};
use tenrai_traidag::{
    ConsensusProfile, OutPoint, TransactionType, TxOutput, WireTransaction, Witness,
};

pub(crate) const MAX_OUTPUTS: usize = 8;

pub(crate) struct Funded {
    pub(crate) outpoint: OutPoint,
    pub(crate) amount: u128,
    pub(crate) owner: usize,
}

/// A lock's first spend carries the public key; later ones reference it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyProfile {
    FirstUse,
    Registered,
}

pub(crate) fn payment(
    profile: ConsensusProfile,
    spenders: &[Spender],
    input: &Funded,
    outputs: Vec<TxOutput>,
    height: u64,
    keys: KeyProfile,
) -> WireTransaction {
    let rules = profile.execution_rules();
    let limits = rules.ledger().transaction_limits();
    let spender = &spenders[input.owner];
    let lock = SpendLock::for_mldsa65(&spender.seed.public_key().to_bytes());

    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Payment,
        height,
        height + 1_024,
        vec![input.outpoint],
        outputs,
        None,
        limits,
    )
    .expect("a transparent payment body");

    let message = body
        .spend_message(0, input.amount, lock)
        .expect("the spend message");
    let signature = spender
        .seed
        .sign(message.as_bytes(), SPEND_CONTEXT, [7; 32])
        .expect("the spender signs");
    let witness = match keys {
        KeyProfile::FirstUse => {
            Witness::new(spender.seed.public_key().to_bytes(), signature.to_bytes())
        }
        KeyProfile::Registered => Witness::referenced(signature.to_bytes()),
    };

    WireTransaction::new(body, vec![witness], limits).expect("a signed payment")
}

/// Eight outputs is the cap, so a wide pool needs several rounds.
pub(crate) fn fan_out(
    profile: ConsensusProfile,
    spenders: &[Spender],
    input: &Funded,
    fanout: usize,
    fee: u128,
    keys: KeyProfile,
) -> WireTransaction {
    fan_out_at(profile, spenders, input, fanout, fee, keys, 1)
}

/// As `fan_out`, valid from `height` on.
pub(crate) fn fan_out_at(
    profile: ConsensusProfile,
    spenders: &[Spender],
    input: &Funded,
    fanout: usize,
    fee: u128,
    keys: KeyProfile,
    height: u64,
) -> WireTransaction {
    let spender = &spenders[input.owner];
    let lock = SpendLock::for_mldsa65(&spender.seed.public_key().to_bytes());
    let spendable = input.amount - fee;
    let each = spendable / fanout as u128;
    let outputs = (0..fanout)
        .map(|index| TxOutput {
            amount: if index == 0 {
                each + spendable % fanout as u128
            } else {
                each
            },
            lock,
        })
        .collect();
    payment(profile, spenders, input, outputs, height, keys)
}

pub(crate) fn one_in_two_out(
    profile: ConsensusProfile,
    spenders: &[Spender],
    input: &Funded,
    to: SpendLock,
    fee: u128,
    height: u64,
    keys: KeyProfile,
) -> WireTransaction {
    let spender = &spenders[input.owner];
    let change = SpendLock::for_mldsa65(&spender.seed.public_key().to_bytes());
    let spendable = input.amount - fee;
    let sent = spendable / 2;
    payment(
        profile,
        spenders,
        input,
        vec![
            TxOutput {
                amount: sent,
                lock: to,
            },
            TxOutput {
                amount: spendable - sent,
                lock: change,
            },
        ],
        height,
        keys,
    )
}

pub(crate) fn encoded_bytes(transaction: &WireTransaction) -> usize {
    let mut encoder = tenrai_traidag::Encoder::default();
    transaction.encode(&mut encoder);
    encoder.finish().len()
}

pub(crate) fn lock_of(spender: &Spender) -> SpendLock {
    SpendLock::for_mldsa65(&spender.seed.public_key().to_bytes())
}

pub(crate) fn outputs_of(transaction: &WireTransaction) -> Vec<(u32, u128)> {
    transaction
        .body()
        .outputs()
        .iter()
        .enumerate()
        .map(|(index, output)| (index as u32, output.amount))
        .collect()
}

#[cfg(test)]
#[path = "payment_flow.rs"]
mod tests;
