use super::{
    Coin, FeePolicy, Plan, Rules, SpendError, compound_with_registered_locks_limited,
    selection::{InputFees, input_fees, select},
    total,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::SpendLock;
use tenrai_wire::OutPoint;

const MERGE_ROUNDS: usize = 4;

/// Consolidation plan for a payment that exceeds the input limit.
pub struct Merge {
    /// The first round, each step with the address it merges into; empty when the payment fits as it is.
    pub steps: Vec<(SpendLock, Plan)>,
    /// Outputs the first round spends.
    pub outputs: usize,
    /// Transactions and fee in this consolidation plan.
    pub transactions: usize,
    pub fee: u128,
    /// More consolidation transactions are needed after this bounded plan.
    pub deferred: bool,
}

/// The compounds that let `sending` go out in one transaction: the largest outputs of each address, the
/// addresses worth most after the fees first, each into `destination` of its address. Insufficient when the
/// outputs are not worth enough after their fees.
pub fn plan_merge(
    rules: &Rules,
    coins: &[Coin],
    sending: u128,
    policy: FeePolicy,
    valid_from: u64,
    registered: &BTreeSet<SpendLock>,
    destination: impl Fn(SpendLock) -> SpendLock,
) -> Result<Merge, SpendError> {
    plan_merge_limited(
        rules,
        coins,
        sending,
        policy,
        valid_from,
        registered,
        usize::MAX,
        destination,
    )
}

/// The same consolidation plan, bounded before intermediate transaction plans are materialized.
#[allow(clippy::too_many_arguments)]
pub fn plan_merge_limited(
    rules: &Rules,
    coins: &[Coin],
    sending: u128,
    policy: FeePolicy,
    valid_from: u64,
    registered: &BTreeSet<SpendLock>,
    max_transactions: usize,
    destination: impl Fn(SpendLock) -> SpendLock,
) -> Result<Merge, SpendError> {
    let limit = rules.input_limit(0);
    let rate = match policy {
        FeePolicy::PerMass(rate) => rate,
        FeePolicy::Total(_) => rules.minimum_fee_per_mass,
    };
    let Some(first) = coins.first() else {
        return Err(SpendError::Insufficient {
            available: 0,
            required: sending,
        });
    };
    let fees = input_fees(rules, first.lock, valid_from, rate)?;
    // The payment itself may fill every input.
    let inputs = u128::try_from(limit)
        .map_err(|_| SpendError::Arithmetic)?
        .checked_add(1)
        .ok_or(SpendError::Arithmetic)?;
    let estimated_fees = fees
        .inline
        .checked_mul(inputs)
        .ok_or(SpendError::Arithmetic)?;
    let target = sending
        .checked_add(estimated_fees)
        .ok_or(SpendError::Arithmetic)?;
    let mut held = coins.to_vec();
    let mut merge = Merge {
        steps: Vec::new(),
        outputs: 0,
        transactions: 0,
        fee: 0,
        deferred: false,
    };
    for round in 0..MERGE_ROUNDS {
        match select(&held, target, limit, registered) {
            Ok(_) => break,
            Err(SpendError::CompoundNeeded) => {}
            Err(error) => return Err(error),
        }
        let remaining = max_transactions
            .checked_sub(merge.transactions)
            .ok_or(SpendError::Arithmetic)?;
        if remaining == 0 {
            merge.deferred = true;
            break;
        }
        let round_plan = merge_round(
            rules,
            &held,
            target,
            fees,
            policy,
            valid_from,
            registered,
            remaining,
            &destination,
        )?;
        let steps = round_plan.steps;
        if steps.is_empty() {
            if round_plan.deferred {
                merge.deferred = true;
                break;
            }
            return Err(SpendError::Insufficient {
                available: total(&held)?,
                required: target,
            });
        }
        let spent = steps
            .iter()
            .flat_map(|(_, plan)| plan.inputs.iter().map(|coin| coin.outpoint))
            .collect::<BTreeSet<_>>();
        held.retain(|coin| !spent.contains(&coin.outpoint));
        for (lock, plan) in &steps {
            let outpoint = modeled_outpoint(plan)?;
            if held.iter().any(|coin| coin.outpoint == outpoint) {
                return Err(SpendError::Arithmetic);
            }
            held.push(Coin {
                outpoint,
                amount: plan
                    .body
                    .outputs()
                    .first()
                    .ok_or(SpendError::Arithmetic)?
                    .amount,
                lock: *lock,
                path: plan.inputs[0].path,
            });
        }
        merge.transactions = merge
            .transactions
            .checked_add(steps.len())
            .ok_or(SpendError::Arithmetic)?;
        merge.fee = steps.iter().try_fold(merge.fee, |fee, (_, plan)| {
            fee.checked_add(plan.fee).ok_or(SpendError::Arithmetic)
        })?;
        if round == 0 {
            merge.outputs = spent.len();
            merge.steps = steps;
        }
        if round_plan.deferred {
            merge.deferred = true;
            break;
        }
    }
    if !merge.deferred {
        match select(&held, target, limit, registered) {
            Ok(_) => {}
            Err(SpendError::CompoundNeeded) => merge.deferred = true,
            Err(error) => return Err(error),
        }
    }
    Ok(merge)
}

/// The signed wire transaction keeps its body's transaction ID.
pub(super) fn modeled_outpoint(plan: &Plan) -> Result<OutPoint, SpendError> {
    if plan.body.outputs().len() != 1 {
        return Err(SpendError::Arithmetic);
    }
    Ok(OutPoint {
        transaction_id: plan.body.transaction_id(),
        output_index: 0,
    })
}

/// The largest outputs of each address until what they are worth after their fees covers `target`; none when
/// all of them do not.
#[allow(clippy::too_many_arguments)]
fn merge_round(
    rules: &Rules,
    held: &[Coin],
    target: u128,
    fees: InputFees,
    policy: FeePolicy,
    valid_from: u64,
    registered: &BTreeSet<SpendLock>,
    max_steps: usize,
    destination: &impl Fn(SpendLock) -> SpendLock,
) -> Result<MergeRound, SpendError> {
    let worth = |coin: &Coin| worth(coin, fees, registered);
    let mut by_address = BTreeMap::<SpendLock, Vec<Coin>>::new();
    for coin in held.iter().filter(|coin| worth(coin) > 0) {
        by_address.entry(coin.lock).or_default().push(*coin);
    }
    let mut groups = Vec::with_capacity(by_address.len());
    for mut group in by_address.into_values() {
        group.sort_by(|left, right| {
            right
                .amount
                .cmp(&left.amount)
                .then(left.outpoint.cmp(&right.outpoint))
        });
        let value = group.iter().try_fold(0_u128, |total, coin| {
            total.checked_add(worth(coin)).ok_or(SpendError::Arithmetic)
        })?;
        groups.push((value, group));
    }
    groups.sort_by(|(left_value, left), (right_value, right)| {
        right_value
            .cmp(left_value)
            .then(left[0].outpoint.cmp(&right[0].outpoint))
    });
    let mut steps = Vec::new();
    let mut missing = target;
    for (_, group) in groups {
        if missing == 0 {
            break;
        }
        let remaining = max_steps
            .checked_sub(steps.len())
            .ok_or(SpendError::Arithmetic)?;
        if remaining == 0 {
            return Ok(MergeRound {
                steps,
                deferred: true,
            });
        }
        let mut taken = Vec::new();
        for coin in group {
            if missing == 0 {
                break;
            }
            let value = worth(&coin);
            missing = if value >= missing {
                0
            } else {
                missing.checked_sub(value).ok_or(SpendError::Arithmetic)?
            };
            taken.push(coin);
        }
        let into = destination(taken[0].lock);
        let batch = compound_with_registered_locks_limited(
            rules, &taken, into, policy, valid_from, registered, remaining, 2,
        )?;
        steps.extend(batch.plans.into_iter().map(|plan| (into, plan)));
        if batch.deferred {
            return Ok(MergeRound {
                steps,
                deferred: true,
            });
        }
    }
    Ok(MergeRound {
        steps: if missing > 0 { Vec::new() } else { steps },
        deferred: false,
    })
}

struct MergeRound {
    steps: Vec<(SpendLock, Plan)>,
    deferred: bool,
}

fn worth(coin: &Coin, fees: InputFees, registered: &BTreeSet<SpendLock>) -> u128 {
    let fee = if registered.contains(&coin.lock) {
        fees.referenced
    } else {
        fees.inline
    };
    coin.amount.saturating_sub(fee)
}
