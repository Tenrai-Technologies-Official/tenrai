use super::*;

pub(super) fn write_coins(
    path: &Path,
    coins: &VecDeque<Coin>,
    reserved: Option<&Funded>,
    created: u64,
) {
    let mut text = format!("{created}\n");
    if let Some(deposit) = reserved {
        text.push_str(&format!(
            "deposit {} {} {} {}\n",
            deposit.outpoint.transaction_id.to_hex(),
            deposit.outpoint.output_index,
            deposit.amount,
            deposit.owner
        ));
    }
    for coin in coins {
        let input = &coin.payer.input;
        text.push_str(&format!(
            "coin {} {} {} {} {} {}\n",
            input.outpoint.transaction_id.to_hex(),
            input.outpoint.output_index,
            input.amount,
            input.owner,
            u8::from(coin.payer.first),
            coin.ready_at
        ));
    }
    // Write the pool atomically to preserve one complete cut's coin state.
    let staged = path.with_extension("next");
    std::fs::write(&staged, text).unwrap();
    std::fs::rename(&staged, path).unwrap();
}

/// Whether an output is in the finalized state the node holds now.
pub(super) fn held_by(node: &CutEngine) -> impl Fn(OutPoint) -> bool + '_ {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let utxos = UtxoMap::from_root(view.state().utxo().root());
    move |outpoint| utxos.get(&view.state_nodes(), outpoint).unwrap().is_some()
}

pub(super) fn write_sponsors(path: &Path, coins: &[(u8, OutPoint)]) {
    let mut text = String::new();
    for (lane, outpoint) in coins {
        text.push_str(&format!(
            "{lane} {} {}\n",
            outpoint.transaction_id.to_hex(),
            outpoint.output_index
        ));
    }
    let staged = path.with_extension("next");
    std::fs::write(&staged, text).unwrap();
    std::fs::rename(&staged, path).unwrap();
}

pub(super) fn read_sponsors(path: &Path) -> Vec<(u8, OutPoint)> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let outpoint = OutPoint {
                transaction_id: Hash384::from_hex(fields.get(1)?).ok()?,
                output_index: fields.get(2)?.parse().ok()?,
            };
            Some((fields.first()?.parse().ok()?, outpoint))
        })
        .collect()
}

pub(super) fn read_coins(path: &Path) -> Option<(VecDeque<Coin>, u64)> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let created = lines.next()?.parse().ok()?;
    let mut coins = VecDeque::new();
    for line in lines {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields[0] != "coin" {
            continue;
        }
        coins.push_back(Coin {
            payer: Payer {
                input: Funded {
                    outpoint: OutPoint {
                        transaction_id: Hash384::from_hex(fields[1]).unwrap(),
                        output_index: fields[2].parse().unwrap(),
                    },
                    amount: fields[3].parse().unwrap(),
                    owner: fields[4].parse().unwrap(),
                },
                first: fields[5] == "1",
            },
            ready_at: fields[6].parse().unwrap(),
        });
    }
    Some((coins, created))
}

/// Live coins of the payers, by a walk of the outputs of the finalized state that stops once it
/// holds a coin per payer: split as the first spends were, they make the whole pool again. Ready
/// now; the deposit stays out, as it funds the first notes.
pub(super) fn discover_payer_coins(
    node: &CutEngine,
    fixture: &FundedGenesis,
    deposit: &Funded,
) -> VecDeque<Coin> {
    enum Walked {
        Undecodable,
        Enough,
    }
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let owners: BTreeMap<tenrai_primitives::SpendLock, usize> = fixture
        .spenders
        .iter()
        .enumerate()
        .map(|(owner, spender)| (lock_of(spender), owner))
        .collect();
    let mut found = VecDeque::new();
    let walked = tenrai_traidag::patricia::StateMap::from_root(
        tenrai_traidag::patricia::maps::UTXO_MAP,
        view.state().utxo().root(),
    )
    .visit_leaves(
        &view.state_nodes(),
        tenrai_traidag::patricia::WalkLimits::new(usize::MAX, usize::MAX),
        |_, value| {
            let record = tenrai_traidag::UtxoRecord::decode(value.bytes())
                .map_err(|_| Walked::Undecodable)?;
            if let Some(owner) = owners.get(&record.lock())
                && record.outpoint() != deposit.outpoint
            {
                found.push_back(Coin {
                    payer: Payer {
                        input: Funded {
                            outpoint: record.outpoint(),
                            amount: record.amount(),
                            owner: *owner,
                        },
                        first: false,
                    },
                    // Not 0: a coin ready at 0 is a genesis coin, whose first spend registers its key.
                    ready_at: 1,
                });
                if found.len() >= SPENDERS {
                    return Err(Walked::Enough);
                }
            }
            Ok(())
        },
    );
    match walked {
        Ok(_) | Err(tenrai_traidag::patricia::WalkError::Visitor(Walked::Enough)) => found,
        Err(tenrai_traidag::patricia::WalkError::Visitor(Walked::Undecodable)) => {
            panic!("an output of the state does not decode")
        }
        Err(tenrai_traidag::patricia::WalkError::Map(error)) => {
            panic!("the walk of the outputs failed: {error:?}")
        }
    }
}
