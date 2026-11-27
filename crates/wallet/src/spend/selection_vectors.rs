use super::{selection::InputFees, *};
use crate::AddressBranch;
use serde_json::{Value, json};
use std::{fs, path::PathBuf};

const VECTOR_VERSION: u8 = 1;
const LARGE: u128 = 1 << 60;

struct Case {
    name: &'static str,
    coins: &'static [(char, u8, u32, u128)],
    registered: &'static [char],
    target: u128,
    limit: usize,
    /// The fee one more input adds, inline and referenced, when free slots are filled.
    fill: Option<(u128, u128)>,
}

const CASES: &[Case] = &[
    Case {
        name: "one address pays alone before addresses are mixed",
        coins: &[
            ('A', 0x21, 0, 700_000),
            ('A', 0x22, 0, 700_000),
            ('B', 0x23, 0, 900_000),
        ],
        registered: &[],
        target: 1_200_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "addresses are mixed when none pays alone",
        coins: &[
            ('A', 0x21, 0, 700_000),
            ('A', 0x22, 0, 700_000),
            ('B', 0x23, 0, 900_000),
        ],
        registered: &[],
        target: 1_500_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "fewer inputs win between addresses that pay alone",
        coins: &[
            ('A', 0x21, 0, 700_000),
            ('A', 0x22, 0, 700_000),
            ('C', 0x24, 0, 5_000_000),
        ],
        registered: &[],
        target: 1_200_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "one address stays alone even when mixing needs fewer inputs",
        coins: &[
            ('A', 0x31, 0, 400_000),
            ('A', 0x32, 0, 400_000),
            ('A', 0x33, 0, 400_000),
            ('B', 0x34, 0, 900_000),
            ('C', 0x35, 0, 200_000),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "the last input is the smallest that still pays",
        coins: &[
            ('A', 0x41, 0, 5_000_000),
            ('A', 0x42, 0, 3_000_000),
            ('A', 0x43, 0, 1_200_000),
            ('A', 0x44, 0, 900_000),
        ],
        registered: &[],
        target: 5_500_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "an exact coin beats a larger one",
        coins: &[('A', 0x45, 0, 1_500_000), ('A', 0x46, 0, 1_000_000)],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "a registered key wins when it costs no extra input",
        coins: &[('A', 0x51, 0, 2_000_000), ('B', 0x52, 0, 2_500_000)],
        registered: &['B'],
        target: 1_000_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "without a registered key the smaller change wins",
        coins: &[('A', 0x51, 0, 2_000_000), ('B', 0x52, 0, 2_500_000)],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "a registered coin is preferred as the last input",
        coins: &[
            ('A', 0x61, 0, 800_000),
            ('B', 0x62, 0, 450_000),
            ('C', 0x63, 0, 300_000),
        ],
        registered: &['B'],
        target: 1_000_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "without registered coins the smallest last input wins",
        coins: &[
            ('A', 0x61, 0, 800_000),
            ('B', 0x62, 0, 450_000),
            ('C', 0x63, 0, 300_000),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "equal amounts fall back to the transaction id",
        coins: &[
            ('A', 0x72, 0, 1_000_000),
            ('A', 0x70, 0, 1_000_000),
            ('A', 0x71, 0, 1_000_000),
        ],
        registered: &[],
        target: 1_500_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "output indexes compare as numbers",
        coins: &[('A', 0x80, 10, 500_000), ('A', 0x80, 2, 500_000)],
        registered: &[],
        target: 400_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "amounts above 2^53 stay exact",
        coins: &[('A', 0x81, 0, LARGE), ('A', 0x82, 0, LARGE + 1)],
        registered: &[],
        target: LARGE + 1,
        limit: 8,
        fill: None,
    },
    Case {
        name: "missing funds are reported with the available total",
        coins: &[('A', 0x91, 0, 100_000), ('B', 0x92, 0, 200_000)],
        registered: &[],
        target: 400_000,
        limit: 8,
        fill: None,
    },
    Case {
        name: "enough funds across too many inputs need a compound",
        coins: &[
            ('A', 0xa0, 0, 100_000),
            ('A', 0xa1, 0, 100_000),
            ('A', 0xa2, 0, 100_000),
            ('A', 0xa3, 0, 100_000),
            ('A', 0xa4, 0, 100_000),
            ('A', 0xa5, 0, 100_000),
            ('A', 0xa6, 0, 100_000),
            ('A', 0xa7, 0, 100_000),
            ('A', 0xa8, 0, 100_000),
            ('A', 0xa9, 0, 100_000),
        ],
        registered: &[],
        target: 600_000,
        limit: 5,
        fill: None,
    },
    Case {
        name: "an address with more outputs than one transaction spends adds its smallest",
        coins: &[
            ('A', 0xb0, 0, 5_000_000),
            ('A', 0xb1, 0, 3_000),
            ('A', 0xb2, 0, 2_000),
            ('A', 0xb3, 0, 9_000),
            ('A', 0xb4, 0, 4_000),
            ('A', 0xb5, 0, 5_000),
            ('A', 0xb6, 0, 6_000),
            ('A', 0xb7, 0, 7_000),
            ('A', 0xb8, 0, 8_000),
            ('A', 0xb9, 0, 10_000),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: Some((1_000, 400)),
    },
    Case {
        name: "an output must be worth more than the fee it adds",
        coins: &[
            ('A', 0xc0, 0, 5_000_000),
            ('A', 0xc1, 0, 500),
            ('A', 0xc2, 0, 1_000),
            ('A', 0xc3, 0, 1_001),
            ('A', 0xc4, 0, 2_000),
            ('A', 0xc5, 0, 3_000),
            ('A', 0xc6, 0, 4_000),
            ('A', 0xc7, 0, 5_000),
            ('A', 0xc8, 0, 6_000),
            ('A', 0xc9, 0, 7_000),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: Some((1_000, 400)),
    },
    Case {
        name: "a registered key lowers what an output must be worth",
        coins: &[
            ('A', 0xd0, 0, 5_000_000),
            ('A', 0xd1, 0, 300),
            ('A', 0xd2, 0, 400),
            ('A', 0xd3, 0, 401),
            ('A', 0xd4, 0, 500),
            ('A', 0xd5, 0, 600),
            ('A', 0xd6, 0, 700),
            ('A', 0xd7, 0, 800),
            ('A', 0xd8, 0, 900),
            ('A', 0xd9, 0, 950),
        ],
        registered: &['A'],
        target: 1_000_000,
        limit: 8,
        fill: Some((1_000, 400)),
    },
    Case {
        name: "an address one transaction can empty is left alone",
        coins: &[
            ('A', 0xe0, 0, 5_000_000),
            ('A', 0xe1, 0, 2_000),
            ('A', 0xe2, 0, 3_000),
            ('A', 0xe3, 0, 4_000),
            ('A', 0xe4, 0, 5_000),
            ('A', 0xe5, 0, 6_000),
            ('A', 0xe6, 0, 7_000),
            ('A', 0xe7, 0, 8_000),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: Some((1_000, 400)),
    },
    Case {
        name: "other addresses are not drawn in",
        coins: &[
            ('A', 0xf0, 0, 5_000_000),
            ('A', 0xf1, 0, 10_000),
            ('A', 0xf2, 0, 11_000),
            ('A', 0xf3, 0, 12_000),
            ('A', 0xf4, 0, 13_000),
            ('A', 0xf5, 0, 14_000),
            ('A', 0xf6, 0, 15_000),
            ('A', 0xf7, 0, 16_000),
            ('A', 0xf8, 0, 17_000),
            ('B', 0xf9, 0, 2_000),
            ('B', 0xfa, 0, 2_000),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: Some((1_000, 400)),
    },
    Case {
        name: "the input limit bounds what is added",
        coins: &[
            ('A', 0x10, 0, 5_000_000),
            ('A', 0x11, 0, 2_000),
            ('A', 0x12, 0, 3_000),
            ('A', 0x13, 0, 4_000),
            ('A', 0x14, 0, 5_000),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 3,
        fill: Some((1_000, 400)),
    },
    Case {
        name: "a payment from several addresses takes small outputs of each",
        coins: &[
            ('A', 0x18, 0, 600_000),
            ('B', 0x19, 0, 600_000),
            ('A', 0x1a, 0, 2_000),
            ('A', 0x1b, 0, 3_000),
            ('A', 0x1c, 0, 4_000),
            ('A', 0x1d, 0, 5_000),
            ('B', 0x1e, 0, 2_500),
            ('B', 0x1f, 0, 3_500),
            ('B', 0x20, 0, 4_500),
            ('B', 0x28, 0, 5_500),
            ('B', 0x29, 0, 6_500),
        ],
        registered: &[],
        target: 1_000_000,
        limit: 8,
        fill: Some((1_000, 400)),
    },
];

fn lock(address: char) -> SpendLock {
    SpendLock::key_mldsa65([address as u8; 40]).unwrap()
}

fn outpoint(outpoint: &OutPoint) -> Value {
    json!({
        "transaction_id": hex::encode(outpoint.transaction_id.0),
        "output_index": outpoint.output_index,
    })
}

fn evaluate(case: &Case) -> Value {
    let path = DerivationPath::new(0, AddressBranch::Receive, 0).unwrap();
    let coins = case
        .coins
        .iter()
        .map(|&(address, marker, output_index, amount)| Coin {
            outpoint: OutPoint {
                transaction_id: Hash384([marker; 48]),
                output_index,
            },
            amount,
            lock: lock(address),
            path,
        })
        .collect::<Vec<_>>();
    let registered = case
        .registered
        .iter()
        .map(|&address| lock(address))
        .collect();
    let expected = match select(&coins, case.target, case.limit, &registered) {
        Ok(chosen) => {
            let mut chosen = match case.fill {
                Some((inline, referenced)) => {
                    let fees = InputFees { inline, referenced };
                    fill(chosen, &coins, case.limit, &registered, fees)
                }
                None => chosen,
            };
            chosen.sort_by_key(|coin| coin.outpoint);
            json!({ "selected": chosen.iter().map(|coin| outpoint(&coin.outpoint)).collect::<Vec<_>>() })
        }
        Err(SpendError::Insufficient { available, .. }) => {
            json!({ "error": "insufficient", "available": available.to_string() })
        }
        Err(SpendError::CompoundNeeded) => json!({ "error": "compound-needed" }),
        Err(error) => panic!("{}: {error}", case.name),
    };
    let mut entry = json!({
        "name": case.name,
        "target": case.target.to_string(),
        "limit": case.limit,
        "registered": case.registered.iter().map(char::to_string).collect::<Vec<_>>(),
        "coins": coins.iter().zip(case.coins).map(|(coin, &(address, ..))| json!({
            "address": address.to_string(),
            "transaction_id": hex::encode(coin.outpoint.transaction_id.0),
            "output_index": coin.outpoint.output_index,
            "amount": coin.amount.to_string(),
        })).collect::<Vec<_>>(),
        "expected": expected,
    });
    if let Some((inline, referenced)) = case.fill {
        entry["fill"] =
            json!({ "inline": inline.to_string(), "referenced": referenced.to_string() });
    }
    entry
}

#[test]
fn coin_selection_matches_the_pinned_vectors() {
    let produced = json!({
        "version": VECTOR_VERSION,
        "cases": CASES.iter().map(evaluate).collect::<Vec<_>>(),
    });
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/coin-selection-v1.json");
    if std::env::var_os("TENRAI_REGENERATE_VECTORS").is_some() {
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&produced).unwrap()),
        )
        .unwrap();
        return;
    }
    let stored: Value = serde_json::from_str(
        &fs::read_to_string(&path).expect("coin selection vectors are committed"),
    )
    .expect("coin selection vectors are valid JSON");
    assert_eq!(stored, produced);
}
