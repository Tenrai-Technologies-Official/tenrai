//! The ENTER and EXIT prover inputs the node writes, read back into witnesses of their statements,
//! and refused before any proof work when one part of them changes.

use super::*;
use crate::relation::segmented::witness_from_input;

fn vector(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../../protocol/test-vectors/tsp2-node-{name}.json"
    ));
    serde_json::from_slice(&std::fs::read(path).expect("the node's vector")).expect("JSON")
}

fn fixed(bytes: &mut [u8]) {
    bytes.fill(0x11);
}

fn digest_of(class: &Value) -> [u8; SHA384_DIGEST_BYTES] {
    hex(
        field(class, "statement_digest").expect("a digest"),
        "statement_digest",
    )
    .expect("hex")
}

fn enter_refusal<const N: usize>(input: &Value) -> String {
    match enter_witness_from_input::<N>(input, &mut fixed) {
        Ok(_) => panic!("a changed ENTER input was read"),
        Err(error) => error,
    }
}

fn exit_refusal<const N: usize>(input: &Value) -> String {
    match exit_witness_from_input::<N>(input, &mut fixed) {
        Ok(_) => panic!("a changed EXIT input was read"),
        Err(error) => error,
    }
}

/// Flips one hex digit of the string at `path` inside `input`.
fn flip(input: &mut Value, path: &[&str], index: usize) {
    let mut value = &mut *input;
    for part in path {
        value = match part.parse::<usize>() {
            Ok(position) => &mut value[position],
            Err(_) => &mut value[*part],
        };
    }
    let text = value.as_str().expect("a hex string").to_owned();
    let mut digits: Vec<char> = text.chars().collect();
    digits[index] = if digits[index] == '0' { '1' } else { '0' };
    *value = Value::String(digits.into_iter().collect());
}

#[test]
fn the_node_vectors_read_into_witnesses_of_their_statements() {
    let enter = vector("enter-1");
    let witness = enter_witness_from_input::<1>(&enter, &mut fixed).expect("ENTER-1 reads");
    assert_eq!(witness.statement.digest(), digest_of(&enter["enter"]));
    let enter = vector("enter-2");
    let witness = enter_witness_from_input::<2>(&enter, &mut fixed).expect("ENTER-2 reads");
    assert_eq!(witness.statement.digest(), digest_of(&enter["enter"]));
    let exit = vector("exit-1");
    let witness = exit_witness_from_input::<1>(&exit, &mut fixed).expect("EXIT-1 reads");
    assert_eq!(witness.statement.digest(), digest_of(&exit["exit"]));
    let exit = vector("exit-2");
    let witness = exit_witness_from_input::<2>(&exit, &mut fixed).expect("EXIT-2 reads");
    assert_eq!(witness.statement.digest(), digest_of(&exit["exit"]));
}

#[test]
fn a_changed_enter_input_is_refused_before_proving() {
    let honest = vector("enter-2");
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "capsule",
            Box::new(|input| flip(input, &["enter", "outputs", "0", "capsule"], 2000)),
        ),
        (
            "note id",
            Box::new(|input| flip(input, &["enter", "outputs", "1", "note_id"], 5)),
        ),
        (
            "note blinding",
            Box::new(|input| flip(input, &["enter", "outputs", "0", "note_blinding"], 2)),
        ),
        (
            "note commitment",
            Box::new(|input| flip(input, &["enter", "outputs", "0", "note_commitment"], 3)),
        ),
        (
            "capsule digest",
            Box::new(|input| flip(input, &["enter", "outputs", "1", "capsule_digest"], 3)),
        ),
        (
            "statement",
            Box::new(|input| flip(input, &["enter", "statement"], 900)),
        ),
        (
            "statement digest",
            Box::new(|input| flip(input, &["enter", "statement_digest"], 0)),
        ),
        (
            "inputs digest",
            Box::new(|input| flip(input, &["enter", "inputs_digest"], 7)),
        ),
        (
            "schedule",
            Box::new(|input| flip(input, &["enter", "resource_schedule"], 40)),
        ),
        (
            "record key",
            Box::new(|input| {
                flip(
                    input,
                    &[
                        "enter",
                        "outputs",
                        "0",
                        "recipient_membership",
                        "ml_kem768_public_key",
                    ],
                    200,
                )
            }),
        ),
        (
            "value",
            Box::new(|input| {
                input["enter"]["outputs"][0]["value_atoms"] = Value::String("50000001".into())
            }),
        ),
        (
            "entered",
            Box::new(|input| {
                let entered: u128 = input["enter"]["entered_atoms"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                input["enter"]["entered_atoms"] = Value::String((entered + 1).to_string());
            }),
        ),
        (
            "format",
            Box::new(|input| input["format"] = Value::String(EXIT_INPUT_FORMAT.into())),
        ),
    ];
    for (what, change) in cases {
        let mut input = honest.clone();
        change(&mut input);
        let error = enter_refusal::<2>(&input);
        println!("ENTER {what}: {error}");
    }
    assert!(enter_refusal::<1>(&honest).contains("creates 2 notes"));
}

#[test]
fn a_changed_transfer_input_is_refused_before_proving() {
    let honest = vector("transfer");
    assert!(witness_from_input(&honest, &mut fixed).is_ok());
    let cases: Vec<(&str, &[&str], usize)> = vec![
        (
            "note commitment",
            &["transfer", "outputs", "0", "note_commitment"],
            3,
        ),
        (
            "capsule digest",
            &["transfer", "outputs", "1", "capsule_digest"],
            3,
        ),
        ("statement digest", &["transfer", "statement_digest"], 0),
        ("statement", &["transfer", "statement"], 900),
        ("note id", &["transfer", "outputs", "1", "note_id"], 5),
        ("capsule", &["transfer", "outputs", "0", "capsule"], 2000),
        ("note opening", &["sources", "0", "note_opening"], 230),
        ("nullifier", &["sources", "1", "expected_nullifier"], 9),
        ("owner secret", &["owner_authorization_secret"], 4),
    ];
    for (what, path, index) in cases {
        let mut input = honest.clone();
        flip(&mut input, path, index);
        match witness_from_input(&input, &mut fixed) {
            Ok(_) => panic!("a transfer input with another {what} was read"),
            Err(error) => println!("transfer {what}: {error}"),
        }
    }
}

#[test]
fn a_changed_exit_input_is_refused_before_proving() {
    let honest = vector("exit-2");
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "note opening",
            Box::new(|input| flip(input, &["sources", "0", "note_opening"], 230)),
        ),
        (
            "nullifier",
            Box::new(|input| flip(input, &["sources", "1", "expected_nullifier"], 9)),
        ),
        (
            "owner secret",
            Box::new(|input| flip(input, &["owner_authorization_secret"], 4)),
        ),
        (
            "statement",
            Box::new(|input| flip(input, &["exit", "statement"], 880)),
        ),
        (
            "destination",
            Box::new(|input| flip(input, &["exit", "destination"], 20)),
        ),
        (
            "amount",
            Box::new(|input| {
                let amount: u128 = input["exit"]["amount_atoms"]
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                input["exit"]["amount_atoms"] = Value::String((amount + 1).to_string());
            }),
        ),
        (
            "source order",
            Box::new(|input| {
                let sources = input["sources"].as_array_mut().unwrap();
                sources.swap(0, 1);
            }),
        ),
        (
            "format",
            Box::new(|input| input["format"] = Value::String(ENTER_INPUT_FORMAT.into())),
        ),
    ];
    for (what, change) in cases {
        let mut input = honest.clone();
        change(&mut input);
        let error = exit_refusal::<2>(&input);
        println!("EXIT {what}: {error}");
    }
    assert!(exit_refusal::<1>(&honest).contains("spends 2 notes"));
}
