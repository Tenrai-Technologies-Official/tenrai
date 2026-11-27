//! Set `TENRAI_TEST_PHASE_DIR` to run one phase per invocation and resume from
//! `phase.json`. Without it, one invocation runs all phases.

use super::*;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

const PHASE_DIR: &str = "TENRAI_TEST_PHASE_DIR";
const STATE: &str = "phase.json";
const MOST_PHASES: u64 = 4;

pub(super) struct Phase {
    dir: PathBuf,
    state: Map<String, Value>,
    started: Instant,
}

impl Phase {
    fn open(dir: PathBuf) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        let state = match std::fs::read(dir.join(STATE)) {
            Ok(bytes) => serde_json::from_slice(&bytes).expect("a readable phase state"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Map::new(),
            Err(error) => panic!("the phase state in {}: {error}", dir.display()),
        };
        Self {
            dir,
            state,
            started: Instant::now(),
        }
    }

    pub(super) fn stage(&self) -> String {
        self.state
            .get("stage")
            .and_then(Value::as_str)
            .unwrap_or("start")
            .to_owned()
    }

    fn number_of(&self) -> u64 {
        self.state.get("phase").and_then(Value::as_u64).unwrap_or(0)
    }

    pub(super) fn path(&self, label: &str) -> PathBuf {
        self.dir.join(label)
    }

    pub(super) fn set(&mut self, key: &str, value: impl Into<Value>) {
        self.state.insert(key.to_owned(), value.into());
    }

    pub(super) fn value(&self, key: &str) -> &Value {
        self.state
            .get(key)
            .unwrap_or_else(|| panic!("no phase before wrote down {key}"))
    }

    pub(super) fn number(&self, key: &str) -> u64 {
        self.value(key).as_u64().expect("a number")
    }

    /// Checks that resumed phases use the original genesis manifest.
    pub(super) fn same_manifest(&mut self, manifest: &str) {
        let hash =
            tenrai_primitives::sha384_domain_hash(b"many-stakers-phase", &[manifest.as_bytes()])
                .to_hex();
        match self.state.get("manifest").and_then(Value::as_str) {
            Some(first) => assert_eq!(first, hash, "a phase built another genesis"),
            None => self.set("manifest", hash),
        }
    }

    pub(super) fn next(&mut self, stage: &str) {
        let phase = self.number_of() + 1;
        self.set("phase", phase);
        self.set("stage", stage);
        let written = self.dir.join(format!("{STATE}.new"));
        std::fs::write(&written, serde_json::to_vec_pretty(&self.state).unwrap()).unwrap();
        std::fs::rename(&written, self.dir.join(STATE)).unwrap();
        println!(
            "phase {phase} of {} ended after {} s, the next takes: {stage}",
            self.dir.display(),
            self.started.elapsed().as_secs()
        );
    }
}

/// Runs one phase in the configured directory or the full scenario in a temporary store.
pub(super) fn in_phases(name: &str, run: impl Fn(&mut Phase)) {
    match std::env::var_os(PHASE_DIR) {
        Some(root) => one_phase(Path::new(&root).join(name), &run),
        None => {
            let dir = directory(name);
            while Phase::open(dir.clone()).stage() != "done" {
                one_phase(dir.clone(), &run);
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

fn one_phase(dir: PathBuf, run: &impl Fn(&mut Phase)) {
    let mut phase = Phase::open(dir);
    let (stage, before) = (phase.stage(), phase.number_of());
    assert_ne!(stage, "done", "every phase of {} ran", phase.dir.display());
    assert!(before < MOST_PHASES, "{before} phases and no end");
    run(&mut phase);
    assert_eq!(
        phase.number_of(),
        before + 1,
        "the phase that took {stage} wrote down no next one"
    );
}

pub(super) fn funded_json(inputs: &[Funded]) -> Value {
    inputs
        .iter()
        .map(|input| {
            json!([
                input.outpoint.transaction_id.to_hex(),
                input.outpoint.output_index,
                input.amount.to_string(),
                input.owner
            ])
        })
        .collect()
}

pub(super) fn funded_from(value: &Value) -> Vec<Funded> {
    value
        .as_array()
        .expect("funded outputs")
        .iter()
        .map(|row| Funded {
            outpoint: OutPoint {
                transaction_id: Hash384::from_hex(row[0].as_str().unwrap()).unwrap(),
                output_index: row[1].as_u64().unwrap() as u32,
            },
            amount: row[2].as_str().unwrap().parse().unwrap(),
            owner: row[3].as_u64().unwrap() as usize,
        })
        .collect()
}

pub(super) fn mined_json(blocks: &BTreeMap<Hash384, Mined>) -> Value {
    blocks
        .iter()
        .map(|(id, mined)| {
            json!([
                id.to_hex(),
                mined.registered_at,
                hex::encode(mined.payout),
                mined
                    .fees
                    .map(|(all, work)| [all.to_string(), work.to_string()])
            ])
        })
        .collect()
}

pub(super) fn mined_from(value: &Value) -> BTreeMap<Hash384, Mined> {
    value
        .as_array()
        .expect("mined blocks")
        .iter()
        .map(|row| {
            let fees = row[3].as_array().map(|pair| {
                (
                    pair[0].as_str().unwrap().parse().unwrap(),
                    pair[1].as_str().unwrap().parse().unwrap(),
                )
            });
            let payout = hex::decode(row[2].as_str().unwrap()).unwrap();
            (
                Hash384::from_hex(row[0].as_str().unwrap()).unwrap(),
                Mined {
                    registered_at: row[1].as_u64().unwrap(),
                    payout: payout.try_into().expect("a payout of 40 bytes"),
                    fees,
                },
            )
        })
        .collect()
}
