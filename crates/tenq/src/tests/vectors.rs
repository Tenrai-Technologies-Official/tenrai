use crate::tenq::*;
use serde_json::Value;

const VECTORS: &str = include_str!("../../vectors/tenq_vectors.json");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The fixture preimage of `vectors/tenq_vectors.json`.
fn fixture() -> [u8; POW_PREIMAGE_BYTES] {
    let mut pre = [0_u8; POW_PREIMAGE_BYTES];
    pre[0..11].copy_from_slice(b"TRAI_POW_V1");
    for i in 0..48 {
        pre[OFF_CHAIN + i] = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    pre[59] = 0;
    pre[60] = 1;
    pre[OFF_ALGO] = ALGORITHM_ID;
    for i in 0..48 {
        pre[OFF_WORKREF + i] = 0xa5 ^ (i as u8);
    }
    for i in 110..OFF_NONCE {
        pre[i] = (i as u8).wrapping_mul(17).wrapping_add(23);
    }
    for i in 0..32 {
        pre[OFF_NONCE + i] = i as u8;
        pre[OFF_EXTRANONCE + i] = (i as u8).wrapping_mul(5);
    }
    pre
}

fn file() -> Value {
    serde_json::from_str(VECTORS).expect("tenq_vectors.json parses")
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is missing"))
}

/// Checks every epoch of the profile against the file; with `full` also the dataset and full values.
fn matches(name: &str, full: bool) {
    let file = file();
    assert_eq!(file["pow_algorithm_id"], u64::from(ALGORITHM_ID));
    assert_eq!(file["spec_revision"], u64::from(SPEC_REVISION));
    let entry = file["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|profile| profile["name"] == name)
        .expect("the profile is listed");
    let id = u32::from_str_radix(text(entry, "id").trim_start_matches("0x"), 16).unwrap();
    let p = profile(id).expect("a known profile");
    assert_eq!(entry["cache_bytes"], 1_u64 << p.cache_log2_bytes);
    assert_eq!(entry["dataset_bytes"], 1_u64 << p.dataset_log2_bytes);
    assert_eq!(entry["node_reads"], u64::from(p.node_reads));
    assert_eq!(entry["rounds"], u64::from(p.rounds));
    let base = fixture();
    let chain: [u8; 48] = base[OFF_CHAIN..OFF_CHAIN + 48].try_into().unwrap();
    for epoch in entry["epochs"].as_array().unwrap() {
        let number = epoch["epoch"].as_u64().unwrap() as u32;
        let seed = epoch_seed(id, &chain, number).unwrap();
        let cache = make_cache(id, &chain, number).unwrap();
        assert_eq!(
            hex(&seed),
            text(epoch, "epoch_seed"),
            "{name} epoch {number}"
        );
        assert_eq!(hex(&words_digest(&cache)), text(epoch, "cache_digest"));
        let dataset = full.then(|| make_dataset(id, &cache, &seed).unwrap());
        if let Some(dataset) = &dataset {
            assert_eq!(hex(&words_digest(dataset)), text(epoch, "dataset_digest"));
        }
        let value = |pre: &[u8; POW_PREIMAGE_BYTES]| {
            let light = evaluate_light(id, pre, &seed, &cache).unwrap();
            if let Some(dataset) = &dataset {
                assert_eq!(Some(light), evaluate(id, pre, &seed, dataset));
            }
            hex(&light)
        };
        assert_eq!(value(&base), text(epoch, "work_value_fixture"));
        for case in epoch["values"].as_array().unwrap() {
            let nonce: u64 = text(case, "nonce").parse().unwrap();
            let mut pre = base;
            pre[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
            pre[OFF_EXTRANONCE + 31] ^= case["extranonce_xor"].as_u64().unwrap() as u8;
            assert_eq!(
                value(&pre),
                text(case, "value"),
                "{name} epoch {number} nonce {nonce}"
            );
        }
    }
}

#[test]
fn the_test_profile_matches_the_vector_file() {
    matches("test", true);
}

#[test]
#[ignore = "64 MiB dataset at 256 rounds; run with --release --ignored"]
fn the_bench_profile_matches_the_vector_file() {
    matches("bench", true);
}

#[test]
#[ignore = "256 MiB caches; run with --release --ignored"]
fn the_production_profile_matches_the_vector_file() {
    matches("prod2g", false);
}

#[test]
fn the_fixture_rule_names_the_algorithm() {
    let rule = file()["fixture"]["rule"].to_string();
    assert!(rule.contains(&format!("pre[61]       = 0x{ALGORITHM_ID:02x}")));
}

/// Nonces and extranonce changes of the `values` lists.
const VARIANTS: [(u64, u8); 16] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (7, 0),
    (255, 0),
    (256, 0),
    (65535, 0),
    (1 << 32, 0),
    ((1 << 32) + 1, 0),
    (u64::MAX, 0),
    (0x0123_4567_89ab_cdef, 0),
    (0, 1),
    (0, 0x80),
    (5, 0x55),
    (u64::MAX - 1, 0xff),
];

/// Which epochs get a dataset digest: every one, or only this one of the production profile.
#[derive(Clone, Copy)]
enum Datasets {
    All,
    Only(u32),
}

fn epochs(id: u32, numbers: &[u32], datasets: Datasets, variants: &[(u64, u8)]) -> Vec<Value> {
    let base = fixture();
    let chain: [u8; 48] = base[OFF_CHAIN..OFF_CHAIN + 48].try_into().unwrap();
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    numbers
        .iter()
        .map(|&number| {
            let seed = epoch_seed(id, &chain, number).unwrap();
            let cache = make_cache(id, &chain, number).unwrap();
            let dataset = match datasets {
                Datasets::All => Some(make_dataset(id, &cache, &seed).unwrap()),
                Datasets::Only(at) if at == number => {
                    Some(super::cost::parallel_dataset(&cache, &seed, threads))
                }
                Datasets::Only(_) => None,
            };
            let value = |pre: &[u8; POW_PREIMAGE_BYTES]| {
                let light = evaluate_light(id, pre, &seed, &cache).unwrap();
                if let (Some(dataset), Datasets::All) = (&dataset, datasets) {
                    assert_eq!(Some(light), evaluate(id, pre, &seed, dataset));
                }
                hex(&light)
            };
            let values: Vec<Value> = variants
                .iter()
                .map(|&(nonce, xor)| {
                    let mut pre = base;
                    pre[OFF_NONCE..OFF_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
                    pre[OFF_EXTRANONCE + 31] ^= xor;
                    serde_json::json!({"nonce": nonce.to_string(), "extranonce_xor": xor, "value": value(&pre)})
                })
                .collect();
            let mut entry = serde_json::json!({
                "epoch": number,
                "epoch_seed": hex(&seed),
                "cache_digest": hex(&words_digest(&cache)),
                "work_value_fixture": value(&base),
                "values": values,
            });
            if let Some(dataset) = &dataset {
                entry["dataset_digest"] = hex(&words_digest(dataset)).into();
            }
            entry
        })
        .collect()
}

fn profile_entry(
    name: &str,
    id: u32,
    numbers: &[u32],
    datasets: Datasets,
    variants: &[(u64, u8)],
) -> Value {
    let p = profile(id).unwrap();
    serde_json::json!({
        "name": name,
        "id": format!("0x{id:08X}"),
        "cache_bytes": 1_u64 << p.cache_log2_bytes,
        "node_reads": p.node_reads,
        "dataset_bytes": 1_u64 << p.dataset_log2_bytes,
        "rounds": p.rounds,
        "epochs": epochs(id, numbers, datasets, variants),
    })
}

/// Regenerates `vectors/tenq_vectors.json`.
#[test]
#[ignore = "builds a 2 GiB dataset; run with TENRAI_REGENERATE_VECTORS=1 --release --ignored"]
fn the_vector_file_is_written_anew() {
    if std::env::var_os("TENRAI_REGENERATE_VECTORS").is_none() {
        return;
    }
    let document = serde_json::json!({
        "algorithm": "TenQ",
        "version": "1.0.0",
        "pow_algorithm_id": ALGORITHM_ID,
        "spec_revision": SPEC_REVISION,
        "preimage": {
            "bytes": POW_PREIMAGE_BYTES,
            "layout": "TRAIDAG whitepaper v1.2.3 Appendix A.4: \"TRAI_POW_V1\" || Header(312)",
            "offsets": {
                "prefix": [0, 10],
                "chain_id": [11, 58],
                "protocol_version": [59, 60],
                "pow_algorithm_id": [61, 61],
                "work_ref": [62, 109],
                "parents_root": [110, 157],
                "payload_root": [158, 205],
                "payload_length": [206, 209],
                "payload_mass": [210, 217],
                "reward_lock": [218, 258],
                "nonce": [259, 290],
                "extranonce": [291, 322],
            },
        },
        "fixture": {
            "description": "Deterministic test preimage used by every implementation.",
            "rule": [
                "pre[0..10]    = \"TRAI_POW_V1\"",
                "pre[11+i]     = (i*3 + 1) mod 256, i = 0..47",
                "pre[59] = 0, pre[60] = 1",
                format!("pre[61]       = 0x{ALGORITHM_ID:02x}"),
                "pre[62+i]     = 0xa5 XOR i, i = 0..47",
                "pre[i]        = (i*17 + 23) mod 256, i = 110..258",
                "pre[259+i]    = i, i = 0..31",
                "pre[291+i]    = (i*5) mod 256, i = 0..31",
            ],
            "variants": "values[]: the fixture with pre[259..266] = nonce little-endian and pre[322] XOR extranonce_xor",
        },
        "digests": "cache_digest and dataset_digest: SHAKE256(\"TENRAI/TENQ/DIGEST\" || the 32-bit words little-endian), 32 bytes",
        "parameters": {
            "lanes": LANES,
            "registers": REGS,
            "node_bytes": NODE_WORDS * 4,
            "item_bytes": ITEM_WORDS * 4,
            "scratch_words": SCRATCH_WORDS,
            "scratch_lane_words": SCRATCH_LANE_WORDS,
            "templates": TEMPLATES,
            "template_ops": TEMPLATE_OPS,
            "epoch_heights": EPOCH_HEIGHTS,
            "spec_revision": SPEC_REVISION,
        },
        "profiles": [
            profile_entry("test", PROFILE_TEST, &[0, 1, 7, 1000], Datasets::All, &VARIANTS),
            profile_entry("bench", PROFILE_BENCH, &[7], Datasets::All, &VARIANTS[..8]),
            profile_entry("prod2g", PROFILE_PROD2G, &[0, 1, 7], Datasets::Only(1), &VARIANTS[..8]),
        ],
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/tenq_vectors.json");
    std::fs::write(
        path,
        format!("{}\n", serde_json::to_string_pretty(&document).unwrap()),
    )
    .unwrap();
}
