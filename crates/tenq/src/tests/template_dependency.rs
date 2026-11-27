use crate::tenq::*;

// Derived from the operation formulas, independently of reads_item's implementation.
// Bits 0/1 describe reads of a/b; every operation also reads the old destination.
const OPCODE_OPERAND_READS: [u8; 16] = [1, 2, 1, 1, 3, 3, 3, 1, 3, 3, 3, 3, 3, 3, 3, 3];

fn opcode_aware_item_dependency(tpl: &[Ins; TEMPLATE_OPS]) -> bool {
    let mut item_dependent = [false; REGS];
    item_dependent[..8].fill(true);
    item_dependent[9] = true;
    for ins in tpl {
        let mask = OPCODE_OPERAND_READS[ins.op as usize];
        let reads_a = mask & 1 != 0 && item_dependent[ins.a as usize];
        let reads_b = mask & 2 != 0 && item_dependent[ins.b as usize];
        item_dependent[ins.dst as usize] |= reads_a || reads_b;
    }
    item_dependent[12..15].iter().any(|&value| value)
}

fn observed_operand_read(code: u32, varying_a: bool) -> bool {
    const VALUES: [u32; 6] = [0, 1, 2, 0x1357_9bdf, 0x8000_0000, u32::MAX];
    for x in VALUES {
        for other in VALUES {
            let baseline = if varying_a {
                op(code, x, 0, other, 0xa5a5_5a5a, 13)
            } else {
                op(code, x, other, 0, 0xa5a5_5a5a, 13)
            };
            for value in VALUES {
                let result = if varying_a {
                    op(code, x, value, other, 0xa5a5_5a5a, 13)
                } else {
                    op(code, x, other, value, 0xa5a5_5a5a, 13)
                };
                if result != baseline {
                    return true;
                }
            }
        }
    }
    false
}

#[test]
fn operand_read_masks_match_opcode_execution() {
    for (code, &expected) in OPCODE_OPERAND_READS.iter().enumerate() {
        let observed = u8::from(observed_operand_read(code as u32, true))
            | (u8::from(observed_operand_read(code as u32, false)) << 1);
        assert_eq!(observed, expected, "opcode {code}");
        assert_eq!(TEMPLATE_INPUT_READS[code], 1 | (expected << 1));
    }
}

fn ignored_operand_template(code: u32) -> [Ins; TEMPLATE_OPS] {
    let destinations = [8, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15];
    std::array::from_fn(|index| {
        let dst = destinations[index];
        let source = if dst == 8 { 10 } else { 8 };
        let (a, b) = if code == 1 { (0, source) } else { (source, 0) };
        Ins {
            op: code,
            dst,
            a,
            b,
            rot: 1,
            imm: 1,
        }
    })
}

#[test]
fn ignored_operands_do_not_create_item_dependency() {
    // Each shape writes r4..r15 once and has three distinct register operands.
    for code in [0, 1, 2, 3, 7] {
        let tpl = ignored_operand_template(code);
        for ins in tpl {
            assert!(ins.dst != ins.a && ins.dst != ins.b && ins.a != ins.b);
        }
        assert!(!opcode_aware_item_dependency(&tpl), "opcode {code}");
        assert!(!reads_item(&tpl), "ignored operand of opcode {code}");
    }
}

#[test]
fn used_operands_retain_item_dependency() {
    for code in [0, 1, 2, 7] {
        let mut tpl = ignored_operand_template(code);
        let address_write = tpl.iter_mut().find(|ins| ins.dst == 12).unwrap();
        if code == 1 {
            address_write.a = 8;
            address_write.b = 0;
        } else {
            address_write.a = 0;
            address_write.b = 8;
        }
        assert!(opcode_aware_item_dependency(&tpl), "opcode {code}");
        assert!(reads_item(&tpl), "used operand of opcode {code}");
    }
}

#[test]
fn rejects_revision7_mainnet_epoch24_template4() {
    // Actual first-draw template from revision 7, not a synthetic instruction shape.
    let raw = [
        (7, 11, 12, 0, 17, 3_212_433_297),
        (12, 4, 1, 11, 29, 2_557_845_751),
        (10, 7, 5, 6, 15, 811_535_069),
        (9, 5, 6, 9, 17, 196_300_091),
        (7, 12, 8, 4, 17, 4_258_570_307),
        (0, 8, 10, 11, 13, 781_075_013),
        (12, 14, 12, 13, 16, 4_055_069_129),
        (4, 13, 10, 14, 10, 3_187_189_409),
        (6, 9, 10, 13, 11, 2_663_869_037),
        (4, 6, 7, 0, 25, 3_120_883_181),
        (7, 15, 4, 2, 27, 3_087_853_575),
        (5, 10, 12, 13, 8, 2_257_366_839),
    ];
    let tpl = raw.map(|(op, dst, a, b, rot, imm)| Ins {
        op,
        dst,
        a,
        b,
        rot,
        imm,
    });
    assert!(!opcode_aware_item_dependency(&tpl));
    assert!(!reads_item(&tpl));
    let seed = [
        0x31, 0x5c, 0x1a, 0x78, 0x24, 0xf9, 0x50, 0x79, 0xc5, 0x60, 0xdc, 0x21, 0x30, 0x18, 0x10,
        0x46, 0x60, 0xe6, 0x2d, 0x11, 0x72, 0x64, 0x7a, 0xe7, 0x3b, 0x81, 0xc0, 0x4c, 0xaf, 0xe4,
        0x6c, 0xcd, 0x42, 0x44, 0xae, 0xe9, 0xfc, 0x9d, 0x82, 0x0a, 0x3a, 0x60, 0xc4, 0xd5, 0x72,
        0x7f, 0x0a, 0x2c, 0xe8, 0x27, 0xb9, 0xa4, 0x9a, 0x68, 0x04, 0x58, 0x7f, 0x10, 0xb0, 0x00,
        0x3f, 0x6f, 0x75, 0x89,
    ];
    let regenerated = templates(&seed);
    assert_ne!(regenerated[4], tpl);
    assert!(regenerated.iter().all(opcode_aware_item_dependency));
}

#[test]
fn revision9_mainnet_templates_have_exclusive_bijective_item_word() {
    assert_eq!(SPEC_REVISION, 9);
    let chain = [
        0x62, 0x2f, 0x57, 0x06, 0xa4, 0xf8, 0x6c, 0x51, 0xaf, 0xfe, 0xc8, 0x26, 0xaa, 0x67, 0xab,
        0x6f, 0x08, 0x79, 0x18, 0x09, 0xc3, 0xed, 0x71, 0x0c, 0xee, 0x7e, 0x2f, 0x6b, 0x45, 0xa9,
        0xf2, 0x19, 0x69, 0x1b, 0xea, 0xc0, 0xb4, 0xe9, 0x96, 0x4c, 0x70, 0xc2, 0x41, 0x60, 0x53,
        0x22, 0x7a, 0x01,
    ];
    // Templates are cheap: this does not construct a cache or a dataset.
    let epochs = (0..256).chain([
        992,
        999,
        1122,
        1942,
        1980,
        2320,
        3470,
        3888,
        4007,
        4096,
        4513,
        5072,
        5340,
        6660,
        6705,
        7035,
        u32::MAX,
    ]);
    for epoch in epochs {
        let seed = epoch_seed(PROFILE_PROD2G, &chain, epoch).unwrap();
        for (index, tpl) in templates(&seed).iter().enumerate() {
            assert!(
                independent_item_proof(tpl) != 0,
                "epoch {epoch}, template {index}"
            );
            assert_eq!(template_item_proof(tpl), independent_item_proof(tpl));
        }
    }
}

// Proven from the u32 formulas: x, a, b. Unlike the production flow, this oracle
// tracks each item word with separate Boolean cells and explicitly counts readers.
const PROVEN_BIJECTIVE_INPUTS: [u8; 16] = [3, 5, 3, 1, 3, 7, 1, 3, 1, 1, 7, 7, 1, 3, 1, 7];

fn independent_item_proof(tpl: &[Ins; TEMPLATE_OPS]) -> u8 {
    let mut deps = [[false; 8]; REGS];
    let mut bijective = [[false; 8]; REGS];
    for word in 0..8 {
        deps[word][word] = true;
        bijective[word][word] = true;
    }
    deps[9][0] = true;
    for ins in tpl {
        let ids = [ins.dst as usize, ins.a as usize, ins.b as usize];
        let reads = [true, ins.op != 1, !matches!(ins.op, 0 | 2 | 3 | 7)];
        let mut next_deps = [false; 8];
        let mut next_bijective = [false; 8];
        for word in 0..8 {
            let mut readers = Vec::new();
            for operand in 0..3 {
                if reads[operand] && deps[ids[operand]][word] {
                    readers.push(operand);
                }
            }
            next_deps[word] = !readers.is_empty();
            if readers.len() == 1 {
                let operand = readers[0];
                next_bijective[word] = bijective[ids[operand]][word]
                    && PROVEN_BIJECTIVE_INPUTS[ins.op as usize] & (1 << operand) != 0;
            }
        }
        deps[ids[0]] = next_deps;
        bijective[ids[0]] = next_bijective;
    }
    let mut proof = 0;
    for word in 0..8 {
        for address in 12..15 {
            if bijective[address][word]
                && (12..15).all(|other| other == address || !deps[other][word])
            {
                proof |= 1 << word;
            }
        }
    }
    proof
}

#[test]
fn proven_operand_bijections_are_injective_on_boundary_words() {
    assert_eq!(TEMPLATE_INPUT_BIJECTIVE, PROVEN_BIJECTIVE_INPUTS);
    const WORDS: [u32; 6] = [0, 1, 2, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    for (code, &mask) in PROVEN_BIJECTIVE_INPUTS.iter().enumerate() {
        assert_eq!(mask & 1, 1, "every opcode is bijective in old destination");
        for operand in 0..3 {
            if mask & (1 << operand) == 0 {
                continue;
            }
            for first in [0, 1, u32::MAX] {
                for second in [0, 1, u32::MAX] {
                    for m in [0, 0xa5a5_5a5a, u32::MAX] {
                        for rot in [1, 13, 31] {
                            let mut outputs = std::collections::BTreeSet::new();
                            for value in WORDS {
                                let mut args = [first, second, first ^ second];
                                args[operand] = value;
                                assert!(
                                    outputs.insert(op(
                                        code as u32,
                                        args[0],
                                        args[1],
                                        args[2],
                                        m,
                                        rot
                                    )),
                                    "opcode {code}, operand {operand}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn non_bijective_source_reads_do_not_satisfy_the_address_proof() {
    let mut tpl = ignored_operand_template(3);
    let address = tpl.iter_mut().find(|ins| ins.dst == 12).unwrap();
    address.a = 0;
    address.b = 8;
    assert!(opcode_aware_item_dependency(&tpl));
    assert_eq!(independent_item_proof(&tpl), 0);
    assert!(!reads_item(&tpl));
    // These collide for different source words, demonstrating why those masks omit them.
    assert_eq!(op(3, 7, 0, 5, 0, 1), op(3, 7, 1, 5, 0, 1));
    assert_eq!(op(4, 7, 9, 0, 0, 1), op(4, 7, 9, 32, 0, 1));
    assert_eq!(op(6, 7, 0, 9, 0, 1), op(6, 7, 1, 9, 0, 1));
    assert_eq!(op(8, 7, 1, 9, 0, 1), op(8, 7, 2, 9, 0, 1));
    assert_eq!(op(9, 7, 0, 1, 0, 1), op(9, 7, 1, 1, 0, 1));
    assert_eq!(op(12, 7, 0, 0, 0, 1), op(12, 7, 1, 0, 0, 1));
    assert_eq!(op(13, 0, 7, 0, 0, 1), op(13, 0, 7, 2, 0, 1));
    assert_eq!(op(14, 7, 0, 0, 0, 1), op(14, 7, u32::MAX, 0, 0, 1));
}

fn template_address_input(
    tpl: &[Ins; TEMPLATE_OPS],
    mut regs: [u32; REGS],
    salt: u32,
    lane: u32,
) -> u32 {
    for ins in tpl {
        let (dst, a, b) = (ins.dst as usize, ins.a as usize, ins.b as usize);
        regs[dst] = op(ins.op, regs[dst], regs[a], regs[b], ins.imm ^ salt, ins.rot);
    }
    regs[12] ^ regs[13].rotate_left(lane) ^ regs[14]
}

#[test]
fn weak_revision8_mainnet_epoch992_cancellation_is_rejected() {
    let raw = WEAK_REVISION8_RAW;
    let tpl = raw.map(|(op, dst, a, b, rot, imm)| Ins {
        op,
        dst,
        a,
        b,
        rot,
        imm,
    });
    assert!(
        opcode_aware_item_dependency(&tpl),
        "the old OR gate accepted this actual template"
    );
    assert_eq!(independent_item_proof(&tpl), 0);
    assert!(!reads_item(&tpl));
    for salt in [0, 0xa5a5_5a5a, u32::MAX] {
        for lane in 0..32 {
            let regs = std::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9));
            let expected = template_address_input(&tpl, regs, salt, lane);
            for (a, b) in [(0, u32::MAX), (u32::MAX, 0), (0, 0), (1, 2), (2, 1)] {
                let mut varied = regs;
                varied[0] = a;
                varied[1] = b;
                varied[9] = a ^ b;
                assert_eq!(template_address_input(&tpl, varied, salt, lane), expected);
            }
        }
    }
    let seed_hex = WEAK_REVISION8_SEED;
    let seed =
        std::array::from_fn(|i| u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).unwrap());
    let regenerated = templates(&seed);
    assert_ne!(regenerated[9], tpl);
    assert!(
        regenerated
            .iter()
            .all(|tpl| independent_item_proof(tpl) != 0)
    );
}

#[test]
fn repairing_opcode_slices_is_bounded_deterministic_and_preserves_counts() {
    let mut codes = std::array::from_fn(|i| (i / TEMPLATE_OPS) as u32);
    repair_template_codes(&mut codes);
    assert_eq!(
        &codes[..6],
        &[3, 6, 8, 9, 12, 14],
        "first donor slots are used"
    );
    for slice in [3, 6, 8, 9, 12, 14] {
        assert_eq!(
            codes[slice * TEMPLATE_OPS],
            0,
            "recipient first slot is used"
        );
    }
    let mut counts = [0u32; 16];
    for &code in &codes {
        counts[code as usize] += 1;
    }
    assert_eq!(counts, [12; 16]);
    assert!(codes.as_chunks::<TEMPLATE_OPS>().0.iter().all(|slice| {
        slice
            .iter()
            .any(|&code| PROVEN_BIJECTIVE_INPUTS[code as usize] & 6 != 0)
    }));
    let repaired = codes;
    repair_template_codes(&mut codes);
    assert_eq!(codes, repaired, "repair is idempotent");
    let mut covered = std::array::from_fn(|i| (i % 16) as u32);
    let before = covered;
    repair_template_codes(&mut covered);
    assert_eq!(covered, before, "already covered slices do not change");
}

fn assert_fallback_shape(tpl: &[Ins; TEMPLATE_OPS]) {
    let injection = tpl
        .iter()
        .position(|ins| PROVEN_BIJECTIVE_INPUTS[ins.op as usize] & 6 != 0)
        .unwrap();
    let mut remaining = [4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15].into_iter();
    for (index, ins) in tpl.iter().enumerate() {
        assert_eq!(ins.rot, 1);
        assert_eq!(ins.imm, 1);
        if index == injection {
            assert_eq!(ins.dst, 12);
            assert_eq!((ins.a, ins.b), if ins.op == 1 { (0, 2) } else { (2, 0) });
        } else {
            assert_eq!(ins.dst, remaining.next().unwrap());
            assert_eq!((ins.a, ins.b), (0, 1));
        }
        assert!(ins.dst != ins.a && ins.dst != ins.b && ins.a != ins.b);
    }
    assert_eq!(remaining.next(), None);
    assert_ne!(independent_item_proof(tpl) & 4, 0);
    assert_eq!(template_item_proof(tpl), independent_item_proof(tpl));
}

#[test]
fn bounded_draw_fallback_retains_the_fixed_opcode_multiset() {
    assert_eq!(TEMPLATE_DRAW_LIMIT, 64);
    let templates = templates_with_draw_limit(&[0; 64], 0);
    let mut counts = [0u32; 16];
    for tpl in &templates {
        assert_fallback_shape(tpl);
        for ins in tpl {
            counts[ins.op as usize] += 1;
        }
    }
    assert_eq!(counts, [12; 16]);
    for (code, &mask) in PROVEN_BIJECTIVE_INPUTS.iter().enumerate() {
        if mask & 6 == 0 {
            continue;
        }
        for position in 0..TEMPLATE_OPS {
            let mut codes = [3; TEMPLATE_OPS];
            codes[position] = code as u32;
            let tpl = fallback_template(&codes);
            assert_fallback_shape(&tpl);
            for salt in [0, 0xa5a5_5a5a, u32::MAX] {
                for lane in 0..32 {
                    let mut outputs = std::collections::BTreeSet::new();
                    for word in [0, 1, 2, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                        let mut regs =
                            std::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9));
                        regs[2] = word;
                        assert!(outputs.insert(template_address_input(&tpl, regs, salt, lane)));
                    }
                }
            }
        }
    }
}

const WEAK_REVISION8_RAW: [(u32, u32, u32, u32, u32, u32); 12] = [
    (7, 8, 2, 14, 26, 485405131),
    (0, 12, 10, 1, 25, 498927679),
    (5, 11, 5, 10, 22, 1504149347),
    (3, 6, 1, 13, 7, 1263858973),
    (6, 9, 15, 0, 29, 489664659),
    (11, 7, 9, 15, 4, 2984037383),
    (10, 15, 11, 2, 1, 3656241975),
    (6, 4, 14, 6, 17, 276194715),
    (8, 14, 0, 1, 6, 4046802453),
    (2, 13, 14, 6, 25, 1634095123),
    (10, 10, 11, 3, 15, 800488255),
    (12, 5, 3, 6, 4, 657112471),
];
const WEAK_REVISION8_SEED: &str = concat!(
    "5f89f8ea65b811bfc2ccdb663ffb722133ac469ee46db3b2e5a2f8b6047e97a4",
    "ed119438d0c726bd4553893b4670d9b731097339e7f3662fa2fec864a612d88e",
);
