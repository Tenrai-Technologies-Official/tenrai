use stwo::core::fields::m31::M31;

use super::{GateProgram, NO_WIRE};
use crate::{
    native::keccak::{LANES, ROUNDS, keccak_rounds},
    native::sha512::{Sha512CallValues, sha512_rounds},
};

/// The component checks that an assignment fails, besides the rows.
pub(crate) fn component_violations(program: &GateProgram, wires: &[M31]) -> Vec<String> {
    let value = |wire: u32| wires[wire as usize].0;
    let mut violations = Vec::new();
    for &wire in &program.ranges {
        if value(wire) >= 1 << 16 {
            violations.push(format!("range check of wire {wire}"));
        }
    }
    for row in &program.xors {
        let input = |slot: usize| {
            if row.inputs[slot] == NO_WIRE {
                0
            } else {
                value(row.inputs[slot])
            }
        };
        let (a, b, c) = (input(0), input(1), input(2));
        if a >= 1 << 16 || b >= 1 << 16 || c >= 1 << 16 || value(row.out) != a ^ b ^ c {
            violations.push(format!("xor into wire {}", row.out));
        }
    }
    for (index, row) in program.multisets.iter().enumerate() {
        let mut inputs: Vec<u32> = row.inputs.iter().map(|&wire| value(wire)).collect();
        let mut outputs: Vec<u32> = row.outputs.iter().map(|&wire| value(wire)).collect();
        inputs.sort_unstable();
        outputs.sort_unstable();
        if inputs != outputs {
            violations.push(format!("permutation {index}"));
        }
    }
    let word = |limbs: &[u32; 4]| {
        limbs
            .iter()
            .fold(0_u64, |acc, &wire| (acc << 16) | u64::from(value(wire)))
    };
    for (index, call) in program.sha.iter().enumerate() {
        let limbs = call
            .state_in
            .iter()
            .chain(&call.block)
            .chain(&call.state_out)
            .flatten();
        if limbs.clone().any(|&wire| value(wire) >= 1 << 16) {
            violations.push(format!("SHA-512 call {index} has a limb above 16 bits"));
            continue;
        }
        let values = Sha512CallValues {
            state_in: call.state_in.map(|w| word(&w)),
            block: call.block.map(|w| word(&w)),
        };
        if sha512_rounds(&values).state_out != call.state_out.map(|w| word(&w)) {
            violations.push(format!("SHA-512 call {index}"));
        }
    }
    for (index, call) in program.keccak.iter().enumerate() {
        let lane = |base: u32, lane: usize| {
            (0..4).fold(0_u64, |acc, limb| {
                (acc << 16) | u64::from(value(base + (4 * lane + limb) as u32))
            })
        };
        let limbs = (0..4 * LANES as u32)
            .flat_map(|limb| [call.input_base + limb, call.output_base + limb]);
        if limbs.clone().any(|wire| value(wire) >= 1 << 16) {
            violations.push(format!("Keccak call {index} has a limb above 16 bits"));
            continue;
        }
        let input: [u64; LANES] = std::array::from_fn(|l| lane(call.input_base, l));
        let output: [u64; LANES] = std::array::from_fn(|l| lane(call.output_base, l));
        if keccak_rounds(input).a[ROUNDS] != output {
            violations.push(format!("Keccak call {index}"));
        }
    }
    violations
}
