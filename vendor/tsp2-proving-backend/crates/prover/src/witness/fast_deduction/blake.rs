use std::array::from_fn;
use std::simd::u32x16;
use std::sync::Arc;

use stwo::prover::backend::simd::m31::{N_LANES, PackedM31};
use stwo_cairo_adapter::memory::Memory;
use stwo_cairo_common::prover_types::simd::PackedUInt32;
pub use stwo_cairo_common::witness::blake::{
    G_STATE_INDICES, PackedBlakeG, PackedBlakeRoundSigma, PackedTripleXor32,
};

pub struct BlakeRound {
    memory: Arc<Memory>,
}

impl BlakeRound {
    pub fn new(memory: Arc<Memory>) -> Self {
        Self { memory }
    }
    pub fn deduce_output(
        &self,
        chain: PackedM31,
        round: PackedM31,
        (state, message_pointer): ([PackedUInt32; 16], PackedM31),
    ) -> (PackedM31, PackedM31, ([PackedUInt32; 16], PackedM31)) {
        let (chain, round, (state, message_pointer)) = self.blake_round(
            chain.into_simd(),
            round.into_simd(),
            (state.map(|x| x.simd), message_pointer.into_simd()),
        );

        unsafe {
            (
                PackedM31::from_simd_unchecked(chain),
                PackedM31::from_simd_unchecked(round),
                (
                    state.map(|simd| PackedUInt32 { simd }),
                    PackedM31::from_simd_unchecked(message_pointer),
                ),
            )
        }
    }
    fn blake_round(
        &self,
        chain: u32x16,
        round: u32x16,
        (state, message_pointer): ([u32x16; 16], u32x16),
    ) -> (u32x16, u32x16, ([u32x16; 16], u32x16)) {
        let sigma = PackedBlakeRoundSigma::packed_sigma(round);

        let message: [_; N_LANES] = from_fn(|i| {
            u32x16::from(from_fn(|j| {
                self.memory.get(message_pointer[j] + sigma[i][j]).as_small() as u32
            }))
        });

        let mut state = state;
        for (row_index, &[i0, i1, i2, i3]) in G_STATE_INDICES.iter().enumerate() {
            [state[i0], state[i1], state[i2], state[i3]] = PackedBlakeG::blake_g([
                state[i0],
                state[i1],
                state[i2],
                state[i3],
                message[row_index * 2],
                message[row_index * 2 + 1],
            ]);
        }

        (chain, round + u32x16::splat(1), (state, message_pointer))
    }
}

#[cfg(test)]
mod tests {
    use stwo::core::fields::m31::M31;
    use stwo_cairo_adapter::memory::{MemoryBuilder, MemoryConfig, MemoryEntry};

    use super::*;

    #[test]
    fn test_blake_round() {
        let state0 = [
            1589929985, 669959787, 3341104026, 828450965, 1955226293, 542713244, 3587648250,
            2032424797, 3147641385, 3967920621, 2006879305, 2745232376, 2456599919, 130066657,
            1468412498, 325435090,
        ];
        let state1 = [
            2981648577, 2100013035, 663841651, 2464560971, 3804981465, 2521887078, 1263129662,
            3279679818, 1291748021, 2308065230, 3957504572, 113619231, 622788508, 1137821987,
            2149537027, 2989138246,
        ];
        let state: [PackedUInt32; 16] = from_fn(|i| {
            PackedUInt32::from_simd(u32x16::from_slice(&[state0[i], state1[i]].repeat(8)))
        });

        let message_pointer = unsafe {
            PackedM31::from_simd_unchecked(u32x16::from_slice(&[7687346, 8876].repeat(8)))
        };

        let message0 = [
            1190313840, 586871615, 3326317950, 2157490798, 2171729911, 4006315130, 3006051123,
            3934250148, 745259603, 1963379556, 3874654107, 2051567115, 2102274589, 1991875188,
            1621381226, 1307057221,
        ];
        let message1 = [
            1883221824, 4159262814, 3806732234, 552650188, 2549022015, 3000021069, 2298537828,
            915357142, 1657285681, 1835346724, 4150146227, 3993296861, 2937251920, 1002511359,
            2142515262, 4138014718,
        ];

        let rounds =
            unsafe { PackedM31::from_simd_unchecked(u32x16::from_slice(&[5, 9].repeat(8))) };
        let chains =
            unsafe { PackedM31::from_simd_unchecked(u32x16::from_slice(&[0, 100].repeat(8))) };

        // Create Memory
        let memory_entries: Vec<MemoryEntry> = (0..=15)
            .flat_map(|i| {
                [
                    MemoryEntry {
                        address: (message_pointer.to_array()[0].0 + i) as u64,
                        value: [message0[i as usize], 0, 0, 0, 0, 0, 0, 0],
                    },
                    MemoryEntry {
                        address: (message_pointer.to_array()[1].0 + i) as u64,
                        value: [message1[i as usize], 0, 0, 0, 0, 0, 0, 0],
                    },
                ]
            })
            .collect();
        let (memory, ..) =
            MemoryBuilder::from_iter(MemoryConfig::default(), memory_entries.iter().cloned())
                .build();

        // Expected output
        let exp0 = [
            1367297060_u32,
            2926508617,
            107924025,
            162546146,
            2936957071,
            4075222909,
            2433518464,
            3059149654,
            2047295278,
            3825369540,
            4231837284,
            4024902448,
            1952998180,
            1326427959,
            3193012524,
            1657286418,
        ];
        let exp1 = [
            538881188, 2460695046, 2867837425, 2135058897, 890208416, 953468451, 1371496227,
            2159536600, 3054417061, 1384474009, 3996057645, 3268429468, 2110965500, 3522211544,
            4011799291, 2106633509,
        ];
        let expected: [PackedUInt32; 16] =
            from_fn(|i| PackedUInt32::from_simd(u32x16::from_slice(&[exp0[i], exp1[i]].repeat(8))));

        let blake_round = BlakeRound { memory: Arc::new(memory) };
        let actual = blake_round.deduce_output(chains, rounds, (state, message_pointer));

        let (actual_chain, actual_round, (actual_state, actual_message_pointer)) = actual;
        assert_eq!(actual_chain.to_array(), chains.to_array());
        assert_eq!(actual_round.to_array(), rounds.to_array().map(|round| M31::from(round.0 + 1)));
        assert_eq!(actual_state, expected);
        assert_eq!(actual_message_pointer.to_array(), message_pointer.to_array());
    }
}
