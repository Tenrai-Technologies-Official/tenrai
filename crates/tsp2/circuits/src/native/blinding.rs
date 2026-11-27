/// The blinding rows of one component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ComponentBlinding {
    /// Rows with uniform cells and no lookups; they hide the base columns.
    pub(crate) base_rows: usize,
    /// Each pair adds and removes the same random fractions; they hide the interaction columns.
    pub(crate) pairs: usize,
    /// The last pairs, whose removed rows look up a claim address, so that the component's
    /// claimed sum carries their randomness.
    pub(crate) claims: usize,
    /// How many reserved addresses the other pairs share, with the two rows of a pair next to each
    /// other, so that the rank conditions of docs/tsp2/zk-protocol-spec.md hold for every query set. Zero
    /// keeps the production layout: one address per pair and pairs that span an interval of rows.
    pub(crate) address_groups: usize,
}

impl ComponentBlinding {
    pub(crate) const fn rows(self) -> usize {
        self.base_rows + 2 * self.pairs
    }

    /// First logical rows of the base-blinding block and of the added and removed fractions, at
    /// the end of a trace of `log_size`.
    pub(crate) const fn rows_at_end(self, log_size: u32) -> (usize, usize, usize) {
        let base = (1 << log_size) - self.rows();
        (
            base,
            base + self.base_rows,
            base + self.base_rows + self.pairs,
        )
    }

    /// The logical rows of the added and the removed fraction of a pair, at the end of a trace.
    pub(crate) const fn pair_rows(self, log_size: u32, pair: usize) -> (usize, usize) {
        let first = (1 << log_size) - 2 * self.pairs;
        if self.address_groups == 0 {
            (first + pair, first + self.pairs + pair)
        } else {
            (first + 2 * pair, first + 2 * pair + 1)
        }
    }

    /// The place of a pair in its reserved address range.
    pub(crate) const fn pair_address(self, pair: usize) -> usize {
        if self.address_groups == 0 || pair + self.claims >= self.pairs {
            pair
        } else {
            pair % self.address_groups
        }
    }

    /// The address the removed row of a converted pair looks up, above `claim`.
    pub(crate) const fn claim_offset(self, converted: usize) -> usize {
        if self.address_groups == 0 {
            converted
        } else {
            0
        }
    }
}

/// The blinding rows of every component. docs/tsp2/zk-protocol-spec.md derives them from what a proof opens:
/// each offset of a column reveals `4 * oods_points + queries` M31 functionals, and each LogUp
/// instance has its own interaction columns over the same random cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Blinding {
    pub(crate) gate: ComponentBlinding,
    pub(crate) range: ComponentBlinding,
    pub(crate) xor: ComponentBlinding,
    /// The first xor pairs carry their randomness in the last batch instead of the first, so that
    /// the running sum is masked independently of the first batch column.
    pub(crate) xor_running_pairs: usize,
    pub(crate) table: ComponentBlinding,
    pub(crate) sha: ComponentBlinding,
    pub(crate) keccak: ComponentBlinding,
    pub(crate) sink: ComponentBlinding,
}

const fn sizes(base_rows: usize, pairs: usize, claims: usize) -> ComponentBlinding {
    ComponentBlinding {
        base_rows,
        pairs,
        claims,
        address_groups: 0,
    }
}

const fn grouped(
    base_rows: usize,
    pairs: usize,
    claims: usize,
    address_groups: usize,
) -> ComponentBlinding {
    ComponentBlinding {
        base_rows,
        pairs,
        claims,
        address_groups,
    }
}

impl Blinding {
    /// 51 queries and one out-of-domain point: 55 functionals per offset.
    pub(crate) const PRODUCTION: Self = Self {
        gate: sizes(128, 256, 2),
        range: sizes(128, 512, 4),
        xor: sizes(128, 128, 1),
        xor_running_pairs: 0,
        table: sizes(0, 512, 4),
        sha: sizes(360, 128, 1),
        keccak: sizes(640, 128, 1),
        sink: sizes(128, 128, 0),
    };

    /// 151 queries, two out-of-domain points and two LogUp instances: 159 functionals per offset.
    /// The address groups turn each LogUp column into independent blocks, as many as the column's
    /// M31, CM31 or QM31 cells need to span both instances: 8, 4 or 2.
    pub(crate) const Q1: Self = Self {
        gate: grouped(160, 1_280, 4, 4),
        range: grouped(160, 2_560, 8, 8),
        xor: grouped(160, 1_282, 2, 2),
        xor_running_pairs: 638,
        table: grouped(0, 2_897, 8, 9),
        sha: grouped(960, 643, 1, 2),
        keccak: grouped(1_760, 643, 1, 2),
        sink: grouped(160, 640, 0, 2),
    };

    /// Refuses sizes that leave some opening of a hardened profile unmasked, with `per_offset`
    /// functionals per offset of a column and one running sum per instance.
    pub(crate) fn check_covers(&self, per_offset: usize, instances: usize) -> Result<(), String> {
        const COORDINATES: usize = 4;
        const SHA_OFFSETS: usize = 6;
        const KECCAK_OFFSETS: usize = 11;
        // Rows per block that Lemma 1 asks for: the functionals of a running sum at two offsets
        // plus one, and those of a column read at one offset on differences of rows.
        let running_rows = 2 * per_offset + 1;
        let difference_rows = 2 * per_offset + 3;
        let kept = |sizes: ComponentBlinding| sizes.pairs.saturating_sub(sizes.claims);
        let per_block =
            |pairs: usize, sizes: ComponentBlinding| pairs / sizes.address_groups.max(1);
        let xor_first_batch = kept(self.xor).saturating_sub(self.xor_running_pairs);
        let groups = |sizes: ComponentBlinding, cells: usize| {
            sizes.address_groups == instances * COORDINATES / cells
        };
        let covered = [
            ("gate groups", groups(self.gate, 2)),
            ("range groups", groups(self.range, 1)),
            ("xor groups", groups(self.xor, 4)),
            (
                "table groups",
                self.table.address_groups == instances * COORDINATES + 1,
            ),
            ("SHA-512 groups", groups(self.sha, 4)),
            ("Keccak groups", groups(self.keccak, 4)),
            ("sink groups", groups(self.sink, 4)),
            ("gate rows", self.gate.base_rows >= per_offset),
            ("range rows", self.range.base_rows >= per_offset),
            ("xor rows", self.xor.base_rows >= per_offset),
            ("sink rows", self.sink.base_rows >= per_offset),
            (
                "SHA-512 rows",
                self.sha.base_rows >= SHA_OFFSETS * per_offset,
            ),
            (
                "Keccak rows",
                self.keccak.base_rows >= KECCAK_OFFSETS * per_offset,
            ),
            (
                "gate pairs",
                per_block(kept(self.gate), self.gate) >= running_rows,
            ),
            (
                "range pairs",
                per_block(kept(self.range), self.range) >= running_rows,
            ),
            (
                "xor running pairs",
                per_block(self.xor_running_pairs, self.xor) >= running_rows,
            ),
            (
                "xor batch pairs",
                per_block(xor_first_batch, self.xor) >= difference_rows,
            ),
            (
                "table pairs",
                per_block(kept(self.table), self.table) >= difference_rows,
            ),
            (
                "SHA-512 pairs",
                per_block(kept(self.sha), self.sha) >= difference_rows,
            ),
            (
                "Keccak pairs",
                per_block(kept(self.keccak), self.keccak) >= difference_rows,
            ),
            (
                "sink pairs",
                per_block(self.sink.pairs, self.sink) >= running_rows,
            ),
            (
                "gate claims",
                2 * self.gate.claims >= COORDINATES * instances,
            ),
            ("range claims", self.range.claims >= COORDINATES * instances),
            ("xor claims", self.xor.claims >= instances),
            ("table claims", self.table.claims >= COORDINATES * instances),
            ("SHA-512 claims", self.sha.claims >= 1),
            ("Keccak claims", self.keccak.claims >= 1),
        ];
        match covered.into_iter().find(|(_, covered)| !covered) {
            Some((name, _)) => Err(format!(
                "the {name} of this profile do not hide what its proofs open"
            )),
            None => Ok(()),
        }
    }

    /// The words that bind these sizes into a hardened transcript.
    pub(crate) fn words(&self) -> Vec<u32> {
        let components = [
            self.gate,
            self.range,
            self.xor,
            self.table,
            self.sha,
            self.keccak,
            self.sink,
        ];
        let sizes = components
            .iter()
            .flat_map(|c| [c.base_rows, c.pairs, c.claims, c.address_groups]);
        sizes
            .chain([self.xor_running_pairs])
            .map(|size| size as u32)
            .collect()
    }
}
