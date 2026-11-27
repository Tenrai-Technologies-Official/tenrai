use std::marker::PhantomData;

use hashbrown::HashMap;
use num_traits::Zero;

use super::FriDecommitResult;
use crate::core::channel::{Channel, MerkleChannel};
use crate::core::circle::Coset;
use crate::core::fft::ibutterfly;
use crate::core::fields::batch_inverse;
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::SecureField;
use crate::core::fri::{
    ExtendedFriLayerProof, ExtendedFriProof, FriConfig, FriLayerProof, FriLayerProofAux, FriProof,
    FriProofAux,
};
use crate::core::poly::circle::{CircleDomain, MAX_CIRCLE_DOMAIN_LOG_SIZE};
use crate::core::poly::line::{LineDomain, LinePoly};
use crate::core::queries::{Queries, draw_queries};
use crate::core::utils::bit_reverse_index;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use crate::core::vcs_lifted::verifier::ExtendedMerkleDecommitmentLifted;
use crate::prover::CommitmentTreeStorageError;
use crate::prover::backend::CpuBackend;
use crate::prover::backend::simd::domain::CircleDomainBitRevIterator;
use crate::prover::backend::simd::m31::{LOG_N_LANES, N_LANES, PackedBaseField};
use crate::prover::backend::simd::qm31::PackedSecureField;
use crate::prover::line::LineEvaluation;

pub const MAX_PAGED_FRI_PAGE_ROWS: usize = 1 << 14;

/// Authenticated transaction-private secure values in committed bit-reversed order.
pub trait PagedSecureSource: Send {
    fn log_size(&self) -> u32;
    fn read_qm31_page(
        &mut self,
        start: usize,
        values: &mut [SecureField],
    ) -> Result<(), CommitmentTreeStorageError>;
}

impl<S: PagedSecureSource + ?Sized> PagedSecureSource for Box<S> {
    fn log_size(&self) -> u32 {
        (**self).log_size()
    }

    fn read_qm31_page(
        &mut self,
        start: usize,
        values: &mut [SecureField],
    ) -> Result<(), CommitmentTreeStorageError> {
        (**self).read_qm31_page(start, values)
    }
}

pub struct PagedSecureEvaluation<S: PagedSecureSource> {
    pub domain: CircleDomain,
    pub source: S,
}

impl<S: PagedSecureSource> PagedSecureEvaluation<S> {
    pub fn new(domain: CircleDomain, source: S) -> Result<Self, CommitmentTreeStorageError> {
        if domain.log_size() > MAX_CIRCLE_DOMAIN_LOG_SIZE
            || !domain.is_canonic()
            || domain.log_size() != source.log_size()
        {
            return Err(error("paged FRI needs a matching canonical circle domain"));
        }
        Ok(Self { domain, source })
    }
}

/// The unchanged lifted Merkle commitment with external values and authentication paths.
pub trait PagedFriMerkleTree<H: MerkleHasherLifted> {
    fn root(&self) -> H::Hash;
    fn decommit(
        &self,
        source: &mut dyn PagedSecureSource,
        positions: &[usize],
    ) -> Result<ExtendedMerkleDecommitmentLifted<H>, CommitmentTreeStorageError>;
}

/// Adapts existing private page stores and the existing lifted Merkle construction.
/// Every returned source must retain its exact context/layout integrity checks.
pub trait PagedFriStorage<H: MerkleHasherLifted> {
    type Source: PagedSecureSource;
    type Merkle: PagedFriMerkleTree<H>;

    /// Upper bound including secure values, metadata and retained Merkle checkpoints.
    fn layer_storage_bound(&self, log_size: u32) -> Result<u64, CommitmentTreeStorageError>;

    /// The initial quotient values can be replayed directly from the PCS.
    fn initial_layer_storage_bound(
        &self,
        log_size: u32,
    ) -> Result<u64, CommitmentTreeStorageError> {
        self.layer_storage_bound(log_size)
    }

    fn write_layer(
        &mut self,
        log_size: u32,
        page_rows: usize,
        fill: &mut dyn FnMut(usize, &mut [SecureField]) -> Result<(), CommitmentTreeStorageError>,
    ) -> Result<Self::Source, CommitmentTreeStorageError>;

    fn commit_layer(
        &mut self,
        source: &mut Self::Source,
    ) -> Result<Self::Merkle, CommitmentTreeStorageError>;
}

#[derive(Clone, Copy, Debug)]
pub struct PagedFriBudget {
    pub page_rows: usize,
    pub maximum_working_bytes: usize,
    pub maximum_storage_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct PagedFriResourcePlan {
    pub working_bytes: usize,
    pub storage_bytes: u64,
}

pub fn paged_fri_resource_plan<H: MerkleHasherLifted, Store: PagedFriStorage<H>>(
    log_size: u32,
    config: FriConfig,
    storage: &Store,
    budget: PagedFriBudget,
) -> Result<PagedFriResourcePlan, CommitmentTreeStorageError> {
    if config.fold_step != 1 {
        return Err(error("paged FRI currently requires the existing single-step fold profile"));
    }
    if !(1..=16).contains(&config.log_blowup_factor)
        || config.log_last_layer_degree_bound > 10
        || config.n_queries == 0
        || !(1..=MAX_CIRCLE_DOMAIN_LOG_SIZE).contains(&log_size)
        || budget.page_rows < 2
        || !budget.page_rows.is_power_of_two()
        || budget.page_rows > MAX_PAGED_FRI_PAGE_ROWS
    {
        return Err(error("invalid paged FRI configuration or page budget"));
    }
    let last_log = config
        .log_last_layer_degree_bound
        .checked_add(config.log_blowup_factor)
        .ok_or_else(|| error("paged FRI last layer size overflows"))?;
    if log_size <= last_log {
        return Err(error("paged FRI input does not cover the mandatory circle fold"));
    }
    let mut storage_bytes = 0u64;
    let mut layer_depths = 0usize;
    for log in last_log..=log_size {
        storage_bytes = storage_bytes
            .checked_add(if log == log_size {
                storage.initial_layer_storage_bound(log)?
            } else {
                storage.layer_storage_bound(log)?
            })
            .ok_or_else(|| error("paged FRI storage estimate overflows"))?;
        if log > last_log {
            layer_depths = layer_depths
                .checked_add(log as usize)
                .ok_or_else(|| error("paged FRI proof size estimate overflows"))?;
        }
    }
    // Two input pages plus the destination page; the final interpolation has
    // only the admitted small last layer. Query maps include all retained paths.
    let page_bytes = budget
        .page_rows
        .checked_mul(3 * std::mem::size_of::<SecureField>() + 3 * std::mem::size_of::<BaseField>());
    let final_bytes = (1usize << last_log).checked_mul(8 * std::mem::size_of::<SecureField>());
    let query_bytes = config.n_queries.checked_mul(layer_depths).and_then(|n| n.checked_mul(1024));
    let working_bytes = page_bytes
        .and_then(|n| n.checked_add(final_bytes?))
        .and_then(|n| n.checked_add(query_bytes?))
        .and_then(|n| n.checked_add(1024 * 1024))
        .ok_or_else(|| error("paged FRI working estimate overflows"))?;
    if working_bytes > budget.maximum_working_bytes || storage_bytes > budget.maximum_storage_bytes
    {
        return Err(error("paged FRI exceeds its explicit RAM or SSD budget"));
    }
    Ok(PagedFriResourcePlan { working_bytes, storage_bytes })
}

struct PagedLayer<S, T> {
    source: S,
    merkle: T,
}

/// Existing FRI transcript and proof grammar, with only its small final layer resident.
pub struct PagedFriProver<MC: MerkleChannel, S: PagedSecureSource, T: PagedFriMerkleTree<MC::H>> {
    config: FriConfig,
    first_layer: PagedLayer<S, T>,
    inner_layers: Vec<PagedLayer<S, T>>,
    last_layer_poly: LinePoly,
    channel: PhantomData<MC>,
}

impl<MC, S, T> PagedFriProver<MC, S, T>
where
    MC: MerkleChannel,
    S: PagedSecureSource,
    T: PagedFriMerkleTree<MC::H>,
{
    pub fn commit<Store: PagedFriStorage<MC::H, Source = S, Merkle = T>>(
        channel: &mut MC::C,
        config: FriConfig,
        column: PagedSecureEvaluation<S>,
        storage: &mut Store,
        budget: PagedFriBudget,
    ) -> Result<Self, CommitmentTreeStorageError> {
        paged_fri_resource_plan::<MC::H, Store>(column.domain.log_size(), config, storage, budget)?;
        if !column.domain.is_canonic() || column.source.log_size() != column.domain.log_size() {
            return Err(error("paged FRI source differs from its circle domain"));
        }
        let mut first_source = column.source;
        let merkle = storage.commit_layer(&mut first_source)?;
        MC::mix_hash(channel, merkle.root());
        let alpha = channel.draw_secure_felt();
        let mut first_layer = PagedLayer { source: first_source, merkle };
        let mut evaluation = fold_layer::<MC::H, Store>(
            &mut first_layer.source,
            FoldDomain::Circle(column.domain),
            alpha,
            storage,
            budget.page_rows,
        )?;
        let mut domain = LineDomain::new(Coset::half_odds(column.domain.log_size() - 1));
        let last_log = config.log_last_layer_degree_bound + config.log_blowup_factor;
        let mut inner_layers = Vec::with_capacity((domain.log_size() - last_log) as usize);
        while domain.log_size() > last_log {
            let merkle = storage.commit_layer(&mut evaluation)?;
            MC::mix_hash(channel, merkle.root());
            let alpha = channel.draw_secure_felt();
            let mut layer = PagedLayer { source: evaluation, merkle };
            evaluation = fold_layer::<MC::H, Store>(
                &mut layer.source,
                FoldDomain::Line(domain),
                alpha,
                storage,
                budget.page_rows,
            )?;
            inner_layers.push(layer);
            domain = domain.double();
        }
        if evaluation.log_size() != last_log {
            return Err(error("paged FRI final source has the wrong domain"));
        }
        let mut values = vec![SecureField::zero(); 1usize << last_log];
        for (page, values) in values.chunks_mut(budget.page_rows).enumerate() {
            evaluation.read_qm31_page(page * budget.page_rows, values)?;
        }
        let mut coefficients =
            LineEvaluation::<CpuBackend>::new(domain, values.into_iter().collect())
                .interpolate()
                .into_ordered_coefficients();
        let zeros = coefficients.split_off(1usize << config.log_last_layer_degree_bound);
        if zeros.iter().any(|value| !value.is_zero()) {
            return Err(error("paged FRI final polynomial exceeds its degree bound"));
        }
        let last_layer_poly = LinePoly::from_ordered_coefficients(coefficients);
        channel.mix_felts(&last_layer_poly);
        Ok(Self { config, first_layer, inner_layers, last_layer_poly, channel: PhantomData })
    }

    pub fn decommit(
        self,
        channel: &mut MC::C,
    ) -> Result<FriDecommitResult<MC::H>, CommitmentTreeStorageError> {
        let log_size = self.first_layer.source.log_size();
        let unsorted_query_locations = draw_queries(channel, log_size, self.config.n_queries);
        let queries = Queries::new(&unsorted_query_locations, log_size);
        let fri_proof = self.decommit_on_queries(&queries)?;
        Ok(FriDecommitResult {
            fri_proof,
            query_positions: queries.positions,
            unsorted_query_locations,
        })
    }

    pub fn decommit_on_queries(
        self,
        queries: &Queries,
    ) -> Result<ExtendedFriProof<MC::H>, CommitmentTreeStorageError> {
        if queries.log_domain_size != self.first_layer.source.log_size()
            || queries.positions.is_empty()
            || queries.positions.len() > self.config.n_queries
            || queries.positions.windows(2).any(|pair| pair[0] >= pair[1])
            || queries
                .positions
                .iter()
                .any(|&position| position >= 1usize << queries.log_domain_size)
        {
            return Err(error("paged FRI queries do not match the committed domain"));
        }
        let first = decommit_layer::<MC::H, _, _>(self.first_layer, queries)?;
        let mut folded_queries = queries.fold(1);
        let mut inner_proofs = Vec::with_capacity(self.inner_layers.len());
        let mut inner_aux = Vec::with_capacity(self.inner_layers.len());
        for layer in self.inner_layers {
            let proof = decommit_layer::<MC::H, _, _>(layer, &folded_queries)?;
            inner_proofs.push(proof.proof);
            inner_aux.push(proof.aux);
            folded_queries = folded_queries.fold(1);
        }
        Ok(ExtendedFriProof {
            proof: FriProof {
                first_layer: first.proof,
                inner_layers: inner_proofs,
                last_layer_poly: self.last_layer_poly,
            },
            aux: FriProofAux { first_layer: first.aux, inner_layers: inner_aux },
        })
    }
}

#[derive(Clone, Copy)]
enum FoldDomain {
    Circle(CircleDomain),
    Line(LineDomain),
}

fn fold_layer<H: MerkleHasherLifted, Store: PagedFriStorage<H>>(
    source: &mut Store::Source,
    domain: FoldDomain,
    alpha: SecureField,
    storage: &mut Store,
    page_rows: usize,
) -> Result<Store::Source, CommitmentTreeStorageError> {
    let log_size = source.log_size();
    let output_log =
        log_size.checked_sub(1).ok_or_else(|| error("paged FRI cannot fold a singleton"))?;
    let mut next_row = 0usize;
    let result = storage.write_layer(output_log, page_rows, &mut |start, output| {
        if start != next_row
            || output.is_empty()
            || output.len() > page_rows
            || start.checked_add(output.len()).is_none_or(|end| end > 1usize << output_log)
        {
            return Err(error("paged FRI writer requested a noncanonical output page"));
        }
        let mut input = vec![SecureField::zero(); output.len() * 2];
        source.read_qm31_page(start * 2, &mut input[..output.len()])?;
        source.read_qm31_page(start * 2 + output.len(), &mut input[output.len()..])?;
        fold_page(domain, start, alpha, &input, output)?;
        next_row += output.len();
        Ok(())
    })?;
    if next_row != 1usize << output_log || result.log_size() != output_log {
        return Err(error("paged FRI writer did not cover the complete folded domain"));
    }
    Ok(result)
}

fn fold_twiddles(
    domain: FoldDomain,
    start: usize,
    length: usize,
) -> Result<Vec<BaseField>, CommitmentTreeStorageError> {
    let (iterator_domain, stride) = match domain {
        FoldDomain::Circle(domain) => (domain, 2usize),
        // Even bit-reversed positions in this doubled circle domain are the
        // original line coset; the fold uses every second line position.
        FoldDomain::Line(domain) => (CircleDomain::new(domain.coset()), 4usize),
    };
    let begin = start.checked_mul(stride).ok_or_else(|| error("FRI twiddle offset overflows"))?;
    let end = start
        .checked_add(length)
        .and_then(|end| end.checked_mul(stride))
        .ok_or_else(|| error("FRI twiddle range overflows"))?;
    if length > MAX_PAGED_FRI_PAGE_ROWS || end > iterator_domain.size() {
        return Err(error("FRI twiddle page exceeds its domain"));
    }
    if iterator_domain.log_size() < LOG_N_LANES {
        return Ok((start..start + length)
            .map(|index| match domain {
                FoldDomain::Circle(domain) => {
                    domain.at(bit_reverse_index(index * 2, domain.log_size())).y
                }
                FoldDomain::Line(domain) => {
                    domain.at(bit_reverse_index(index * 2, domain.log_size()))
                }
            })
            .collect());
    }
    let mut values = Vec::with_capacity(length);
    let first_packed = begin / N_LANES;
    let packed_count = end.div_ceil(N_LANES) - first_packed;
    for (packed_index, point) in CircleDomainBitRevIterator::new(iterator_domain)
        .start_at(first_packed)
        .take(packed_count)
        .enumerate()
    {
        let row_start = (first_packed + packed_index) * N_LANES;
        let coordinates = match domain {
            FoldDomain::Circle(_) => point.y.to_array(),
            FoldDomain::Line(_) => point.x.to_array(),
        };
        let first_lane = begin.saturating_sub(row_start);
        for lane in (first_lane..N_LANES).step_by(stride) {
            if row_start + lane < end {
                values.push(coordinates[lane]);
            }
        }
    }
    if values.len() != length {
        return Err(error("FRI twiddle iterator did not cover the requested page"));
    }
    Ok(values)
}

fn fold_page(
    domain: FoldDomain,
    start: usize,
    alpha: SecureField,
    input: &[SecureField],
    output: &mut [SecureField],
) -> Result<(), CommitmentTreeStorageError> {
    if input.len() != output.len() * 2 {
        return Err(error("FRI fold page input has the wrong length"));
    }
    let twiddles = fold_twiddles(domain, start, output.len())?;
    if twiddles.iter().any(Zero::is_zero) {
        return Err(error("paged FRI fold encountered a zero twiddle"));
    }
    let inverse_twiddles = batch_inverse(&twiddles);
    let packed_end = output.len() / N_LANES * N_LANES;
    let packed_alpha = PackedSecureField::broadcast(alpha);
    for offset in (0..packed_end).step_by(N_LANES) {
        let f0 =
            PackedSecureField::from_array(std::array::from_fn(|lane| input[(offset + lane) * 2]));
        let f1 = PackedSecureField::from_array(std::array::from_fn(|lane| {
            input[(offset + lane) * 2 + 1]
        }));
        let inverse = PackedBaseField::from_array(std::array::from_fn(|lane| {
            inverse_twiddles[offset + lane]
        }));
        let even = f0 + f1;
        let odd = (f0 - f1) * inverse;
        let result = match domain {
            FoldDomain::Circle(_) => packed_alpha * odd + even,
            FoldDomain::Line(_) => even + packed_alpha * odd,
        };
        output[offset..offset + N_LANES].copy_from_slice(&result.to_array());
    }
    for index in packed_end..output.len() {
        let (mut even, mut odd) = (input[index * 2], input[index * 2 + 1]);
        ibutterfly(&mut even, &mut odd, inverse_twiddles[index]);
        output[index] = match domain {
            FoldDomain::Circle(_) => alpha * odd + even,
            FoldDomain::Line(_) => even + alpha * odd,
        };
    }
    Ok(())
}

fn decommit_layer<H: MerkleHasherLifted, S: PagedSecureSource, T: PagedFriMerkleTree<H>>(
    mut layer: PagedLayer<S, T>,
    queries: &Queries,
) -> Result<ExtendedFriLayerProof<H>, CommitmentTreeStorageError> {
    if layer.source.log_size() != queries.log_domain_size {
        return Err(error("paged FRI opening source has the wrong domain"));
    }
    let mut positions = Vec::with_capacity(queries.positions.len() * 2);
    let mut fri_witness = Vec::new();
    let mut value_map = HashMap::new();
    for subset in queries.positions.chunk_by(|a, b| a >> 1 == b >> 1) {
        let start = (subset[0] >> 1) << 1;
        let mut values = [SecureField::zero(); 2];
        layer.source.read_qm31_page(start, &mut values)?;
        let mut known = subset.iter().peekable();
        for (offset, value) in values.into_iter().enumerate() {
            let position = start + offset;
            positions.push(position);
            value_map.insert(position, value);
            if known.next_if_eq(&&position).is_none() {
                fri_witness.push(value);
            }
        }
    }
    let commitment = layer.merkle.root();
    let decommitment = layer.merkle.decommit(&mut layer.source, &positions)?;
    Ok(ExtendedFriLayerProof {
        proof: FriLayerProof { fri_witness, decommitment: decommitment.decommitment, commitment },
        aux: FriLayerProofAux { all_values: vec![value_map], decommitment: decommitment.aux },
    })
}

fn error(message: &'static str) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::fields::m31::BaseField;
    use crate::core::fri::{CirclePolyDegreeBound, FriVerifier};
    use crate::core::poly::circle::CanonicCoset;
    use crate::core::test_utils::test_channel;
    use crate::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
    use crate::prover::backend::Column;
    use crate::prover::backend::cpu::CpuCirclePoly;
    use crate::prover::fri::FriProver;
    use crate::prover::poly::BitReversedOrder;
    use crate::prover::poly::circle::{PolyOps, SecureEvaluation};
    use crate::prover::vcs_lifted::prover::MerkleProverLifted;

    struct MemorySource {
        values: Vec<SecureField>,
        maximum_page_rows: usize,
        fail: bool,
    }

    impl PagedSecureSource for MemorySource {
        fn log_size(&self) -> u32 {
            self.values.len().ilog2()
        }
        fn read_qm31_page(
            &mut self,
            start: usize,
            values: &mut [SecureField],
        ) -> Result<(), CommitmentTreeStorageError> {
            if self.fail {
                return Err(error("injected FRI source failure"));
            }
            assert!(values.len() <= self.maximum_page_rows);
            let source = self
                .values
                .get(start..start + values.len())
                .ok_or_else(|| error("test FRI source outside domain"))?;
            values.copy_from_slice(source);
            Ok(())
        }
    }

    struct MemoryMerkle(MerkleProverLifted<CpuBackend, Blake2sMerkleHasher>);
    impl PagedFriMerkleTree<Blake2sMerkleHasher> for MemoryMerkle {
        fn root(&self) -> <Blake2sMerkleHasher as crate::core::vcs_lifted::hasher::Hasher>::Hash {
            self.0.root()
        }
        fn decommit(
            &self,
            _source: &mut dyn PagedSecureSource,
            positions: &[usize],
        ) -> Result<ExtendedMerkleDecommitmentLifted<Blake2sMerkleHasher>, CommitmentTreeStorageError>
        {
            Ok(self.0.decommit(positions, vec![]).1)
        }
    }

    // Small resident Merkle reference only. Production callers supply the
    // existing checkpointed tree and transaction-private page store adapter.
    struct MemoryStorage {
        page_rows: usize,
        writes: usize,
        commits: usize,
    }
    impl PagedFriStorage<Blake2sMerkleHasher> for MemoryStorage {
        type Source = MemorySource;
        type Merkle = MemoryMerkle;
        fn layer_storage_bound(&self, log_size: u32) -> Result<u64, CommitmentTreeStorageError> {
            Ok((1u64 << log_size) * 16 + ((1u64 << (log_size + 1)) - 1) * 32)
        }
        fn write_layer(
            &mut self,
            log_size: u32,
            page_rows: usize,
            fill: &mut dyn FnMut(
                usize,
                &mut [SecureField],
            ) -> Result<(), CommitmentTreeStorageError>,
        ) -> Result<MemorySource, CommitmentTreeStorageError> {
            assert_eq!(page_rows, self.page_rows);
            self.writes += 1;
            let mut values = vec![SecureField::zero(); 1usize << log_size];
            for (page, values) in values.chunks_mut(page_rows).enumerate() {
                fill(page * page_rows, values)?;
            }
            Ok(MemorySource { values, maximum_page_rows: page_rows, fail: false })
        }
        fn commit_layer(
            &mut self,
            source: &mut MemorySource,
        ) -> Result<MemoryMerkle, CommitmentTreeStorageError> {
            self.commits += 1;
            let mut coordinates: [Vec<BaseField>; 4] = std::array::from_fn(|_| Vec::new());
            let mut page = vec![SecureField::zero(); self.page_rows.min(source.values.len())];
            for start in (0..source.values.len()).step_by(self.page_rows) {
                source.read_qm31_page(start, &mut page)?;
                for value in &page {
                    for (coordinate, value) in coordinates.iter_mut().zip(value.to_m31_array()) {
                        coordinate.push(value);
                    }
                }
            }
            Ok(MemoryMerkle(MerkleProverLifted::commit(
                coordinates.iter().collect(),
                source.log_size(),
                0,
            )))
        }
    }

    fn evaluation(degree: u32, blowup: u32) -> SecureEvaluation<CpuBackend, BitReversedOrder> {
        let domain = CanonicCoset::new(degree + blowup).circle_domain();
        let coordinates = (0..4u32)
            .map(|coordinate| {
                CpuCirclePoly::new(
                    (0..1u32 << degree)
                        .map(|index| BaseField::from(index * index + coordinate * 17 + 1))
                        .collect(),
                )
                .evaluate(domain)
            })
            .collect::<Vec<_>>();
        let values = (0..domain.size())
            .map(|row| {
                SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    coordinates[coordinate].values.at(row)
                }))
            })
            .collect();
        SecureEvaluation::new(domain, values)
    }

    fn budget(page_rows: usize) -> PagedFriBudget {
        PagedFriBudget {
            page_rows,
            maximum_working_bytes: 16 * 1024 * 1024,
            maximum_storage_bytes: 16 * 1024 * 1024,
        }
    }

    fn assert_layer_parity(
        actual: &ExtendedFriProof<Blake2sMerkleHasher>,
        expected: &ExtendedFriProof<Blake2sMerkleHasher>,
    ) {
        assert_eq!(actual.proof.last_layer_poly, expected.proof.last_layer_poly);
        let actual_layers =
            std::iter::once(&actual.proof.first_layer).chain(&actual.proof.inner_layers);
        let expected_layers =
            std::iter::once(&expected.proof.first_layer).chain(&expected.proof.inner_layers);
        assert_eq!(actual.proof.inner_layers.len(), expected.proof.inner_layers.len());
        for (actual, expected) in actual_layers.zip(expected_layers) {
            assert_eq!(actual.commitment, expected.commitment);
            assert_eq!(actual.fri_witness, expected.fri_witness);
            assert_eq!(actual.decommitment.hash_witness, expected.decommitment.hash_witness);
        }
        let actual_aux = std::iter::once(&actual.aux.first_layer).chain(&actual.aux.inner_layers);
        let expected_aux =
            std::iter::once(&expected.aux.first_layer).chain(&expected.aux.inner_layers);
        for (actual, expected) in actual_aux.zip(expected_aux) {
            assert_eq!(actual.all_values, expected.all_values);
            assert_eq!(actual.decommitment.all_node_values, expected.decommitment.all_node_values);
        }
    }

    #[test]
    fn paged_fri_single_step_matches_resident_transcript_proof_and_verifier() {
        for degree in [4, 6] {
            for blowup in [1, 2] {
                for page_rows in [2, 8, 32] {
                    let evaluation = evaluation(degree, blowup);
                    let values = evaluation.values.to_vec();
                    let config = FriConfig::new(0, 1, blowup, 8, 1);
                    let twiddles = CpuBackend::precompute_twiddles(evaluation.domain.half_coset);
                    let mut expected_channel = test_channel();
                    let expected = FriProver::<CpuBackend, Blake2sMerkleChannel>::commit(
                        &mut expected_channel,
                        config,
                        &evaluation,
                        &twiddles,
                    )
                    .decommit(&mut expected_channel);
                    let mut storage = MemoryStorage { page_rows, writes: 0, commits: 0 };
                    let source = MemorySource {
                        values: values.clone(),
                        maximum_page_rows: page_rows,
                        fail: false,
                    };
                    let mut actual_channel = test_channel();
                    let actual = PagedFriProver::<Blake2sMerkleChannel, _, _>::commit(
                        &mut actual_channel,
                        config,
                        PagedSecureEvaluation::new(evaluation.domain, source).unwrap(),
                        &mut storage,
                        budget(page_rows),
                    )
                    .unwrap()
                    .decommit(&mut actual_channel)
                    .unwrap();
                    assert_eq!(actual.query_positions, expected.query_positions);
                    assert_eq!(actual.unsorted_query_locations, expected.unsorted_query_locations);
                    assert_layer_parity(&actual.fri_proof, &expected.fri_proof);
                    assert_eq!(
                        actual_channel.draw_secure_felt(),
                        expected_channel.draw_secure_felt()
                    );
                    let mut verifier_channel = test_channel();
                    let mut verifier = FriVerifier::<Blake2sMerkleChannel>::commit(
                        &mut verifier_channel,
                        config,
                        actual.fri_proof.proof.clone(),
                        CirclePolyDegreeBound::new(degree),
                    )
                    .unwrap();
                    let positions = verifier.sample_query_positions(&mut verifier_channel);
                    verifier
                        .decommit(positions.iter().map(|&position| values[position]).collect())
                        .unwrap();
                    let mut corrupted = actual.fri_proof.proof;
                    corrupted.first_layer.decommitment.hash_witness[0].0[0] ^= 1;
                    let mut verifier_channel = test_channel();
                    let mut verifier = FriVerifier::<Blake2sMerkleChannel>::commit(
                        &mut verifier_channel,
                        config,
                        corrupted,
                        CirclePolyDegreeBound::new(degree),
                    )
                    .unwrap();
                    let positions = verifier.sample_query_positions(&mut verifier_channel);
                    assert!(
                        verifier
                            .decommit(positions.iter().map(|&position| values[position]).collect())
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn paged_fri_rejects_unsupported_profile_budget_and_reader_failure() {
        for cause in 0..3 {
            let evaluation = evaluation(4, 2);
            let source = MemorySource {
                values: evaluation.values.to_vec(),
                maximum_page_rows: 8,
                fail: cause == 2,
            };
            let mut storage = MemoryStorage { page_rows: 8, writes: 0, commits: 0 };
            let mut admission = budget(8);
            if cause == 1 {
                admission.maximum_storage_bytes = 0;
            }
            let mut channel = test_channel();
            let result = PagedFriProver::<Blake2sMerkleChannel, _, _>::commit(
                &mut channel,
                FriConfig::new(0, 1, 2, 8, if cause == 0 { 2 } else { 1 }),
                PagedSecureEvaluation::new(evaluation.domain, source).unwrap(),
                &mut storage,
                admission,
            );
            assert!(result.is_err());
            assert_eq!(storage.writes, 0);
            assert_eq!(storage.commits, if cause == 2 { 1 } else { 0 });
            assert_eq!(channel.draw_secure_felt(), test_channel().draw_secure_felt());
        }
    }

    fn reference_fold_page(
        domain: FoldDomain,
        start: usize,
        alpha: SecureField,
        input: &[SecureField],
        output: &mut [SecureField],
    ) {
        for (index, result) in output.iter_mut().enumerate() {
            let row = (start + index) * 2;
            let twiddle = match domain {
                FoldDomain::Circle(domain) => {
                    domain.at(bit_reverse_index(row, domain.log_size())).y
                }
                FoldDomain::Line(domain) => domain.at(bit_reverse_index(row, domain.log_size())),
            };
            let (mut even, mut odd) = (input[index * 2], input[index * 2 + 1]);
            ibutterfly(&mut even, &mut odd, twiddle.inverse());
            *result = match domain {
                FoldDomain::Circle(_) => alpha * odd + even,
                FoldDomain::Line(_) => even + alpha * odd,
            };
        }
    }

    fn fold_values(log_size: u32) -> Vec<SecureField> {
        (0..1usize << log_size)
            .map(|row| {
                SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    BaseField::from(
                        (row as u32).wrapping_mul(17 + coordinate as u32 * 31).wrapping_add(7),
                    )
                }))
            })
            .collect()
    }

    #[test]
    fn paged_fri_batch_fold_matches_all_scalar_rows_across_unaligned_pages() {
        let alpha = SecureField::from_m31_array(std::array::from_fn(|i| {
            BaseField::from(i as u32 * 13 + 19)
        }));
        for log_size in 1..=10 {
            let input = fold_values(log_size);
            let domains = [
                FoldDomain::Circle(CanonicCoset::new(log_size).circle_domain()),
                FoldDomain::Line(LineDomain::new(Coset::half_odds(log_size))),
            ];
            for domain in domains {
                let mut expected = vec![SecureField::zero(); input.len() / 2];
                reference_fold_page(domain, 0, alpha, &input, &mut expected);
                for page_rows in [1, 3, 16, 37, 64] {
                    let mut actual = vec![SecureField::zero(); expected.len()];
                    for start in (0..actual.len()).step_by(page_rows) {
                        let end = (start + page_rows).min(actual.len());
                        fold_page(
                            domain,
                            start,
                            alpha,
                            &input[start * 2..end * 2],
                            &mut actual[start..end],
                        )
                        .unwrap();
                    }
                    assert_eq!(actual, expected, "log={log_size}, page_rows={page_rows}");
                }
            }
        }
    }

    #[test]
    fn paged_fri_batch_fold_page_benchmark_preserves_scalar_results() {
        use std::time::Instant;
        let alpha = SecureField::from_m31_array(std::array::from_fn(|i| {
            BaseField::from(i as u32 * 13 + 19)
        }));
        for log_size in [14, 16, 18] {
            let input = fold_values(log_size);
            for (kind, domain) in [
                ("circle", FoldDomain::Circle(CanonicCoset::new(log_size).circle_domain())),
                ("line", FoldDomain::Line(LineDomain::new(Coset::half_odds(log_size)))),
            ] {
                let mut expected = vec![SecureField::zero(); input.len() / 2];
                let start = Instant::now();
                reference_fold_page(domain, 0, alpha, &input, &mut expected);
                let scalar_elapsed = start.elapsed();
                let mut actual = vec![SecureField::zero(); expected.len()];
                let start = Instant::now();
                for first in (0..actual.len()).step_by(MAX_PAGED_FRI_PAGE_ROWS) {
                    let end = (first + MAX_PAGED_FRI_PAGE_ROWS).min(actual.len());
                    fold_page(
                        domain,
                        first,
                        alpha,
                        &input[first * 2..end * 2],
                        &mut actual[first..end],
                    )
                    .unwrap();
                }
                let batched_elapsed = start.elapsed();
                assert_eq!(actual, expected);
                eprintln!(
                    "paged_fri_batch_fold kind={kind} log_size={log_size} scalar_us={} \
                     batched_simd_us={} page_rows={MAX_PAGED_FRI_PAGE_ROWS}",
                    scalar_elapsed.as_micros(),
                    batched_elapsed.as_micros()
                );
            }
        }
    }
}
