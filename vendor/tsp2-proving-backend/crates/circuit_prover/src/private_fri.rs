use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use num_traits::Zero;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof_of_work::GrindOps;
use stwo::core::vcs_lifted::verifier::ExtendedMerkleDecommitmentLifted;
use stwo::prover::CommitmentTreeStorageError;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::fri::FriDecommitResult;
use stwo::prover::fri::paged::{
    PagedFriBudget, PagedFriMerkleTree, PagedFriProver, PagedFriStorage, PagedSecureEvaluation,
    PagedSecureSource, paged_fri_resource_plan,
};
use stwo::prover::pcs::PagedFriCommitment;
use stwo::prover::vcs_lifted::persistent::{
    ExternalMerkleCap, PersistentMerkleHashCodec, PersistentMerkleStorageBudget,
    PersistentMerkleTreeError,
};

use crate::private_proof_pages::{PrivateProofPageStorage, StorageLease};
use crate::witness::trace::PrivateTraceAttemptDirectory;

const PAGE_ROWS: usize = 1 << 14;

pub(crate) struct PrivateFriCommitter<C: PersistentMerkleHashCodec> {
    directory: PrivateTraceAttemptDirectory,
    pages: PrivateProofPageStorage,
    context: [u8; 32],
    maximum_working_bytes: usize,
    maximum_storage_bytes: u64,
    cap_log: u32,
    codec: PhantomData<C>,
}

impl<C: PersistentMerkleHashCodec> PrivateFriCommitter<C> {
    pub(crate) fn new(
        root: impl AsRef<Path>,
        context: [u8; 32],
        maximum_working_bytes: usize,
        maximum_storage_bytes: u64,
        cap_log: u32,
    ) -> Result<Self, CommitmentTreeStorageError> {
        if cap_log > 30 {
            return Err(error("FRI Merkle cap exceeds the field domain"));
        }
        let directory = PrivateTraceAttemptDirectory::create(root)?;
        let pages = PrivateProofPageStorage::new(
            directory.path().join("pages"),
            context,
            maximum_storage_bytes,
        )?;
        Ok(Self {
            directory,
            pages,
            context,
            maximum_working_bytes,
            maximum_storage_bytes,
            cap_log,
            codec: PhantomData,
        })
    }

    fn budget(&self) -> PagedFriBudget {
        PagedFriBudget {
            page_rows: PAGE_ROWS,
            maximum_working_bytes: self.maximum_working_bytes,
            maximum_storage_bytes: self.maximum_storage_bytes,
        }
    }

    fn storage<'a>(&self) -> FriStorage<'a, C> {
        FriStorage {
            pages: self.pages.clone(),
            root: self.directory.path().to_owned(),
            context: self.context,
            next_tree: 0,
            cap_log: self.cap_log,
            maximum_working_bytes: self.maximum_working_bytes,
            codec: PhantomData,
        }
    }
}

impl<C, MC> PagedFriCommitment<MC> for PrivateFriCommitter<C>
where
    C: PersistentMerkleHashCodec,
    MC: MerkleChannel<H = C::MerkleHasher>,
    SimdBackend: BackendForChannel<MC>,
{
    fn validate(&self, config: PcsConfig) -> Result<(), CommitmentTreeStorageError> {
        paged_fri_resource_plan::<MC::H, _>(
            config.trace_lifting_log_size,
            config.fri_config,
            &self.storage(),
            self.budget(),
        )?;
        Ok(())
    }

    fn prove(
        &mut self,
        source: &mut dyn PagedSecureSource,
        channel: &mut MC::C,
        config: PcsConfig,
    ) -> Result<(u64, FriDecommitResult<MC::H>), CommitmentTreeStorageError> {
        <Self as PagedFriCommitment<MC>>::validate(self, config)?;
        if source.log_size() != config.trace_lifting_log_size {
            return Err(error("FRI source differs from the committed lifting domain"));
        }
        let log = source.log_size();
        let mut storage = self.storage();
        let fri = {
            let _span = tracing::info_span!("Commit FRI layers", class = "FriCommit").entered();
            let source: Box<dyn PagedSecureSource + '_> = Box::new(BorrowedSource(source));
            PagedFriProver::<MC, _, _>::commit(
                channel,
                config.fri_config,
                PagedSecureEvaluation::new(CanonicCoset::new(log).circle_domain(), source)?,
                &mut storage,
                self.budget(),
            )?
        };
        let nonce = {
            let _span = tracing::info_span!("Grind", class = "Queries POW").entered();
            SimdBackend::grind(channel, config.fri_config.pow_bits)
        };
        channel.mix_u64(nonce);
        let decommit = {
            let _span = tracing::info_span!("Decommit FRI layers", class = "FriDecommit").entered();
            fri.decommit(channel)?
        };
        if self.pages.live_bytes()? != 0 {
            return Err(error("private FRI pages or checkpoints were not released"));
        }
        tracing::info!(peak_bytes = self.pages.peak_bytes()?, "Private FRI storage");
        Ok((nonce, decommit))
    }
}

struct BorrowedSource<'a>(&'a mut dyn PagedSecureSource);
impl PagedSecureSource for BorrowedSource<'_> {
    fn log_size(&self) -> u32 {
        self.0.log_size()
    }
    fn read_qm31_page(
        &mut self,
        start: usize,
        values: &mut [SecureField],
    ) -> Result<(), CommitmentTreeStorageError> {
        self.0.read_qm31_page(start, values)
    }
}

struct FriStorage<'a, C: PersistentMerkleHashCodec> {
    pages: PrivateProofPageStorage,
    root: PathBuf,
    context: [u8; 32],
    next_tree: usize,
    cap_log: u32,
    maximum_working_bytes: usize,
    codec: PhantomData<(&'a (), C)>,
}

struct PrivateFriMerkle<C: PersistentMerkleHashCodec> {
    cap: ExternalMerkleCap<C>,
    _directory: PrivateTraceAttemptDirectory,
    _lease: StorageLease,
}

impl<'a, C: PersistentMerkleHashCodec> PagedFriStorage<C::MerkleHasher> for FriStorage<'a, C> {
    type Source = Box<dyn PagedSecureSource + 'a>;
    type Merkle = PrivateFriMerkle<C>;

    fn layer_storage_bound(&self, log_size: u32) -> Result<u64, CommitmentTreeStorageError> {
        let cap = cap_bound::<C>(log_size, self.cap_log)?;
        PrivateProofPageStorage::storage_bound(log_size)?
            .checked_add(cap)
            .ok_or_else(|| error("FRI layer SSD bound overflows"))
    }

    fn initial_layer_storage_bound(
        &self,
        log_size: u32,
    ) -> Result<u64, CommitmentTreeStorageError> {
        cap_bound::<C>(log_size, self.cap_log)
    }

    fn write_layer(
        &mut self,
        log_size: u32,
        page_rows: usize,
        fill: &mut dyn FnMut(usize, &mut [SecureField]) -> Result<(), CommitmentTreeStorageError>,
    ) -> Result<Self::Source, CommitmentTreeStorageError> {
        self.pages.write_source(log_size, page_rows, fill).map(|source| Box::new(source) as _)
    }

    fn commit_layer(
        &mut self,
        source: &mut Self::Source,
    ) -> Result<Self::Merkle, CommitmentTreeStorageError> {
        let log = source.log_size();
        let bytes = cap_bound::<C>(log, self.cap_log)?;
        let lease = self.pages.reserve(bytes)?;
        let directory = PrivateTraceAttemptDirectory::create(
            self.root.join(format!("cap-{}", self.next_tree)),
        )?;
        self.next_tree += 1;
        let mut binding = Vec::from(b"TSP2/PRIVATE-FRI-CAP/V1".as_slice());
        binding.extend_from_slice(C::IDENTIFIER);
        binding.extend_from_slice(&self.context);
        binding.extend_from_slice(&log.to_le_bytes());
        let mut reader = SecureRowReader::new(source.as_mut());
        let cap = ExternalMerkleCap::<C>::write(
            directory.path().join("tree"),
            &binding,
            &[log; 4],
            log,
            log.min(self.cap_log),
            PersistentMerkleStorageBudget {
                max_working_bytes: self.maximum_working_bytes,
                max_ssd_bytes: bytes,
            },
            |row, output| reader.read(row, output),
        )
        .map_err(storage_error)?;
        Ok(PrivateFriMerkle { cap, _directory: directory, _lease: lease })
    }
}

impl<C: PersistentMerkleHashCodec> PagedFriMerkleTree<C::MerkleHasher> for PrivateFriMerkle<C> {
    fn root(&self) -> <C::MerkleHasher as stwo::core::vcs_lifted::Hasher>::Hash {
        self.cap.root()
    }
    fn decommit(
        &self,
        source: &mut dyn PagedSecureSource,
        positions: &[usize],
    ) -> Result<ExtendedMerkleDecommitmentLifted<C::MerkleHasher>, CommitmentTreeStorageError> {
        let mut reader = SecureRowReader::new(source);
        self.cap
            .decommit_with(positions, |row, output| reader.read(row, output))
            .map_err(storage_error)
    }
}

struct SecureRowReader<'a> {
    source: &'a mut dyn PagedSecureSource,
    start: usize,
    values: Vec<SecureField>,
}
impl<'a> SecureRowReader<'a> {
    fn new(source: &'a mut dyn PagedSecureSource) -> Self {
        Self { source, start: usize::MAX, values: Vec::new() }
    }
    fn read(
        &mut self,
        row: usize,
        output: &mut [BaseField],
    ) -> Result<(), PersistentMerkleTreeError> {
        if output.len() != 4 || row >= 1usize << self.source.log_size() {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "FRI leaf differs from its secure source",
            ));
        }
        if self.start == usize::MAX || row < self.start || row >= self.start + self.values.len() {
            let start = row / PAGE_ROWS * PAGE_ROWS;
            self.start = usize::MAX;
            self.values.resize(
                PAGE_ROWS.min((1usize << self.source.log_size()) - start),
                SecureField::zero(),
            );
            self.source.read_qm31_page(start, &mut self.values).map_err(|error| {
                PersistentMerkleTreeError::Io(std::io::Error::other(error.to_string()))
            })?;
            self.start = start;
        }
        output.copy_from_slice(&self.values[row - self.start].to_m31_array());
        Ok(())
    }
}

fn cap_bound<C: PersistentMerkleHashCodec>(
    log: u32,
    cap_log: u32,
) -> Result<u64, CommitmentTreeStorageError> {
    if log > 30 {
        return Err(error("FRI cap domain exceeds the base field"));
    }
    ExternalMerkleCap::<C>::storage_footprint(&[log; 4], log, log.min(cap_log))
        .map(|footprint| footprint.total_ssd_bytes)
        .map_err(storage_error)
}
fn error(message: &'static str) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(message)
}
fn storage_error(error: impl std::fmt::Display) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(error.to_string())
}

#[cfg(test)]
mod tests {
    use stwo::core::channel::Blake2sChannel;
    use stwo::core::fri::FriConfig;
    use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
    use stwo::prover::backend::CpuBackend;
    use stwo::prover::backend::cpu::CpuCirclePoly;
    use stwo::prover::fri::FriProver;
    use stwo::prover::poly::circle::{PolyOps, SecureEvaluation};
    use stwo::prover::vcs_lifted::persistent::Blake2sPersistentMerkleCodec;

    use super::*;

    struct MemorySource {
        values: Vec<SecureField>,
        fail: bool,
        reads: usize,
    }
    impl PagedSecureSource for MemorySource {
        fn log_size(&self) -> u32 {
            self.values.len().ilog2()
        }
        fn read_qm31_page(
            &mut self,
            start: usize,
            output: &mut [SecureField],
        ) -> Result<(), CommitmentTreeStorageError> {
            self.reads += 1;
            if self.fail {
                output.fill(SecureField::from(93));
                return Err(error("injected private FRI page failure"));
            }
            output.copy_from_slice(&self.values[start..start + output.len()]);
            Ok(())
        }
    }

    #[test]
    fn external_private_fri_matches_resident_proof_and_cleans_its_files() {
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        for blowup in [1, 2] {
            let log = 6 + blowup;
            let config = PcsConfig::from_fri_and_trace_size(FriConfig::new(0, 1, blowup, 4, 1), 6);
            assert_eq!(config.trace_lifting_log_size, log);
            let domain = CanonicCoset::new(log).circle_domain();
            let values =
                CpuCirclePoly::new((0..64).map(|row| BaseField::from(row * 7 + 2)).collect())
                    .evaluate(domain)
                    .values
                    .into_iter()
                    .map(SecureField::from)
                    .collect::<Vec<_>>();
            let eval = SecureEvaluation::<CpuBackend, stwo::prover::poly::BitReversedOrder>::new(
                domain,
                values.clone().into_iter().collect(),
            );
            let twiddles = CpuBackend::precompute_twiddles(domain.half_coset);
            let mut reference_channel = Blake2sChannel::default();
            let reference = FriProver::<CpuBackend, Blake2sMerkleChannel>::commit(
                &mut reference_channel,
                config.fri_config,
                &eval,
                &twiddles,
            );
            let reference_nonce =
                SimdBackend::grind(&reference_channel, config.fri_config.pow_bits);
            reference_channel.mix_u64(reference_nonce);
            let reference = reference.decommit(&mut reference_channel);
            let destination = root.path().join(format!("fri-{blowup}"));
            let mut actual_channel = Blake2sChannel::default();
            let mut source = MemorySource { values, fail: false, reads: 0 };
            let mut committer = PrivateFriCommitter::<Blake2sPersistentMerkleCodec>::new(
                &destination,
                [39; 32],
                32 * 1024 * 1024,
                32 * 1024 * 1024,
                3,
            )
            .unwrap();
            let (nonce, actual) = <_ as PagedFriCommitment<Blake2sMerkleChannel>>::prove(
                &mut committer,
                &mut source,
                &mut actual_channel,
                config,
            )
            .unwrap();
            assert_eq!(nonce, reference_nonce);
            assert_eq!(actual.query_positions, reference.query_positions);
            assert_eq!(actual.unsorted_query_locations, reference.unsorted_query_locations);
            assert_eq!(
                bincode::serialize(&actual.fri_proof.proof).unwrap(),
                bincode::serialize(&reference.fri_proof.proof).unwrap()
            );
            let actual_aux = std::iter::once(&actual.fri_proof.aux.first_layer)
                .chain(&actual.fri_proof.aux.inner_layers);
            let reference_aux = std::iter::once(&reference.fri_proof.aux.first_layer)
                .chain(&reference.fri_proof.aux.inner_layers);
            for (actual, reference) in actual_aux.zip(reference_aux) {
                assert_eq!(actual.all_values, reference.all_values);
                assert_eq!(
                    actual.decommitment.all_node_values,
                    reference.decommitment.all_node_values
                );
            }
            assert_eq!(actual_channel.draw_secure_felt(), reference_channel.draw_secure_felt());
            assert!(source.reads > 0);
            assert_eq!(committer.pages.live_bytes().unwrap(), 0);
            drop(committer);
            assert!(!destination.exists());
        }
    }

    #[test]
    fn failed_secure_leaf_page_is_never_adopted_by_the_reader_cache() {
        let mut source =
            MemorySource { values: vec![SecureField::from(2); 32], fail: true, reads: 0 };
        let mut reader = SecureRowReader::new(&mut source);
        let mut output = [BaseField::from(17); 4];
        assert!(reader.read(0, &mut output).is_err());
        assert!(reader.read(0, &mut output).is_err());
        assert_eq!(output, [BaseField::from(17); 4]);
        assert_eq!(source.reads, 2);
    }
}
