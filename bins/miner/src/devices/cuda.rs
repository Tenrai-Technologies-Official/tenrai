use super::{
    Api, Found, Pci,
    gpu::{
        ATTEMPT_JOB_WORDS, ATTEMPT_SEED_WORDS, ATTEMPT_WORDS, Backend, FINAL_GROUP_SIZE,
        HASHES_PER_SEARCH_GROUP, Launch, PREFIX_WORDS, VALUE_WORDS, attempt_job, finds_words,
        prefix_states,
    },
};
use anyhow::{Context as _, Result, anyhow, ensure};
use cudarc::{
    driver::{
        CudaContext, CudaFunction, CudaSlice, CudaStream, LaunchConfig, PushKernelArg, result,
        sys::{self, CUdevice_attribute},
    },
    nvrtc::{self, Ptx},
};
use std::{ffi::CString, sync::Arc};
use tenrai_mining::{POW_PREIMAGE_BYTES, TenQContext};

const PCI_BUS: CUdevice_attribute = CUdevice_attribute::CU_DEVICE_ATTRIBUTE_PCI_BUS_ID;
const PCI_DEVICE: CUdevice_attribute = CUdevice_attribute::CU_DEVICE_ATTRIBUTE_PCI_DEVICE_ID;
const NVRTC_TYPES: &str = "typedef unsigned char uint8_t;\n\
typedef unsigned int uint32_t;\n\
typedef unsigned long long uint64_t;";
const FINAL_THREADS: u32 = FINAL_GROUP_SIZE as u32;
const SEARCH_THREADS: u32 = 32 * HASHES_PER_SEARCH_GROUP as u32;

struct Kernels {
    seed: CudaFunction,
    search: CudaFunction,
    finish: CudaFunction,
}

pub(super) struct Cuda {
    context: Arc<CudaContext>,
    capability: (i32, i32),
    stream: Arc<CudaStream>,
    /// Built for each epoch, since its round templates are compiled in.
    kernels: Option<Kernels>,
    compute_units: u32,
    /// The dataset, or the cache in light mode.
    dataset: Option<CudaSlice<u32>>,
    job: CudaSlice<u64>,
    prefix: CudaSlice<u64>,
    target: CudaSlice<u8>,
    found: CudaSlice<u32>,
    attempts: Option<Launch<CudaSlice<u32>>>,
    profile_id: u32,
    rounds: u32,
    item_mask: u32,
    node_reads: u32,
    light: bool,
    from_cache: bool,
    cache_mask: u32,
    seed_a: u64,
    seed_b: u64,
}

/// Cudarc aborts the process on a missing library, so every entry point checks first.
fn driver_present() -> bool {
    // SAFETY: only probes whether the driver library can be loaded.
    unsafe { sys::is_culib_present() }
}

pub(super) fn compiler_present() -> bool {
    // SAFETY: only probes whether the NVRTC library can be loaded.
    unsafe { nvrtc::sys::is_culib_present() }
}

pub(super) fn list() -> Vec<Found> {
    if !driver_present() || result::init().is_err() {
        return Vec::new();
    }
    let count = result::device::get_count().unwrap_or(0);
    (0..count)
        .filter_map(|ordinal| {
            let device = result::device::get(ordinal).ok()?;
            // SAFETY: `device` is a valid handle from the initialized driver.
            let (memory, bus, slot) = unsafe {
                (
                    result::device::total_mem(device).ok()?,
                    result::device::get_attribute(device, PCI_BUS).ok()?,
                    result::device::get_attribute(device, PCI_DEVICE).ok()?,
                )
            };
            Some(Found {
                name: result::device::get_name(device).ok()?,
                memory: memory as u64,
                pci: Some(Pci {
                    bus: bus as u32,
                    device: slot as u32,
                }),
                api: Api::Cuda,
                position: ordinal as usize,
            })
        })
        .collect()
}

impl Cuda {
    pub(super) fn new(ordinal: usize, light: bool) -> Result<Self> {
        ensure!(driver_present(), "the CUDA driver is not installed");
        ensure!(
            compiler_present(),
            "the NVRTC library (nvrtc64_120_0.dll / libnvrtc.so.12) is missing"
        );
        result::init()?;
        let device = result::device::get(ordinal as i32)?;
        let blocking = sys::CUctx_flags::CU_CTX_SCHED_BLOCKING_SYNC as u32;
        // SAFETY: `device` is a valid handle; the flag makes synchronize sleep instead of spin.
        unsafe { sys::cuDevicePrimaryCtxSetFlags_v2(device, blocking) }.result()?;
        let context = CudaContext::new(ordinal)?;
        let capability = context.compute_capability()?;
        let compute_units =
            context.attribute(CUdevice_attribute::CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT)? as u32;
        let stream = context.default_stream();
        Ok(Self {
            context,
            capability,
            kernels: None,
            from_cache: light,
            compute_units,
            dataset: None,
            job: stream.alloc_zeros(ATTEMPT_JOB_WORDS)?,
            prefix: stream.alloc_zeros(PREFIX_WORDS)?,
            target: stream.alloc_zeros(32)?,
            found: stream.alloc_zeros(1)?,
            attempts: None,
            stream,
            profile_id: 0,
            rounds: 0,
            item_mask: 0,
            node_reads: 0,
            light,
            cache_mask: 0,
            seed_a: 0,
            seed_b: 0,
        })
    }
}

fn kernels(
    context: &Arc<CudaContext>,
    capability: (i32, i32),
    light: bool,
    epoch_seed: &[u8; 64],
) -> Result<Kernels> {
    let module = context.load_module(compile(capability, light, epoch_seed)?)?;
    Ok(Kernels {
        seed: module.load_function("tenq_seed")?,
        search: module.load_function("tenq_search")?,
        finish: module.load_function("tenq_final")?,
    })
}

fn per_attempt(count: u32) -> LaunchConfig {
    LaunchConfig {
        grid_dim: (count.div_ceil(FINAL_THREADS), 1, 1),
        block_dim: (FINAL_THREADS, 1, 1),
        shared_mem_bytes: 0,
    }
}

fn per_search(count: u32) -> LaunchConfig {
    LaunchConfig {
        grid_dim: (count.div_ceil(HASHES_PER_SEARCH_GROUP as u32), 1, 1),
        block_dim: (SEARCH_THREADS, 1, 1),
        shared_mem_bytes: 0,
    }
}

fn compile((major, minor): (i32, i32), light: bool, epoch_seed: &[u8; 64]) -> Result<Ptx> {
    let source = format!("{NVRTC_TYPES}\n{}", tenq::kernels::cuda_source(epoch_seed));
    let source = CString::new(source)?;
    let program = nvrtc::result::create_program(&source, None)?;
    let architecture = format!("--gpu-architecture=sm_{major}{minor}");
    let mode = format!("-DTENQ_LIGHT={}", u8::from(light));
    // SAFETY: `program` lives until the single destroy call; `image` is sized as NVRTC reports.
    let (cubin, destroyed) = unsafe {
        let cubin = match nvrtc::result::compile_program(
            program,
            &[architecture.as_str(), mode.as_str()],
        ) {
            Ok(()) => {
                let mut size = 0;
                nvrtc::sys::nvrtcGetCUBINSize(program, &mut size)
                    .result()
                    .and_then(|()| {
                        let mut image = vec![0_u8; size];
                        nvrtc::sys::nvrtcGetCUBIN(program, image.as_mut_ptr().cast())
                            .result()
                            .map(|()| image)
                    })
                    .map_err(anyhow::Error::from)
            }
            Err(error) => {
                let log = nvrtc::result::get_program_log(program).unwrap_or_default();
                let log: Vec<u8> = log.iter().map(|&byte| byte as u8).collect();
                Err(anyhow!(
                    "NVRTC cannot build the TenQ kernel for sm_{major}{minor} ({error}): {}",
                    String::from_utf8_lossy(&log).trim_end_matches('\0')
                ))
            }
        };
        (cubin, nvrtc::result::destroy_program(program))
    };
    destroyed?;
    Ok(Ptx::from_binary(cubin?))
}

impl Backend for Cuda {
    fn load_epoch(&mut self, tenq: &TenQContext) -> Result<()> {
        let profile = tenq::tenq::profile(tenq.profile_id()).context("unsupported TenQ profile")?;
        let dataset = tenq.dataset().filter(|_| !self.light);
        self.from_cache = dataset.is_none();
        let words = match dataset {
            Some(dataset) => dataset,
            None => {
                self.cache_mask = (tenq.cache().len() / tenq::tenq::NODE_WORDS - 1) as u32;
                tenq.cache()
            }
        };
        self.release_attempts();
        self.kernels = None;
        self.dataset = None;
        let dataset = self
            .stream
            .clone_htod(words.as_slice())
            .context("the GPU cannot hold the TenQ tables")?;
        let epoch_seed = tenq.epoch_seed();
        let prefixes = prefix_states();
        self.stream.memcpy_htod(&prefixes, &mut self.prefix)?;
        self.kernels = Some(kernels(
            &self.context,
            self.capability,
            self.from_cache,
            epoch_seed,
        )?);
        self.dataset = Some(dataset);
        self.profile_id = tenq.profile_id();
        self.rounds = profile.rounds;
        self.item_mask = profile.item_mask();
        self.node_reads = profile.node_reads;
        self.seed_a = u64::from_le_bytes(epoch_seed[..8].try_into().expect("fixed epoch seed"));
        self.seed_b = u64::from_le_bytes(epoch_seed[8..16].try_into().expect("fixed epoch seed"));
        Ok(())
    }

    fn release_attempts(&mut self) {
        self.attempts = None;
    }

    fn search(
        &mut self,
        preimage: &[u8; POW_PREIMAGE_BYTES],
        target: &[u8; 32],
        start: u64,
        count: u32,
    ) -> Result<Vec<(u64, [u8; 32])>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        // The kernels index both buffers by attempt.
        let room = self.attempts.as_ref().map_or(0, |launch| launch.room);
        if room < count {
            self.attempts = None;
            let seeds = self
                .stream
                .alloc_zeros(count as usize * ATTEMPT_SEED_WORDS)
                .context("the GPU cannot hold the TenQ seeds of one launch")?;
            let records = self
                .stream
                .alloc_zeros(count as usize * ATTEMPT_WORDS)
                .context("the GPU cannot hold the attempts of one launch")?;
            let values = self
                .stream
                .alloc_zeros(count as usize * VALUE_WORDS)
                .context("the GPU cannot hold the values of one launch")?;
            self.attempts = Some(Launch {
                seeds,
                records,
                values,
                room: count,
            });
        }
        let dataset = self.dataset.as_ref().context("no epoch is loaded")?;
        let kernels = self.kernels.as_ref().context("no TenQ kernel is loaded")?;
        let job = attempt_job(preimage);
        self.stream.memcpy_htod(&job, &mut self.job)?;
        self.stream.memcpy_htod(target, &mut self.target)?;
        self.stream.memset_zeros(&mut self.found)?;
        let Launch {
            seeds,
            records,
            values,
            ..
        } = self.attempts.as_mut().context("no attempt buffers")?;
        // SAFETY: the arguments match each kernel and every buffer outlives the three launches.
        unsafe {
            let mut seed = self.stream.launch_builder(&kernels.seed);
            seed.arg(&self.job).arg(&start).arg(&count).arg(&mut *seeds);
            seed.launch(per_attempt(count))?;

            let mut search = self.stream.launch_builder(&kernels.search);
            if self.from_cache {
                search
                    .arg(dataset)
                    .arg(&self.cache_mask)
                    .arg(&self.seed_a)
                    .arg(&self.seed_b)
                    .arg(&self.node_reads);
            } else {
                search.arg(dataset);
            }
            search
                .arg(&self.item_mask)
                .arg(&self.rounds)
                .arg(&*seeds)
                .arg(&self.prefix)
                .arg(&mut *records)
                .arg(&count);
            search.launch(per_search(count))?;

            let mut finish = self.stream.launch_builder(&kernels.finish);
            finish
                .arg(&*records)
                .arg(&self.prefix)
                .arg(&self.profile_id)
                .arg(&count)
                .arg(&self.target)
                .arg(&mut *values)
                .arg(&mut self.found);
            finish.launch(per_attempt(count))?;
        }
        self.stream.synchronize()?;
        if self.stream.clone_dtoh(&self.found)?[0] == 0 {
            return Ok(Vec::new());
        }
        let all = self
            .stream
            .clone_dtoh(&values.slice(..count as usize * VALUE_WORDS))?;
        Ok(finds_words(&all, target, start))
    }

    fn compute_units(&self) -> u32 {
        self.compute_units
    }
}
