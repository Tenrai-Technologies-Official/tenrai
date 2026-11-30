use super::{
    Api, Found, Pci,
    gpu::{
        ATTEMPT_JOB_WORDS, ATTEMPT_SEED_WORDS, ATTEMPT_WORDS, Backend, FINAL_GROUP_SIZE,
        HASHES_PER_SEARCH_GROUP, Launch, PREFIX_WORDS, VALUE_WORDS, attempt_job, finds_words,
        memory_pressure, prefix_states,
    },
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use opencl3::{
    command_queue::CommandQueue,
    context::Context,
    device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices},
    kernel::{ExecuteKernel, Kernel},
    memory::{Buffer, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE},
    program::Program,
    types::{CL_BLOCKING, cl_name_version},
};
use std::{ffi::CStr, ptr};
use tenrai_mining::{POW_PREIMAGE_BYTES, TenQContext};

const DATASET_PARTS: usize = 4;
const SEARCH_THREADS: usize = 32 * HASHES_PER_SEARCH_GROUP;

struct Kernels {
    seed: Kernel,
    search: Kernel,
    finish: Kernel,
}

pub(super) struct OpenCl {
    queue: CommandQueue,
    /// Built for each epoch, since their round templates are compiled in.
    kernels: Option<Kernels>,
    context: Context,
    compute_units: u32,
    pub(super) max_alloc: u64,
    /// The dataset in parts, or the cache in light mode.
    dataset: Vec<Buffer<u32>>,
    part_shift: u32,
    job: Buffer<u64>,
    prefix: Buffer<u64>,
    target: Buffer<u8>,
    /// Set by the search kernel when the device's sub-groups cannot hold an attempt.
    status: Buffer<u32>,
    found: Buffer<u32>,
    attempts: Option<Launch<Buffer<u32>>>,
    profile_id: u32,
    rounds: u32,
    item_mask: u32,
    node_reads: u32,
    light: bool,
    from_cache: bool,
    options: String,
    cache_mask: u32,
    seed_a: u64,
    seed_b: u64,
}

pub(super) fn list() -> Vec<Found> {
    let Ok(ids) = get_all_devices(CL_DEVICE_TYPE_GPU) else {
        return Vec::new();
    };
    ids.into_iter()
        .enumerate()
        .map(|(position, id)| {
            let device = Device::new(id);
            Found {
                name: device.name().unwrap_or_default().trim().to_owned(),
                memory: device.global_mem_size().unwrap_or(0),
                pci: pci(&device),
                api: subgroup_api(&device).unwrap_or(Api::OpenCl12),
                position,
            }
        })
        .collect()
}

pub(super) fn device(position: usize) -> Result<Device> {
    let id = *get_all_devices(CL_DEVICE_TYPE_GPU)?
        .get(position)
        .context("the OpenCL device disappeared")?;
    Ok(Device::new(id))
}

/// Detects subgroup support from device capabilities.
fn subgroup_api(device: &Device) -> Result<Api, &'static str> {
    let extensions = device.extensions().unwrap_or_default();
    let has = |wanted: &str| {
        extensions
            .split_whitespace()
            .any(|extension| extension == wanted)
    };
    let versions = device.opencl_c_all_versions().unwrap_or_default();
    let features = device.opencl_c_features().unwrap_or_default();
    let c_version = device.opencl_c_version().unwrap_or_default();
    let api = if versions.iter().any(|version| version.version >> 22 >= 3)
        && features
            .iter()
            .any(|feature| name(feature) == "__opencl_c_subgroups")
    {
        Api::OpenCl3
    } else if has("cl_khr_subgroups") && opencl_c_major(&c_version) >= 2 {
        Api::OpenCl2
    } else {
        return Err("sub-groups");
    };
    if !has("cl_khr_subgroup_shuffle") {
        return Err("sub-group shuffles");
    }
    Ok(api)
}

/// The major version in "OpenCL C 2.0 ...".
fn opencl_c_major(version: &str) -> u32 {
    version
        .strip_prefix("OpenCL C ")
        .and_then(|rest| rest.split('.').next())
        .and_then(|major| major.parse().ok())
        .unwrap_or(0)
}

fn name(entry: &cl_name_version) -> &str {
    CStr::from_bytes_until_nul(&entry.name)
        .ok()
        .and_then(|name| name.to_str().ok())
        .unwrap_or_default()
}

fn pci(device: &Device) -> Option<Pci> {
    let vendor = device.vendor().unwrap_or_default().to_ascii_lowercase();
    if vendor.contains("nvidia") {
        let slot = device.pci_slot_id_nv().ok()?;
        Some(Pci {
            bus: device.pci_bus_id_nv().ok()?,
            device: if slot > 31 { slot >> 3 } else { slot },
        })
    } else if vendor.contains("advanced micro devices") || vendor.contains("amd") {
        let topology = device.topology_amd().ok()?;
        Some(Pci {
            bus: u32::from(topology.bus),
            device: u32::from(topology.device),
        })
    } else {
        None
    }
}

impl OpenCl {
    /// `Api::OpenCl3` and `Api::OpenCl2` build the sub-group kernel, `Api::OpenCl12` the portable one.
    pub(super) fn new(position: usize, api: Api, light: bool) -> Result<Self> {
        let device = device(position)?;
        let options = match api {
            Api::OpenCl3 => "-cl-std=CL3.0 -DTENQ_SUBGROUPS=1",
            Api::OpenCl2 => "-cl-std=CL2.0 -DTENQ_SUBGROUPS=1",
            _ => return Self::build(&device, "-cl-std=CL1.2", light),
        };
        match subgroup_api(&device) {
            Ok(found) if found == api => Self::build(&device, options, light),
            Ok(found) => bail!("this device runs the sub-group kernel on {found}"),
            Err(missing) => bail!("this device has no {missing}"),
        }
    }

    pub(super) fn build(device: &Device, options: &str, light: bool) -> Result<Self> {
        let context = Context::from_device(device)?;
        #[allow(deprecated)]
        let queue = CommandQueue::create_default(&context, 0)?;
        Ok(Self {
            compute_units: device.max_compute_units()?,
            max_alloc: device.max_mem_alloc_size()?,
            job: buffer(&context, CL_MEM_READ_ONLY, ATTEMPT_JOB_WORDS)?,
            prefix: buffer(&context, CL_MEM_READ_ONLY, PREFIX_WORDS)?,
            target: buffer(&context, CL_MEM_READ_ONLY, 32)?,
            status: buffer(&context, CL_MEM_READ_WRITE, 1)?,
            found: buffer(&context, CL_MEM_READ_WRITE, 1)?,
            attempts: None,
            dataset: Vec::new(),
            part_shift: 0,
            queue,
            kernels: None,
            context,
            profile_id: 0,
            rounds: 0,
            item_mask: 0,
            node_reads: 0,
            light,
            from_cache: light,
            options: options.to_owned(),
            cache_mask: 0,
            seed_a: 0,
            seed_b: 0,
        })
    }
}

fn compile(context: &Context, source: &str, options: &str, light: bool) -> Result<Kernels> {
    let options = format!("{options} -DTENQ_LIGHT={}", u8::from(light));
    let program = Program::create_and_build_from_source(context, source, &options)
        .map_err(|log| anyhow!("the TenQ kernel does not build: {log}"))?;
    Ok(Kernels {
        seed: Kernel::create(&program, "tenq_seed")?,
        search: Kernel::create(&program, "tenq_search")?,
        finish: Kernel::create(&program, "tenq_final")?,
    })
}

/// Drivers allow at least a quarter of the device memory per buffer, so four parts suffice.
pub(super) fn dataset_parts(bytes: u64, max_alloc: u64) -> Result<usize> {
    let mut parts = 1;
    while bytes / parts as u64 > max_alloc {
        ensure!(
            parts < DATASET_PARTS,
            "the {} MiB TenQ dataset does not fit into {DATASET_PARTS} buffers of at most {} MiB",
            bytes >> 20,
            max_alloc >> 20
        );
        parts *= 2;
    }
    Ok(parts)
}

fn buffer<T>(context: &Context, flags: u64, count: usize) -> Result<Buffer<T>> {
    // SAFETY: no host pointer is passed, so the runtime owns the allocation.
    Ok(unsafe { Buffer::create(context, flags, count, ptr::null_mut())? })
}

fn write<T>(queue: &CommandQueue, buffer: &mut Buffer<T>, data: &[T]) -> Result<()> {
    // SAFETY: a blocking write of `data` into a buffer allocated for at least its length.
    unsafe { queue.enqueue_write_buffer(buffer, CL_BLOCKING, 0, data, &[])? };
    Ok(())
}

fn read<T>(queue: &CommandQueue, buffer: &Buffer<T>, data: &mut [T]) -> Result<()> {
    // SAFETY: a blocking read of `data.len()` elements, which the buffer holds.
    unsafe { queue.enqueue_read_buffer(buffer, CL_BLOCKING, 0, data, &[])? };
    Ok(())
}

impl OpenCl {
    fn upload_dataset(&self, words: &[u32], parts: usize) -> Result<Vec<Buffer<u32>>> {
        words
            .chunks(words.len() / parts)
            .map(|part| {
                let mut table = buffer(&self.context, CL_MEM_READ_ONLY, part.len())
                    .context("the GPU cannot hold the TenQ dataset")?;
                write(&self.queue, &mut table, part).context("cannot upload the TenQ dataset")?;
                Ok(table)
            })
            .collect()
    }
}

impl Backend for OpenCl {
    fn load_epoch(&mut self, tenq: &TenQContext) -> Result<()> {
        let profile = tenq::tenq::profile(tenq.profile_id()).context("unsupported TenQ profile")?;
        let epoch_seed = tenq.epoch_seed();
        let source = tenq::kernels::opencl_source(epoch_seed);
        let dataset = tenq.dataset().filter(|_| !self.light);
        self.from_cache = dataset.is_none();
        self.release_attempts();
        self.kernels = None;
        self.dataset.clear();
        self.kernels = Some(compile(
            &self.context,
            &source,
            &self.options,
            self.from_cache,
        )?);
        if let Some(words) = dataset {
            let mut parts = dataset_parts(words.len() as u64 * 4, self.max_alloc)?;
            ensure!(
                words.len() % parts == 0,
                "the TenQ dataset cannot be split into equal parts"
            );
            let items = words.len() / tenq::tenq::ITEM_WORDS;
            ensure!(
                items.is_power_of_two() && parts.is_power_of_two() && items >= parts,
                "the TenQ dataset has an invalid item geometry"
            );
            loop {
                match self.upload_dataset(words, parts) {
                    Ok(dataset) => {
                        self.dataset = dataset;
                        break;
                    }
                    Err(error) if parts < DATASET_PARTS && memory_pressure(&error) => {
                        parts *= 2;
                    }
                    Err(error) => return Err(error),
                }
            }
            self.part_shift = items.trailing_zeros() - parts.trailing_zeros();
        } else {
            let cache = tenq.cache();
            let mut table = buffer(&self.context, CL_MEM_READ_ONLY, cache.len())
                .context("the GPU cannot hold the TenQ cache")?;
            write(&self.queue, &mut table, cache)?;
            self.dataset.push(table);
            self.cache_mask = (cache.len() / tenq::tenq::NODE_WORDS - 1) as u32;
            self.part_shift = 0;
        }
        let prefixes = prefix_states();
        write(&self.queue, &mut self.prefix, &prefixes)?;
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
            let attempts = count as usize;
            let seeds = buffer(
                &self.context,
                CL_MEM_READ_WRITE,
                attempts * ATTEMPT_SEED_WORDS,
            )
            .context("the GPU cannot hold the TenQ seeds of one launch")?;
            let records = buffer(&self.context, CL_MEM_READ_WRITE, attempts * ATTEMPT_WORDS)
                .context("the GPU cannot hold the attempts of one launch")?;
            let values = buffer(&self.context, CL_MEM_READ_WRITE, attempts * VALUE_WORDS)
                .context("the GPU cannot hold the values of one launch")?;
            self.attempts = Some(Launch {
                seeds,
                records,
                values,
                room: count,
            });
        }
        let last = self.dataset.last().context("no epoch is loaded")?;
        let kernels = self.kernels.as_ref().context("no TenQ kernel is loaded")?;
        let job = attempt_job(preimage);
        write(&self.queue, &mut self.job, &job)?;
        write(&self.queue, &mut self.target, target)?;
        write(&self.queue, &mut self.status, &[0])?;
        write(&self.queue, &mut self.found, &[0])?;
        let Launch {
            seeds,
            records,
            values,
            ..
        } = self.attempts.as_ref().context("no attempt buffers")?;
        let per_attempt = (count as usize).next_multiple_of(FINAL_GROUP_SIZE);
        let per_search = (count as usize)
            .div_ceil(HASHES_PER_SEARCH_GROUP)
            .saturating_mul(SEARCH_THREADS);
        // SAFETY: the arguments match each kernel and every buffer outlives the three launches.
        unsafe {
            ExecuteKernel::new(&kernels.seed)
                .set_arg(&self.job)
                .set_arg(&start)
                .set_arg(&count)
                .set_arg(seeds)
                .set_global_work_size(per_attempt)
                .set_local_work_size(FINAL_GROUP_SIZE)
                .enqueue_nd_range(&self.queue)?;
            let mut search = ExecuteKernel::new(&kernels.search);
            if self.from_cache {
                search
                    .set_arg(last)
                    .set_arg(&self.cache_mask)
                    .set_arg(&self.seed_a)
                    .set_arg(&self.seed_b)
                    .set_arg(&self.node_reads);
            } else {
                for index in 0..DATASET_PARTS {
                    search.set_arg(self.dataset.get(index).unwrap_or(last));
                }
                search.set_arg(&self.part_shift);
            }
            search
                .set_arg(&self.item_mask)
                .set_arg(&self.rounds)
                .set_arg(seeds)
                .set_arg(&self.prefix)
                .set_arg(records)
                .set_arg(&count)
                .set_arg(&self.status)
                .set_global_work_size(per_search)
                .set_local_work_size(SEARCH_THREADS)
                .enqueue_nd_range(&self.queue)?;
            ExecuteKernel::new(&kernels.finish)
                .set_arg(records)
                .set_arg(&self.prefix)
                .set_arg(&self.profile_id)
                .set_arg(&count)
                .set_arg(&self.target)
                .set_arg(values)
                .set_arg(&self.found)
                .set_global_work_size(per_attempt)
                .set_local_work_size(FINAL_GROUP_SIZE)
                .enqueue_nd_range(&self.queue)?;
        }
        self.queue.finish()?;
        let mut status = [0_u32];
        read(&self.queue, &self.status, &mut status)?;
        ensure!(
            status[0] == 0,
            "the device spreads the 32 TenQ lanes over several sub-groups"
        );
        let mut found = [0_u32];
        read(&self.queue, &self.found, &mut found)?;
        if found[0] == 0 {
            return Ok(Vec::new());
        }
        let mut all = vec![0_u32; count as usize * VALUE_WORDS];
        read(&self.queue, values, &mut all)?;
        Ok(finds_words(&all, target, start))
    }

    fn compute_units(&self) -> u32 {
        self.compute_units
    }
}
