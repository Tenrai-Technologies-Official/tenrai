mod cpu;
mod cuda;
mod gpu;
mod opencl;
mod tune;

use crate::{
    cli::{GpuBackend, Settings, Threads, Tuning},
    job::{Solution, SolutionSender, Work},
    stats::Stats,
};
use anyhow::{Result, bail};
use std::{
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tenrai_mining::TenQMode;
use tenrai_primitives::params::mining::MINER_CPU_THREADS;
use tokio::sync::mpsc;

const DROP_REPORT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Pci {
    pub bus: u32,
    pub device: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Api {
    OpenCl3,
    OpenCl2,
    OpenCl12,
    Cuda,
}

#[derive(Clone, Debug)]
pub(crate) struct Gpu {
    pub index: usize,
    pub name: String,
    pub memory: u64,
    pub pci: Option<Pci>,
    pub opencl: Option<usize>,
    /// OpenCL API for the sub-group kernel, if the driver supports one.
    pub subgroups: Option<Api>,
    pub cuda: Option<usize>,
    /// NVRTC, which builds the CUDA kernel, is installed.
    pub nvrtc: bool,
}

pub(crate) struct Plan {
    pub cpu: String,
    pub threads: Vec<Tuning>,
    pub gpus: Vec<(Gpu, Vec<Api>, Tuning)>,
    pub light: bool,
    pub gpu_duty_cycle: u8,
}

struct Found {
    name: String,
    memory: u64,
    pci: Option<Pci>,
    api: Api,
    position: usize,
}

impl fmt::Display for Pci {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "0000:{:02x}:{:02x}.0", self.bus, self.device)
    }
}

impl fmt::Display for Api {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OpenCl3 => "OpenCL 3.0",
            Self::OpenCl2 => "OpenCL 2.0",
            Self::OpenCl12 => "OpenCL 1.2",
            Self::Cuda => "CUDA",
        })
    }
}

impl Gpu {
    fn apis(&self) -> Vec<Api> {
        [
            (
                self.subgroup_api(),
                self.opencl.is_some() && self.subgroups.is_some(),
            ),
            (Api::OpenCl12, self.opencl.is_some()),
            (Api::Cuda, self.cuda.is_some()),
        ]
        .into_iter()
        .filter_map(|(api, present)| present.then_some(api))
        .collect()
    }

    fn subgroup_api(&self) -> Api {
        self.subgroups.unwrap_or(Api::OpenCl3)
    }

    /// Backends in the order they are tried; a forced sub-group kernel skips the driver check.
    fn order(&self, backend: GpuBackend, fallback: bool) -> Vec<Api> {
        let subgroups = self.subgroup_api();
        let preferred = match backend {
            GpuBackend::Auto if self.cuda.is_some() && self.nvrtc => {
                vec![Api::Cuda, subgroups, Api::OpenCl12]
            }
            GpuBackend::Auto | GpuBackend::OpenCl30 => vec![subgroups, Api::OpenCl12, Api::Cuda],
            GpuBackend::OpenCl12 => vec![Api::OpenCl12, Api::Cuda],
            GpuBackend::Cuda => vec![Api::Cuda, subgroups, Api::OpenCl12],
        };
        let available = self.apis();
        let forced = backend == GpuBackend::OpenCl30 && self.opencl.is_some();
        let mut order: Vec<Api> = preferred
            .into_iter()
            .filter(|api| available.contains(api) || (forced && *api == subgroups))
            .collect();
        if !fallback {
            order.truncate(1);
        }
        order
    }

    fn describe(&self) -> String {
        let bus = self
            .pci
            .map(|pci| format!(", bus {:02x}", pci.bus))
            .unwrap_or_default();
        format!(
            "GPU{} {}, {:.1} GiB{bus}",
            self.index,
            self.name,
            self.memory as f64 / (1u64 << 30) as f64
        )
    }
}

/// One entry per physical GPU; a card seen by OpenCL and CUDA is matched by its PCI bus.
pub(crate) fn discover() -> Vec<Gpu> {
    let mut gpus: Vec<Gpu> = Vec::new();
    for found in opencl::list().into_iter().chain(cuda::list()) {
        let known = gpus
            .iter_mut()
            .find(|gpu| found.pci.is_some() && gpu.pci == found.pci);
        let gpu = match known {
            Some(gpu) => gpu,
            None => {
                gpus.push(Gpu {
                    index: 0,
                    name: found.name.clone(),
                    memory: found.memory,
                    pci: found.pci,
                    opencl: None,
                    subgroups: None,
                    cuda: None,
                    nvrtc: false,
                });
                gpus.last_mut().expect("just pushed")
            }
        };
        match found.api {
            Api::OpenCl3 | Api::OpenCl2 | Api::OpenCl12 => {
                gpu.opencl = Some(found.position);
                gpu.subgroups = (found.api != Api::OpenCl12).then_some(found.api);
            }
            Api::Cuda => {
                gpu.cuda = Some(found.position);
                gpu.nvrtc = cuda::compiler_present();
            }
        }
    }
    gpus.sort_by_key(|gpu| (gpu.pci.is_none(), gpu.pci));
    for (index, gpu) in gpus.iter_mut().enumerate() {
        gpu.index = index;
    }
    gpus
}

pub(crate) fn print_list() {
    let gpus = discover();
    if gpus.is_empty() {
        println!("no OpenCL or CUDA GPU found");
    }
    for gpu in &gpus {
        let apis = gpu.apis().iter().map(Api::to_string).collect::<Vec<_>>();
        println!("{} ({})", gpu.describe(), apis.join(", "));
    }
    println!("{}, {} threads", cpu_name(), cores());
}

fn cpu_name() -> String {
    cpu::model().map_or_else(|| "CPU".to_owned(), |model| format!("CPU {model}"))
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |count| count.get())
}

/// Threads kept free so the GPUs get their launches in time.
fn default_reserve(gpus: usize) -> usize {
    match gpus {
        0 => 0,
        1..=3 => 1,
        _ => 2,
    }
}

/// A named number wins. Otherwise the miner takes two threads, or with `all` or a reserve
/// every thread but the reserved ones, and always leaves the GPUs their feeding threads.
fn cpu_threads(
    wanted: Option<Threads>,
    reserve: Option<usize>,
    cores: usize,
    gpus: usize,
) -> usize {
    let free = |reserve: usize| cores.saturating_sub(reserve).max(1);
    match (wanted, reserve) {
        (Some(Threads::Count(threads)), _) => threads,
        (Some(Threads::All), _) => free(default_reserve(gpus)),
        (None, Some(reserve)) => free(reserve),
        (None, None) => MINER_CPU_THREADS.min(free(default_reserve(gpus))),
    }
}

pub(crate) fn plan(settings: &Settings) -> Result<Plan> {
    let mut gpus = if settings.gpu { discover() } else { Vec::new() };
    if !settings.devices.is_empty() {
        for index in &settings.devices {
            if !gpus.iter().any(|gpu| gpu.index == *index) {
                bail!("GPU{index} does not exist; see --list-devices");
            }
        }
        gpus.retain(|gpu| settings.devices.contains(&gpu.index));
    }
    let gpus: Vec<_> = gpus
        .into_iter()
        .enumerate()
        .map(|(position, gpu)| {
            let order = gpu.order(settings.backend, settings.fallback);
            (gpu, order, settings.gpu_tuning(position))
        })
        .collect();
    let threads = if settings.cpu {
        cpu_threads(
            settings.threads,
            settings.reserve_threads,
            cores(),
            gpus.len(),
        )
    } else {
        0
    };
    if gpus.is_empty() && !settings.cpu {
        bail!("no GPU found and CPU mining is disabled");
    }
    if gpus.is_empty() && settings.gpu {
        tracing::warn!("no GPU found, mining on the CPU only");
    }
    for (gpu, order, _) in &gpus {
        if let Some(api) = order.first() {
            tracing::info!("{}, {api}", gpu.describe());
        }
    }
    let cpu = cpu_name();
    if threads > 0 {
        tracing::info!("{cpu}, {threads} of {} threads", cores());
    }
    Ok(Plan {
        cpu,
        threads: (0..threads)
            .map(|thread| settings.cpu_tuning(thread))
            .collect(),
        gpus,
        light: settings.tenq_mode == TenQMode::Light,
        gpu_duty_cycle: settings.gpu_duty_cycle,
    })
}

impl Plan {
    pub(crate) fn units(&self) -> Vec<(String, Option<Pci>, bool)> {
        let cpu = (!self.threads.is_empty()).then(|| (self.cpu.clone(), None, false));
        self.gpus
            .iter()
            .map(|(gpu, _, _)| (format!("GPU{} {}", gpu.index, gpu.name), gpu.pci, true))
            .chain(cpu)
            .collect()
    }
}

pub(crate) fn start(
    plan: Plan,
    work: &Arc<Work>,
    solutions: &SolutionSender,
    stats: &Arc<Stats>,
) -> Result<()> {
    let cpu_unit = plan.gpus.len();
    let light = plan.light;
    let duty_cycle = plan.gpu_duty_cycle;
    for (position, (gpu, order, tuning)) in plan.gpus.into_iter().enumerate() {
        let context = (Arc::clone(work), solutions.clone(), Arc::clone(stats));
        std::thread::Builder::new()
            .name(format!("gpu-{}", gpu.index))
            .spawn(move || gpu::run(gpu, order, tuning, position, light, duty_cycle, context))?;
    }
    for (thread, tuning) in plan.threads.into_iter().enumerate() {
        let context = (Arc::clone(work), solutions.clone(), Arc::clone(stats));
        std::thread::Builder::new()
            .name(format!("cpu-{thread}"))
            .spawn(move || cpu::run(thread as u32, cpu_unit, tuning, context))?;
    }
    Ok(())
}

type Context = (Arc<Work>, SolutionSender, Arc<Stats>);

fn deliver(solutions: &SolutionSender, solution: Solution) {
    if let Err(mpsc::error::TrySendError::Full(solution)) = solutions.try_send(solution) {
        dropped(u64::from(solution.block), u64::from(!solution.block));
    }
}

pub(crate) fn dropped(blocks: u64, shares: u64) {
    static BLOCKS: Mutex<(u64, Option<Instant>)> = Mutex::new((0, None));
    static SHARES: Mutex<(u64, Option<Instant>)> = Mutex::new((0, None));
    if let Some(count) = drop_count(&BLOCKS, blocks) {
        tracing::warn!("{count} block candidates skipped by local processing or submission limits");
    }
    if let Some(count) = drop_count(&SHARES, shares) {
        tracing::debug!("{count} shares skipped by local processing or submission limits");
    }
}

fn drop_count(counter: &Mutex<(u64, Option<Instant>)>, count: u64) -> Option<u64> {
    if count == 0 {
        return None;
    }
    let mut drops = counter.lock().ok()?;
    drops.0 = drops.0.saturating_add(count);
    if drops.1.is_some_and(|last| last.elapsed() < DROP_REPORT) {
        return None;
    }
    drops.1 = Some(Instant::now());
    Some(std::mem::take(&mut drops.0))
}

#[cfg(test)]
#[path = "../tests/devices.rs"]
mod tests;
