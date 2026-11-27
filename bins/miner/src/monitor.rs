use crate::{devices::Pci, stats::Stats};
use cpu::CpuSensors;
use nvml_wrapper::{Nvml, enum_wrappers::device::TemperatureSensor};
use std::{sync::Arc, time::Duration};

mod cpu;

const INTERVAL: Duration = Duration::from_secs(5);
const RESUME_MARGIN: u32 = 5;

type Sensors = (Option<u32>, Option<u32>, Option<u32>);

pub(crate) fn start(stats: Arc<Stats>, temp_limit: Option<u32>) -> std::io::Result<()> {
    let cpu = CpuSensors::find();
    let gpus = stats.units().iter().any(|unit| unit.pci().is_some());
    let cpus = cpu.available() && stats.units().iter().any(|unit| !unit.gpu());
    if gpus || cpus {
        std::thread::Builder::new()
            .name("monitor".into())
            .spawn(move || run(&stats, temp_limit, cpu))?;
    }
    Ok(())
}

fn run(stats: &Stats, temp_limit: Option<u32>, mut cpu: CpuSensors) {
    let nvml = Nvml::init().ok();
    loop {
        let (cpu_temperature, cpu_power) = cpu.read();
        for unit in stats.units() {
            let Some(pci) = unit.pci() else {
                if !unit.gpu() {
                    unit.set_sensors(cpu_temperature, None, cpu_power);
                }
                continue;
            };
            let (temperature, fan, power) = nvml
                .as_ref()
                .and_then(|nvml| nvidia(nvml, pci))
                .or_else(|| amd(pci))
                .unwrap_or_default();
            unit.set_sensors(temperature, fan, power);
            let (Some(limit), Some(temperature)) = (temp_limit, temperature) else {
                continue;
            };
            if !unit.paused() && temperature >= limit {
                unit.set_paused(true);
                tracing::warn!("{} reached {temperature}C, pausing", unit.name());
            } else if unit.paused() && temperature + RESUME_MARGIN <= limit {
                unit.set_paused(false);
                tracing::info!("{} cooled to {temperature}C, resuming", unit.name());
            }
        }
        std::thread::sleep(INTERVAL);
    }
}

fn nvidia(nvml: &Nvml, pci: Pci) -> Option<Sensors> {
    let device = nvml.device_by_pci_bus_id(pci.to_string()).ok()?;
    Some((
        device.temperature(TemperatureSensor::Gpu).ok(),
        device.fan_speed(0).ok(),
        device
            .power_usage()
            .ok()
            .map(|milliwatts| milliwatts / 1000),
    ))
}

#[cfg(target_os = "linux")]
fn amd(pci: Pci) -> Option<Sensors> {
    let hwmon = std::fs::read_dir(format!("/sys/bus/pci/devices/{pci}/hwmon"))
        .ok()?
        .flatten()
        .next()?
        .path();
    let read = |name: &str| -> Option<u64> {
        std::fs::read_to_string(hwmon.join(name))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((
        read("temp1_input").map(|millidegrees| (millidegrees / 1000) as u32),
        read("pwm1").map(|duty| (duty * 100 / 255) as u32),
        read("power1_average").map(|microwatts| (microwatts / 1_000_000) as u32),
    ))
}

#[cfg(not(target_os = "linux"))]
fn amd(_pci: Pci) -> Option<Sensors> {
    None
}
