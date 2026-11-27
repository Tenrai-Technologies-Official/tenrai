use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

/// Hwmon temperature and powercap energy; other systems offer neither without a driver.
pub(super) struct CpuSensors {
    temperature: Option<PathBuf>,
    energy: Option<Energy>,
}

struct Energy {
    counter: PathBuf,
    range: u64,
    last: Option<(u64, Instant)>,
}

impl CpuSensors {
    pub(super) fn find() -> Self {
        if cfg!(target_os = "linux") {
            Self::under(Path::new("/sys/class"))
        } else {
            Self {
                temperature: None,
                energy: None,
            }
        }
    }

    fn under(class: &Path) -> Self {
        Self {
            temperature: temperature_input(&class.join("hwmon")),
            energy: Energy::find(&class.join("powercap")),
        }
    }

    pub(super) fn available(&self) -> bool {
        self.temperature.is_some() || self.energy.is_some()
    }

    /// Degrees Celsius and watts.
    pub(super) fn read(&mut self) -> (Option<u32>, Option<u32>) {
        let temperature = self
            .temperature
            .as_deref()
            .and_then(read_number)
            .and_then(|millidegrees| u32::try_from(millidegrees / 1_000).ok());
        let power = self
            .energy
            .as_mut()
            .and_then(|energy| energy.watts(Instant::now()));
        (temperature, power)
    }
}

/// Tdie where the driver tells it apart from Tctl, the package on Intel, the first input elsewhere.
fn temperature_input(hwmon: &Path) -> Option<PathBuf> {
    let mut devices = fs::read_dir(hwmon)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    devices.sort();
    devices.iter().find_map(|device| {
        let name = fs::read_to_string(device.join("name")).ok()?;
        let preferred: &[&str] = match name.trim() {
            "k10temp" | "zenpower" => &["Tdie", "Tctl"],
            "coretemp" => &["Package id 0"],
            "cpu_thermal" | "cpu-thermal" | "soc_thermal" => &[],
            _ => return None,
        };
        labelled_input(device, preferred)
    })
}

fn labelled_input(device: &Path, preferred: &[&str]) -> Option<PathBuf> {
    let inputs = (1..=32)
        .map(|index| {
            let label =
                fs::read_to_string(device.join(format!("temp{index}_label"))).unwrap_or_default();
            (
                label.trim().to_owned(),
                device.join(format!("temp{index}_input")),
            )
        })
        .filter(|(_, input)| input.is_file())
        .collect::<Vec<_>>();
    preferred
        .iter()
        .find_map(|wanted| inputs.iter().find(|(label, _)| label == wanted))
        .or_else(|| inputs.first())
        .map(|(_, input)| input.clone())
}

impl Energy {
    /// The package domain; the kernel lets only root read it unless the system grants more.
    fn find(powercap: &Path) -> Option<Self> {
        let mut zones = fs::read_dir(powercap)
            .ok()?
            .flatten()
            .map(|entry| entry.path())
            .collect::<Vec<_>>();
        zones.sort();
        let zone = zones.into_iter().find(|zone| {
            fs::read_to_string(zone.join("name")).is_ok_and(|name| name.trim() == "package-0")
        })?;
        let counter = zone.join("energy_uj");
        read_number(&counter)?;
        Some(Self {
            counter,
            range: read_number(&zone.join("max_energy_range_uj")).unwrap_or(u64::MAX),
            last: None,
        })
    }

    /// Microjoules over microseconds since the last reading; the counter wraps at its range.
    fn watts(&mut self, now: Instant) -> Option<u32> {
        let energy = read_number(&self.counter)?;
        let (before, then) = self.last.replace((energy, now))?;
        let micros = now.checked_duration_since(then)?.as_micros();
        if micros == 0 {
            return None;
        }
        let spent = match energy.checked_sub(before) {
            Some(spent) => spent,
            None => self.range.checked_sub(before)?.saturating_add(energy),
        };
        u32::try_from(u128::from(spent) / micros).ok()
    }
}

fn read_number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
#[path = "../tests/cpu_sensors.rs"]
mod tests;
