use super::*;
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

static SERIAL: AtomicU32 = AtomicU32::new(0);

fn class() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "tenrai-cpu-sensors-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&path);
    path
}

fn write(path: &Path, value: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("{value}\n")).unwrap();
}

fn sensor(class: &Path, device: &str, name: &str, inputs: &[(u32, &str, u64)]) {
    let device = class.join("hwmon").join(device);
    write(&device.join("name"), name);
    for (index, label, millidegrees) in inputs {
        if !label.is_empty() {
            write(&device.join(format!("temp{index}_label")), label);
        }
        write(
            &device.join(format!("temp{index}_input")),
            &millidegrees.to_string(),
        );
    }
}

#[test]
fn the_ryzen_control_temperature_is_found_among_other_sensors() {
    let class = class();
    sensor(&class, "hwmon0", "nvme", &[(1, "Composite", 40_000)]);
    sensor(
        &class,
        "hwmon1",
        "k10temp",
        &[(1, "Tctl", 61_500), (3, "Tccd1", 58_000)],
    );
    let mut sensors = CpuSensors::under(&class);
    assert!(sensors.available());
    assert_eq!(sensors.read(), (Some(61), None));
    let _ = fs::remove_dir_all(&class);
}

#[test]
fn tdie_wins_over_an_offset_tctl_and_intel_reads_its_package() {
    let class = class();
    sensor(
        &class,
        "hwmon2",
        "k10temp",
        &[(1, "Tctl", 81_000), (2, "Tdie", 61_000)],
    );
    assert_eq!(CpuSensors::under(&class).read().0, Some(61));
    let _ = fs::remove_dir_all(&class);

    let class = self::class();
    sensor(
        &class,
        "hwmon4",
        "coretemp",
        &[(1, "Package id 0", 55_000), (2, "Core 0", 50_000)],
    );
    assert_eq!(CpuSensors::under(&class).read().0, Some(55));
    let _ = fs::remove_dir_all(&class);
}

#[test]
fn package_power_follows_the_energy_counter_across_its_wrap() {
    let class = class();
    let zone = class.join("powercap").join("intel-rapl-0");
    write(&zone.join("name"), "package-0");
    write(&zone.join("max_energy_range_uj"), "262143328850");
    write(&zone.join("energy_uj"), "262000000000");
    write(
        &class.join("powercap").join("intel-rapl-0-0").join("name"),
        "core",
    );

    let mut energy = Energy::find(&class.join("powercap")).unwrap();
    let start = Instant::now();
    assert_eq!(energy.watts(start), None);

    write(&zone.join("energy_uj"), "262065000000");
    assert_eq!(energy.watts(start + Duration::from_secs(1)), Some(65));

    write(&zone.join("energy_uj"), "51671150");
    assert_eq!(energy.watts(start + Duration::from_secs(3)), Some(65));
    let _ = fs::remove_dir_all(&class);
}

#[test]
fn a_system_without_these_files_shows_nothing() {
    let class = class();
    sensor(&class, "hwmon0", "acpitz", &[(1, "", 27_800)]);
    let mut sensors = CpuSensors::under(&class);
    assert!(!sensors.available());
    assert_eq!(sensors.read(), (None, None));
    let _ = fs::remove_dir_all(&class);
}
