use super::*;

fn gpu(opencl: bool, opencl3: bool, cuda: bool) -> Gpu {
    Gpu {
        index: 0,
        name: "Test".into(),
        memory: 8 << 30,
        pci: Some(Pci { bus: 1, device: 0 }),
        opencl: opencl.then_some(0),
        subgroups: opencl3.then_some(Api::OpenCl3),
        cuda: cuda.then_some(0),
        nvrtc: false,
    }
}

#[test]
fn pci_addresses_use_the_sysfs_and_nvml_form() {
    assert_eq!(Pci { bus: 10, device: 0 }.to_string(), "0000:0a:00.0");
}

#[test]
fn a_gpu_reports_the_apis_it_was_found_with() {
    assert_eq!(gpu(true, false, false).apis(), vec![Api::OpenCl12]);
    assert_eq!(
        gpu(true, true, true).apis(),
        vec![Api::OpenCl3, Api::OpenCl12, Api::Cuda]
    );
    assert_eq!(gpu(false, false, true).apis(), vec![Api::Cuda]);
    assert_eq!(
        gpu(true, false, false).describe(),
        "GPU0 Test, 8.0 GiB, bus 01"
    );
}

#[test]
fn auto_takes_opencl_3_0_only_where_the_driver_has_what_it_needs() {
    assert_eq!(
        gpu(true, true, true).order(GpuBackend::Auto, true),
        vec![Api::OpenCl3, Api::OpenCl12, Api::Cuda]
    );
    assert_eq!(
        gpu(true, false, true).order(GpuBackend::Auto, true),
        vec![Api::OpenCl12, Api::Cuda]
    );
    assert_eq!(
        gpu(false, false, true).order(GpuBackend::Auto, true),
        vec![Api::Cuda]
    );
}

#[test]
fn auto_takes_the_sub_group_kernel_on_opencl_2_where_3_0_is_missing() {
    let amd = Gpu {
        subgroups: Some(Api::OpenCl2),
        ..gpu(true, false, false)
    };
    assert_eq!(amd.apis(), vec![Api::OpenCl2, Api::OpenCl12]);
    assert_eq!(
        amd.order(GpuBackend::Auto, true),
        vec![Api::OpenCl2, Api::OpenCl12]
    );
    assert_eq!(
        amd.order(GpuBackend::OpenCl30, true),
        vec![Api::OpenCl2, Api::OpenCl12]
    );
    assert_eq!(Api::OpenCl2.to_string(), "OpenCL 2.0");
}

#[test]
fn auto_starts_with_cuda_where_nvrtc_is_installed() {
    let nvidia = Gpu {
        nvrtc: true,
        ..gpu(true, false, true)
    };
    assert_eq!(
        nvidia.order(GpuBackend::Auto, true),
        vec![Api::Cuda, Api::OpenCl12]
    );
    assert_eq!(
        nvidia.order(GpuBackend::OpenCl12, true),
        vec![Api::OpenCl12, Api::Cuda]
    );
    let other = Gpu {
        nvrtc: true,
        ..gpu(true, true, false)
    };
    assert_eq!(
        other.order(GpuBackend::Auto, true),
        vec![Api::OpenCl3, Api::OpenCl12]
    );
}

#[test]
fn a_chosen_backend_starts_first_and_falls_back_unless_told_not_to() {
    let nvidia = gpu(true, false, true);
    assert_eq!(
        nvidia.order(GpuBackend::Cuda, true),
        vec![Api::Cuda, Api::OpenCl12]
    );
    assert_eq!(nvidia.order(GpuBackend::Cuda, false), vec![Api::Cuda]);
    assert_eq!(
        gpu(true, true, true).order(GpuBackend::OpenCl12, true),
        vec![Api::OpenCl12, Api::Cuda]
    );
    assert_eq!(
        nvidia.order(GpuBackend::OpenCl30, true),
        vec![Api::OpenCl3, Api::OpenCl12, Api::Cuda]
    );
    assert_eq!(
        gpu(true, false, false).order(GpuBackend::Cuda, true),
        vec![Api::OpenCl12]
    );
    assert_eq!(
        gpu(true, true, true).order(GpuBackend::Auto, false),
        vec![Api::OpenCl3]
    );
}

#[test]
fn one_thread_feeds_up_to_three_gpus() {
    assert_eq!([0, 1, 3, 4, 8].map(default_reserve), [0, 1, 1, 2, 2]);
}

#[test]
fn the_cpu_mines_on_two_threads_unless_told_otherwise() {
    assert_eq!(cpu_threads(None, None, 12, 1), 2);
    assert_eq!(cpu_threads(None, None, 12, 0), 2);
    assert_eq!(cpu_threads(None, None, 2, 1), 1);
    assert_eq!(cpu_threads(None, None, 1, 0), 1);
    assert_eq!(cpu_threads(Some(Threads::Count(7)), None, 12, 1), 7);
    assert_eq!(cpu_threads(Some(Threads::All), None, 12, 1), 11);
    assert_eq!(cpu_threads(Some(Threads::All), None, 12, 4), 10);
    assert_eq!(cpu_threads(Some(Threads::All), None, 12, 0), 12);
    assert_eq!(cpu_threads(None, Some(0), 12, 1), 12);
    assert_eq!(cpu_threads(None, Some(3), 12, 1), 9);
    assert_eq!(cpu_threads(None, Some(40), 12, 1), 1);
}
