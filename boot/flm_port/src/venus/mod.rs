//! Bare-metal HR-OS VirtIO-GPU Venus `gpu_compute::ComputeDevice` runtime with automatic
//! `flm_ops::CpuDevice` fallback.
//!
//! Speaks the `VK_MESA_venus_protocol` wire format directly over HR-OS's Ring-3 `HROS_SYS_GPU_*`
//! syscalls (`CREATE_CTX`, `IMPORT_VMO`, `MAP_BLOB`, `UNMAP_BLOB`, `SUBMIT`, `WAIT_FENCE`,
//! `DESTROY`), reusing 100% of `flm-ops` pre-baked SPIR-V shaders, `wgsl-tmpl` templates, and
//! `gpu_compute` (`naga`) WGSL reflection/compilation with zero HR-OS code inside `ferrisLM`.

pub mod device;
pub mod ring;
pub mod syscalls;
pub mod wire;

use std::sync::Arc;

use flm_ops::CpuDevice;
use gpu_compute::ComputeDevice;

pub use device::{HrosVenusDevice, VenusInitReport};
pub use syscalls::{HrosSyscallTransport, VenusSyscallError, VenusTransport};

/// Outcome of probing HR-OS compute device selection.
#[derive(Debug)]
pub enum DeviceSelectionOutcome {
    /// VirtIO-GPU Venus initialized on the physical host GPU.
    Venus(VenusInitReport),
    /// Non-Venus platform (`VGA`, `2D`, `Virgl`, or Linux host tests); running on `CpuDevice`.
    CpuFallback,
    /// VirtIO-GPU Venus was detected by the kernel, but user-space Venus setup failed.
    VenusInitError(String),
}

/// Probes HR-OS Ring-3 GPU capabilities and returns [`HrosVenusDevice`] when an active
/// VirtIO-GPU Venus context is present, falling back cleanly to [`CpuDevice`] on non-Venus
/// platforms while surfacing explicit initialization errors if Venus is active but fails.
#[must_use]
pub fn select_hros_device() -> (Arc<dyn ComputeDevice>, DeviceSelectionOutcome) {
    match HrosVenusDevice::try_new_default() {
        Ok((dev, report)) => (dev, DeviceSelectionOutcome::Venus(report)),
        Err(ring::VenusRingError::Syscall(
            VenusSyscallError::NotVenusBackend(_)
            | VenusSyscallError::KernelErrno {
                op: "HROS_SYS_GPU_INFO",
                ..
            },
        )) => (
            Arc::new(CpuDevice::new()),
            DeviceSelectionOutcome::CpuFallback,
        ),
        Err(err) => (
            Arc::new(CpuDevice::new()),
            DeviceSelectionOutcome::VenusInitError(err.to_string()),
        ),
    }
}
