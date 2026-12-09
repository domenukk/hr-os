//! 🐧 Host OS Subsystem — Native Linux runner & Host HAL integration.
//!
//! Provides the Host OS Runner executing HR-OS kernel bundles and applications
//! directly as a native Linux process with simulated flat physical memory,
//! monotonic timer ticks, host networking, host graphics/input, and terminal console I/O.

pub mod gfx;
pub mod net;
pub mod runner;

pub use gfx::*;
pub use net::*;
pub use runner::{
    cmd_host_run, cmd_test_host, run_host_os, HostConsoleState, HostMemory, HostOsConfig,
    HostOsRunner, HostOsStats,
};

/// Initialize Host OS subsystem and register host bridge functions.
pub fn init() {
    gfx::register_host_gfx_bridge();
    net::register_host_net_bridge();
    runner::HostOsRunner::register_default_bridge();
}
