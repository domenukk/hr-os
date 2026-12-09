//! HR-OS host simulator, hardware abstraction traits, and nested-virtualization models
//! for ARMv8.4-A (`FEAT_NV` / `FEAT_NV2`) and x86-64 (`VMX` / `EPT`).

extern crate alloc;

pub mod arm_nv;
pub mod host_os;
pub mod virt;
pub mod x86_nv;
