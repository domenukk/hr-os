//! IEEE 1275 Flattened DeviceTree (`/pci`) host bridge discovery for AArch64 (`crosvm` / AVF / QEMU).
//!
//! Dynamically resolves `pci-host-cam-generic` (Android 13 `0x0001_0000`, Android 17 `0x2E00_0000`)
//! and `pci-host-ecam-generic` (QEMU `virt` `0x3F00_0000` / `0x4010_0000_00`) directly from the
//! boot FDT passed in `x0`, mapping the config aperture via `map_kernel_mmio_range`.

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

const FDT_MAGIC: u32 = 0xD00D_FEED;
const FDT_HEADER_BYTES: usize = 40;
const FDT_MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
const REG_PROP_BYTES_64: usize = 16;

const COMPAT_CAM: &[u8] = b"pci-host-cam-generic";
const COMPAT_ECAM: &[u8] = b"pci-host-ecam-generic";
const PROP_COMPATIBLE: &[u8] = b"compatible";
const PROP_REG: &[u8] = b"reg";

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const LEGACY_CROSVM_PCI_CAM_BASE: u64 = 0x0001_0000;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const LEGACY_CROSVM_PCI_CAM_LEN: u64 = 0x0100_0000;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const PCI_PROBE_UNRESOLVED: u8 = 0;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const PCI_PROBE_CAM: u8 = 1;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const PCI_PROBE_ECAM: u8 = 2;

/// PCI configuration space access mechanism discovered from FDT `compatible`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciConfigKind {
    /// `pci-host-cam-generic`: 256-byte config space per function (`bus<<16 | dev<<11 | fn<<8`).
    Cam,
    /// `pci-host-ecam-generic`: 4 KiB config space per function (`bus<<20 | dev<<15 | fn<<12`).
    Ecam,
}

impl PciConfigKind {
    /// Computes the byte offset within the PCI config aperture for `(bus, dev, func, reg)`.
    #[inline]
    pub const fn bdf_offset(self, bus: u8, dev: u8, func: u8, reg: u8) -> u64 {
        let aligned = (reg & 0xFC) as u64;
        match self {
            Self::Cam => {
                ((bus as u64) << 16) | ((dev as u64) << 11) | ((func as u64) << 8) | aligned
            }
            Self::Ecam => {
                ((bus as u64) << 20) | ((dev as u64) << 15) | ((func as u64) << 12) | aligned
            }
        }
    }
}

/// Discovered FDT PCI host controller config-space window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdtPciHostWindow {
    pub cfg_phys: u64,
    pub cfg_size: u64,
    pub kind: PciConfigKind,
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = buf.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_be_u64(buf: &[u8], off: usize) -> Option<u64> {
    let hi = u64::from(read_be_u32(buf, off)?);
    let lo = u64::from(read_be_u32(buf, off.checked_add(4)?)?);
    Some((hi << 32) | lo)
}

#[inline]
fn align4(val: usize) -> Option<usize> {
    val.checked_add(3).map(|v| v & !3usize)
}

fn cstr_bytes(buf: &[u8], start: usize) -> Option<&[u8]> {
    let tail = buf.get(start..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

fn stringlist_classify_pci(raw: &[u8]) -> Option<PciConfigKind> {
    for entry in raw.split(|&b| b == 0) {
        if entry == COMPAT_ECAM {
            return Some(PciConfigKind::Ecam);
        }
        if entry == COMPAT_CAM {
            return Some(PciConfigKind::Cam);
        }
    }
    None
}

/// Parses an IEEE 1275 Flattened DeviceTree blob to locate the primary PCI CAM/ECAM host window.
pub fn parse_fdt_pci_host(dtb: &[u8]) -> Option<FdtPciHostWindow> {
    if dtb.len() < FDT_HEADER_BYTES || read_be_u32(dtb, 0)? != FDT_MAGIC {
        return None;
    }
    let total_size = read_be_u32(dtb, 4)? as usize;
    let off_struct = read_be_u32(dtb, 8)? as usize;
    let off_strings = read_be_u32(dtb, 12)? as usize;
    let size_strings = read_be_u32(dtb, 32)? as usize;
    let size_struct = read_be_u32(dtb, 36)? as usize;
    if total_size < FDT_HEADER_BYTES || total_size > dtb.len().min(FDT_MAX_TOTAL_BYTES) {
        return None;
    }
    let struct_end = off_struct.checked_add(size_struct)?.min(total_size);
    let strings_end = off_strings.checked_add(size_strings)?.min(total_size);
    let strings = dtb.get(off_strings..strings_end)?;

    let mut pos = off_struct;
    let mut depth: usize = 0;
    let mut pci_depth: Option<usize> = None;
    let mut node_kind: Option<PciConfigKind> = None;
    let mut node_reg: Option<(u64, u64)> = None;

    while pos < struct_end {
        let tok = read_be_u32(dtb, pos)?;
        pos = pos.checked_add(4)?;
        match tok {
            FDT_BEGIN_NODE => {
                let name = cstr_bytes(dtb, pos)?;
                pos = align4(pos.checked_add(name.len())?.checked_add(1)?)?;
                depth = depth.checked_add(1)?;
                if depth == 2
                    && (name == b"pci" || name.starts_with(b"pci@") || name.starts_with(b"pcie@"))
                {
                    pci_depth = Some(depth);
                    node_kind = None;
                    node_reg = None;
                }
            }
            FDT_END_NODE => {
                if pci_depth == Some(depth) {
                    if let (Some(kind), Some((cfg_phys, cfg_size))) = (node_kind, node_reg) {
                        if cfg_phys != 0 && cfg_size >= 0x1000 {
                            return Some(FdtPciHostWindow {
                                cfg_phys,
                                cfg_size,
                                kind,
                            });
                        }
                    }
                    pci_depth = None;
                }
                depth = depth.saturating_sub(1);
            }
            FDT_PROP => {
                let prop_len = read_be_u32(dtb, pos)? as usize;
                let name_off = read_be_u32(dtb, pos.checked_add(4)?)? as usize;
                pos = pos.checked_add(8)?;
                let val_end = pos.checked_add(prop_len)?;
                let val = dtb.get(pos..val_end)?;
                pos = align4(val_end)?;
                if pci_depth == Some(depth) {
                    let pname = cstr_bytes(strings, name_off)?;
                    if pname == PROP_COMPATIBLE {
                        if let Some(k) = stringlist_classify_pci(val) {
                            node_kind = Some(k);
                        }
                    } else if pname == PROP_REG && val.len() >= REG_PROP_BYTES_64 {
                        let base = read_be_u64(val, 0)?;
                        let size = read_be_u64(val, 8)?;
                        node_reg = Some((base, size));
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => return None,
        }
    }
    None
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
static AVF_PCI_CFG_VA: AtomicU64 = AtomicU64::new(0);
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
static AVF_PCI_CFG_MODE: AtomicU8 = AtomicU8::new(PCI_PROBE_UNRESOLVED);

/// Resolves and maps the active AVF / `crosvm` PCI config aperture from the boot FDT (cached).
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
pub(crate) unsafe fn resolve_avf_pci_cfg() -> (u64, PciConfigKind) {
    let cached_mode = AVF_PCI_CFG_MODE.load(Ordering::Acquire);
    if cached_mode != PCI_PROBE_UNRESOLVED {
        let kind = if cached_mode == PCI_PROBE_ECAM {
            PciConfigKind::Ecam
        } else {
            PciConfigKind::Cam
        };
        return (AVF_PCI_CFG_VA.load(Ordering::Acquire), kind);
    }

    let mut discovered: Option<FdtPciHostWindow> = None;
    let fdt_pa = super::avf_fdt_phys();
    if fdt_pa >= super::AVF_RAM_BASE as u64 && fdt_pa.checked_add(FDT_HEADER_BYTES as u64).is_some()
    {
        let hdr = core::slice::from_raw_parts(fdt_pa as *const u8, FDT_HEADER_BYTES);
        if read_be_u32(hdr, 0) == Some(FDT_MAGIC) {
            if let Some(raw_len) = read_be_u32(hdr, 4) {
                let len = raw_len as usize;
                if (FDT_HEADER_BYTES..=FDT_MAX_TOTAL_BYTES).contains(&len) {
                    let blob = core::slice::from_raw_parts(fdt_pa as *const u8, len);
                    discovered = parse_fdt_pci_host(blob);
                }
            }
        }
    }

    let win = match discovered {
        Some(w) => w,
        None => FdtPciHostWindow {
            cfg_phys: LEGACY_CROSVM_PCI_CAM_BASE,
            cfg_size: LEGACY_CROSVM_PCI_CAM_LEN,
            kind: PciConfigKind::Cam,
        },
    };
    let va = match crate::paging::mmio_dma::map_kernel_mmio_range(
        win.cfg_phys,
        win.cfg_size.min(LEGACY_CROSVM_PCI_CAM_LEN),
    ) {
        Some(mapped) => mapped,
        None => win.cfg_phys,
    };
    let mode = match win.kind {
        PciConfigKind::Cam => PCI_PROBE_CAM,
        PciConfigKind::Ecam => PCI_PROBE_ECAM,
    };
    AVF_PCI_CFG_VA.store(va, Ordering::Release);
    AVF_PCI_CFG_MODE.store(mode, Ordering::Release);
    (va, win.kind)
}

/// Computes the mapped EL1 Device-nGnRnE virtual address for a PCI config register on AVF.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
#[inline]
pub(crate) unsafe fn avf_pci_cfg_addr(bus: u8, dev: u8, func: u8, offset: u8) -> u64 {
    let (base_va, kind) = resolve_avf_pci_cfg();
    base_va + kind.bdf_offset(bus, dev, func, offset)
}
