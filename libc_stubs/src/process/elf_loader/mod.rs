//! Authentic ELF64 `PT_LOAD` segment loader, `.bss` zero-initializer, strict target-arch
//! `e_machine` and `PF_X` `e_entry` verification, and W^X Ring-3 page mapping planner.

use alloc::vec::Vec;

use crate::errno_impl::*;

mod ring3_exec;
pub use ring3_exec::*;

pub const ELF64_HEADER_MIN_LEN: usize = 64;
pub const ELF64_PHDR_MIN_SIZE: usize = 56;
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const EI_CLASS_64: u8 = 2;
pub const EI_DATA_LSB: u8 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
#[cfg(target_arch = "x86_64")]
pub const TARGET_ELF_MACHINE: u16 = EM_X86_64;
#[cfg(target_arch = "aarch64")]
pub const TARGET_ELF_MACHINE: u16 = EM_AARCH64;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const TARGET_ELF_MACHINE: u16 = 0;

pub const PT_LOAD: u32 = 1;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_RELRO: u32 = 0x6474_e552;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const PAGE_SIZE: usize = 4096;
pub const MAX_CHILD_PROCS: usize = 32;
pub const MAX_ELF_SEGMENTS: usize = 16;
pub const MAX_ELF_TLS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ELF_TLS_ALIGN: usize = 64 * 1024;
pub const TLS_CANARY_OFFSET: usize = 0x28;
pub const PIE_RING3_LOAD_BASE: u64 = 0x0000_0040_0000_0000;
pub const USER_TLS_REGION_BASE: u64 = 0x0000_0040_0040_0000;
pub use libhr_common::kernel_layout::{MEM_BUDDY_METADATA, MEM_USER_PML4_POOL};
pub const USER_STACK_TOP: u64 = 0x007F_F000;
/// Guarded Ring-3 / EL0 user stack size: 64 × 4 KiB = 256 KiB.
pub const USER_STACK_PAGES: usize = 64;
pub const USER_STACK_BYTES: usize = USER_STACK_PAGES * PAGE_SIZE;
pub const USER_GUARD_VADDR: i64 =
    (USER_STACK_TOP - (USER_STACK_BYTES as u64) - (PAGE_SIZE as u64)) as i64;
/// 64-byte 16-byte-aligned SysV initial stack frame containing zeroed `argc`, `argv`, `envp`, `auxv`.
pub const SYSV_INIT_STACK_FRAME_BYTES: usize = 64;
/// Initial 16-byte-aligned `%rsp`/`sp` (`0x007F_EFC0`) passed to Ring-3 `_start`.
pub const INITIAL_USER_RSP: u64 = USER_STACK_TOP - (SYSV_INIT_STACK_FRAME_BYTES as u64);
/// High canonical / AArch64 `L1[256]` 256 KiB user stack layout when low `< 8 MiB` is unavailable.
pub const HIGH_USER_STACK_TOP: u64 = 0x0000_0040_0024_0000;
pub const HIGH_USER_STACK_BOTTOM: u64 = HIGH_USER_STACK_TOP - (USER_STACK_BYTES as u64);
pub const HIGH_USER_GUARD_VADDR: i64 = (HIGH_USER_STACK_BOTTOM - (PAGE_SIZE as u64)) as i64;
pub const HIGH_INITIAL_USER_RSP: u64 = HIGH_USER_STACK_TOP - (SYSV_INIT_STACK_FRAME_BYTES as u64);
/// Dedicated 32 KiB per-child Ring-0 kernel stack capacity (above a 4 KiB `PROT_NONE` guard page).
pub const RING3_KERNEL_STACK_BYTES: usize = 32 * 1024;
pub const RING3_KERNEL_STACK_GUARD_BYTES: usize = PAGE_SIZE;
pub const RING3_KERNEL_STACK_TOTAL_BYTES: usize =
    RING3_KERNEL_STACK_GUARD_BYTES + RING3_KERNEL_STACK_BYTES;

pub const PTE_NX_FLAG: i64 = 1i64 << 63;
pub const PTE_USER_RX: i64 = 5;
pub const PTE_USER_RO: i64 = 5 | PTE_NX_FLAG;
pub const PTE_USER_RW: i64 = 7 | PTE_NX_FLAG;

const _: () = {
    assert!((INITIAL_USER_RSP & 0xF) == 0);
    assert!((HIGH_INITIAL_USER_RSP & 0xF) == 0);
    assert!(USER_STACK_PAGES >= 64);
    assert!(USER_GUARD_VADDR >= 0x0040_0000);
    assert!(RING3_KERNEL_STACK_BYTES == 8 * PAGE_SIZE);
    assert!(SYSV_INIT_STACK_FRAME_BYTES >= 40);
};

pub const MAX_ELF_IMAGE_SPAN: usize = 256 * 1024 * 1024;
const MIN_ELF_IMAGE_SPAN: usize = 64;
pub const MAX_SPAWN_BINARY_BYTES: usize = 256 * 1024 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Elf64SegmentDesc {
    pub rel_offset: usize,
    pub mem_size: usize,
    pub flags: u32,
}

pub const EMPTY_ELF_SEGMENT: Elf64SegmentDesc = Elf64SegmentDesc {
    rel_offset: 0,
    mem_size: 0,
    flags: 0,
};

/// Parsed `PT_TLS` (`p_type == 7`) template descriptor for Variant-II TLS initialization.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Elf64TlsInfo {
    pub vaddr: u64,
    pub file_offset: usize,
    pub filesz: usize,
    pub memsz: usize,
    pub align: usize,
}

/// Parsed `PT_GNU_RELRO` (`p_type == 0x6474e552`) read-only-after-relocation span.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Elf64RelroInfo {
    pub vaddr: u64,
    pub memsz: usize,
}

/// Computed Variant-II TLS mapping geometry (`fs:0` self-pointer + `fs:0x28` stack canary + `.tdata`/`.tbss`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ring3TlsLayout {
    pub region_va: u64,
    pub tp_va: u64,
    pub tdata_va: u64,
    pub tdata_len: usize,
    pub tls_memsz: usize,
    pub tls_align: usize,
    pub total_pages: usize,
}

/// Single 4 KiB page mapping entry decoupling the Ring-3 target VA from the kernel staging offset.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ring3PageMapping {
    pub target_va: u64,
    pub staging_offset: usize,
    pub pte_flags: i64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Elf64LoadInfo {
    pub e_type: u16,
    pub entry_point: u64,
    pub phnum: u16,
    pub load_segments: u16,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub tls: Option<Elf64TlsInfo>,
    pub relro: Option<Elf64RelroInfo>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Elf64LoadedImage {
    pub info: Elf64LoadInfo,
    pub raw_alloc: *mut u8,
    pub image_base: *mut u8,
    pub image_size: usize,
    pub mapped_entry: usize,
    pub text_prot: u32,
    pub data_prot: u32,
    pub segments: [Elf64SegmentDesc; MAX_ELF_SEGMENTS],
    pub segment_count: usize,
}

#[inline]
pub(super) fn read_u16_le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
pub(super) fn read_u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
pub(super) fn read_u64_le(b: &[u8], o: usize) -> u64 {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(arr)
}

#[inline]
const fn user_canonical_vaddr_ceiling(machine: u16) -> u64 {
    if machine == EM_AARCH64 {
        1u64 << 48
    } else {
        1u64 << 47
    }
}

/// Writes a 16-byte-aligned SysV initial user stack frame (`argc = 0`, `argv[0] = NULL`,
/// `envp[0] = NULL`, `auxv[0] = {AT_NULL, 0}`) below `stack_top` and returns the initial `%rsp`.
///
/// # Safety
/// The `SYSV_INIT_STACK_FRAME_BYTES` bytes immediately below `stack_top & !0xF` must be writable.
#[inline]
pub unsafe fn init_sysv_empty_user_stack(stack_top: *mut u8) -> usize {
    let aligned_top = (stack_top as usize) & !0xFusize;
    let rsp = aligned_top - SYSV_INIT_STACK_FRAME_BYTES;
    core::ptr::write_bytes(rsp as *mut u8, 0, SYSV_INIT_STACK_FRAME_BYTES);
    rsp
}

/// Returns `true` iff `entry_rel` falls strictly inside an executable (`PF_X`) loaded segment.
#[inline]
pub fn is_entry_in_executable_segment(
    segments: &[Elf64SegmentDesc],
    entry_rel: usize,
    image_size: usize,
) -> bool {
    if entry_rel >= image_size {
        return false;
    }
    for seg in segments {
        if (seg.flags & PF_X) != 0 && (seg.flags & PF_W) == 0 && seg.mem_size > 0 {
            if let Some(seg_end) = seg.rel_offset.checked_add(seg.mem_size) {
                if entry_rel >= seg.rel_offset && entry_rel < seg_end && seg_end <= image_size {
                    return true;
                }
            }
        }
    }
    false
}

/// Derives hardware Ring-3 PTE flags strictly from an ELF `PT_LOAD` `p_flags` word.
///
/// Rejects simultaneous `PF_W | PF_X` with `Err(EINVAL)` to enforce strict W^X.
#[inline]
pub fn compute_ring3_segment_page_pte_flags(p_flags: u32) -> Result<i64, i32> {
    if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
        return Err(EINVAL);
    }
    if (p_flags & PF_X) != 0 {
        Ok(PTE_USER_RX)
    } else if (p_flags & PF_W) != 0 {
        Ok(PTE_USER_RW)
    } else {
        Ok(PTE_USER_RO)
    }
}

#[inline]
const fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Computes the Ring-3 / EL0 virtual load base for a loaded ELF64 image.
///
/// Non-PIE `ET_EXEC` images map at their exact ELF page base (`min_vaddr & !0xFFF`) so
/// absolute addresses inside `.text`/`.rodata`/`.data`/`.got` resolve without corruption;
/// PIE `ET_DYN` images map at [`PIE_RING3_LOAD_BASE`].
#[inline]
pub fn compute_ring3_target_base(loaded: &Elf64LoadedImage) -> Result<u64, i32> {
    match loaded.info.e_type {
        ET_EXEC => {
            let base = loaded.info.min_vaddr & !((PAGE_SIZE as u64) - 1);
            if base < (PAGE_SIZE as u64) {
                return Err(EINVAL);
            }
            Ok(base)
        }
        ET_DYN => Ok(PIE_RING3_LOAD_BASE),
        _ => Err(ENOEXEC),
    }
}

/// Computes the Ring-3 / EL0 entry virtual address (`%rip`/`pc`) for a loaded ELF64 image.
#[inline]
pub fn compute_ring3_entry_va(loaded: &Elf64LoadedImage) -> Result<u64, i32> {
    let min_vaddr_page = loaded.info.min_vaddr & !((PAGE_SIZE as u64) - 1);
    match loaded.info.e_type {
        ET_EXEC => Ok(loaded.info.entry_point),
        ET_DYN => {
            let rel = loaded
                .info
                .entry_point
                .checked_sub(min_vaddr_page)
                .ok_or(ENOEXEC)?;
            PIE_RING3_LOAD_BASE.checked_add(rel).ok_or(ENOEXEC)
        }
        _ => Err(ENOEXEC),
    }
}

/// Computes Variant-II TLS layout (`[tdata][tbss][TCB @ tp_va]`) rooted at `region_base_va`,
/// ensuring `tp_va` and `tdata_va` satisfy `tls.align` (`>= 16`) and page alignment.
pub fn compute_variant2_tls_layout(
    tls: &Elf64TlsInfo,
    region_base_va: u64,
) -> Result<Ring3TlsLayout, i32> {
    if (region_base_va & ((PAGE_SIZE as u64) - 1)) != 0
        || tls.memsz < tls.filesz
        || tls.memsz > MAX_ELF_TLS_BYTES
    {
        return Err(EINVAL);
    }
    let tls_align = tls.align.max(16);
    if !tls_align.is_power_of_two() || tls_align > MAX_ELF_TLS_ALIGN {
        return Err(EINVAL);
    }
    let tls_block_size = align_up_usize(tls.memsz, tls_align).ok_or(ENOMEM)?;
    let tp_align = PAGE_SIZE.max(tls_align);
    let tp_offset = align_up_usize(tls_block_size, tp_align).ok_or(ENOMEM)?;
    let total_bytes = tp_offset.checked_add(PAGE_SIZE).ok_or(ENOMEM)?;
    let tp_va = region_base_va.checked_add(tp_offset as u64).ok_or(ENOMEM)?;
    let tdata_va = tp_va.checked_sub(tls_block_size as u64).ok_or(EINVAL)?;
    Ok(Ring3TlsLayout {
        region_va: region_base_va,
        tp_va,
        tdata_va,
        tdata_len: tls.filesz,
        tls_memsz: tls.memsz,
        tls_align,
        total_pages: total_bytes / PAGE_SIZE,
    })
}

#[inline]
const fn u64_to_usize_checked(val: u64, err_code: i32) -> Result<usize, i32> {
    if val > usize::MAX as u64 {
        Err(err_code)
    } else {
        Ok(val as usize)
    }
}

/// Populates a Variant-II TLS image buffer with `.tdata`, zeroed `.tbss`, `fs:0` self-pointer,
/// and `fs:0x28` stack canary.
pub fn populate_variant2_tls_image(
    layout: &Ring3TlsLayout,
    tdata: &[u8],
    canary: u64,
) -> Result<Vec<u8>, i32> {
    if tdata.len() < layout.tdata_len || layout.total_pages == 0 {
        return Err(EINVAL);
    }
    let total_bytes = layout.total_pages.checked_mul(PAGE_SIZE).ok_or(ENOMEM)?;
    let mut image = alloc::vec![0u8; total_bytes];
    let tdata_off = u64_to_usize_checked(
        layout
            .tdata_va
            .checked_sub(layout.region_va)
            .ok_or(EINVAL)?,
        EINVAL,
    )?;
    if layout.tdata_len > 0 {
        let tdata_end = tdata_off.checked_add(layout.tdata_len).ok_or(EINVAL)?;
        if tdata_end > total_bytes {
            return Err(EINVAL);
        }
        image[tdata_off..tdata_end].copy_from_slice(&tdata[..layout.tdata_len]);
    }
    let tp_off = u64_to_usize_checked(
        layout.tp_va.checked_sub(layout.region_va).ok_or(EINVAL)?,
        EINVAL,
    )?;
    let canary_end = tp_off.checked_add(TLS_CANARY_OFFSET + 8).ok_or(EINVAL)?;
    if canary_end > total_bytes {
        return Err(EINVAL);
    }
    image[tp_off..tp_off + 8].copy_from_slice(&layout.tp_va.to_le_bytes());
    image[tp_off + TLS_CANARY_OFFSET..canary_end].copy_from_slice(&canary.to_le_bytes());
    Ok(image)
}

/// Generates a non-zero CSPRNG stack canary with a NUL low byte (`0x00`) for `fs:0x28`.
///
/// # Safety
/// Reads from the bare-metal / test SHA-256 CSPRNG (`fill_prng_bytes`).
#[inline]
pub unsafe fn generate_ring3_stack_canary() -> u64 {
    let mut raw = [0u8; 8];
    crate::file_io::fill_prng_bytes(raw.as_mut_ptr(), raw.len());
    let mut canary = u64::from_le_bytes(raw) & !0xFFu64;
    if canary == 0 {
        canary = 0x595e_9fbd_94fd_a700;
    }
    canary
}

/// Computes the exact `(target_va, staging_offset, pte_flags)` page mapping schedule for a loaded
/// Ring-3 / EL0 ELF image, honoring exact `ET_EXEC` `p_vaddr` placement, strict W^X, and
/// `PT_GNU_RELRO` (`R--` downgrade before entry).
pub fn build_ring3_page_mappings(loaded: &Elf64LoadedImage) -> Result<Vec<Ring3PageMapping>, i32> {
    if loaded.image_base.is_null() || loaded.image_size == 0 {
        return Err(EINVAL);
    }
    let target_base = compute_ring3_target_base(loaded)?;
    let aligned_span = align_up_usize(loaded.image_size, PAGE_SIZE).ok_or(ENOMEM)?;
    let mut plan: Vec<Ring3PageMapping> = Vec::new();
    if loaded.segment_count == 0 {
        if (loaded.text_prot & PROT_WRITE) != 0 && (loaded.text_prot & PROT_EXEC) != 0 {
            return Err(EINVAL);
        }
        let flags = if (loaded.text_prot & PROT_EXEC) != 0 && loaded.data_prot == 0 {
            PTE_USER_RX
        } else if (loaded.data_prot & PROT_WRITE) != 0 && loaded.text_prot == 0 {
            PTE_USER_RW
        } else {
            PTE_USER_RO
        };
        let mut off = 0usize;
        while off < aligned_span {
            let va = target_base.checked_add(off as u64).ok_or(EINVAL)?;
            plan.push(Ring3PageMapping {
                target_va: va,
                staging_offset: off,
                pte_flags: flags,
            });
            off += PAGE_SIZE;
        }
    } else {
        for seg in &loaded.segments[..loaded.segment_count.min(MAX_ELF_SEGMENTS)] {
            let pte_flags = compute_ring3_segment_page_pte_flags(seg.flags)?;
            if seg.mem_size == 0 {
                continue;
            }
            let seg_off_start = seg.rel_offset & !(PAGE_SIZE - 1);
            let seg_off_end = seg
                .rel_offset
                .checked_add(seg.mem_size)
                .and_then(|v| align_up_usize(v, PAGE_SIZE))
                .ok_or(EINVAL)?;
            if seg_off_end > aligned_span {
                return Err(EINVAL);
            }
            let mut off = seg_off_start;
            while off < seg_off_end {
                let page_va = target_base.checked_add(off as u64).ok_or(EINVAL)?;
                if let Some(existing) = plan.iter_mut().find(|m| m.target_va == page_va) {
                    let existing_exec = existing.pte_flags == PTE_USER_RX;
                    let existing_write = existing.pte_flags == PTE_USER_RW;
                    let new_exec = pte_flags == PTE_USER_RX;
                    let new_write = pte_flags == PTE_USER_RW;
                    if (existing_exec && new_write) || (existing_write && new_exec) {
                        return Err(EINVAL);
                    }
                    if existing.pte_flags == PTE_USER_RO && pte_flags != PTE_USER_RO {
                        existing.pte_flags = pte_flags;
                    }
                } else {
                    plan.push(Ring3PageMapping {
                        target_va: page_va,
                        staging_offset: off,
                        pte_flags,
                    });
                }
                off += PAGE_SIZE;
            }
        }
    }

    if let Some(relro) = loaded.info.relro {
        let min_vaddr_page = loaded.info.min_vaddr & !((PAGE_SIZE as u64) - 1);
        let relro_target_start = match loaded.info.e_type {
            ET_EXEC => relro.vaddr,
            ET_DYN => {
                let rel = relro.vaddr.checked_sub(min_vaddr_page).ok_or(EINVAL)?;
                target_base.checked_add(rel).ok_or(EINVAL)?
            }
            _ => return Err(ENOEXEC),
        };
        let relro_page_start = relro_target_start & !((PAGE_SIZE as u64) - 1);
        let relro_raw_end = relro_target_start
            .checked_add(relro.memsz as u64)
            .ok_or(EINVAL)?;
        let relro_page_down_end = relro_raw_end & !((PAGE_SIZE as u64) - 1);
        let relro_page_end = if relro_raw_end == relro_page_down_end {
            relro_page_down_end
        } else {
            let tail_has_writable_data = loaded.segments
                [..loaded.segment_count.min(MAX_ELF_SEGMENTS)]
                .iter()
                .any(|seg| {
                    if (seg.flags & PF_W) == 0 || seg.mem_size == 0 {
                        return false;
                    }
                    let Some(seg_start) = target_base.checked_add(seg.rel_offset as u64) else {
                        return false;
                    };
                    let Some(seg_end) = seg_start.checked_add(seg.mem_size as u64) else {
                        return false;
                    };
                    relro_target_start >= (seg_start & !((PAGE_SIZE as u64) - 1))
                        && seg_end > relro_raw_end
                });
            if tail_has_writable_data {
                relro_page_down_end
            } else {
                relro_raw_end
                    .checked_add((PAGE_SIZE as u64) - 1)
                    .ok_or(EINVAL)?
                    & !((PAGE_SIZE as u64) - 1)
            }
        };
        for entry in &mut plan {
            if entry.target_va >= relro_page_start
                && entry.target_va < relro_page_end
                && entry.pte_flags == PTE_USER_RW
            {
                entry.pte_flags = PTE_USER_RO;
            }
        }
    }
    Ok(plan)
}

/// Computes the exact `(page_va, pte_flags)` mapping schedule for a loaded Ring-3 ELF image.
pub fn build_ring3_segment_page_plan(loaded: &Elf64LoadedImage) -> Result<Vec<(usize, i64)>, i32> {
    let mappings = build_ring3_page_mappings(loaded)?;
    Ok(mappings
        .into_iter()
        .map(|m| (m.target_va as usize, m.pte_flags))
        .collect())
}

/// Validates an ELF64 executable/PIE image against `expected_machine`, enforcing W^X segment
/// isolation, bounded virtual span, `PT_TLS`/`PT_GNU_RELRO` parsing, and requiring `e_entry`
/// strictly inside a `PF_X` `PT_LOAD`.
pub fn validate_and_parse_elf64_for_machine(
    bytes: &[u8],
    expected_machine: u16,
) -> Result<Elf64LoadInfo, i32> {
    if bytes.len() < ELF64_HEADER_MIN_LEN
        || bytes[0..4] != ELF_MAGIC
        || bytes[4] != EI_CLASS_64
        || bytes[5] != EI_DATA_LSB
        || expected_machine == 0
    {
        return Err(ENOEXEC);
    }
    let (e_type, e_machine) = (read_u16_le(bytes, 16), read_u16_le(bytes, 18));
    if (e_type != ET_EXEC && e_type != ET_DYN) || e_machine != expected_machine {
        return Err(ENOEXEC);
    }
    let e_entry = read_u64_le(bytes, 24);
    let va_ceiling = user_canonical_vaddr_ceiling(expected_machine);
    if e_entry < (PAGE_SIZE as u64) || e_entry >= va_ceiling {
        return Err(ENOEXEC);
    }
    let e_phoff = u64_to_usize_checked(read_u64_le(bytes, 32), ENOEXEC)?;
    let (e_phentsize, e_phnum) = (read_u16_le(bytes, 54) as usize, read_u16_le(bytes, 56));
    if e_phentsize < ELF64_PHDR_MIN_SIZE || e_phnum == 0 {
        return Err(ENOEXEC);
    }
    let (mut load_segments, mut min_vaddr, mut max_vaddr) = (0u16, u64::MAX, 0u64);
    let mut entry_in_exec_segment = false;
    let mut seen_page_spans: [(u64, u64, u32); MAX_ELF_SEGMENTS] = [(0, 0, 0); MAX_ELF_SEGMENTS];
    let mut seen_span_count = 0usize;
    let mut tls_info: Option<Elf64TlsInfo> = None;
    let mut relro_info: Option<Elf64RelroInfo> = None;
    for i in 0..(e_phnum as usize) {
        let ph_off = e_phoff
            .checked_add(i.checked_mul(e_phentsize).ok_or(ENOEXEC)?)
            .ok_or(ENOEXEC)?;
        if ph_off.checked_add(e_phentsize).ok_or(ENOEXEC)? > bytes.len() {
            return Err(ENOEXEC);
        }
        let p_type = read_u32_le(bytes, ph_off);
        match p_type {
            PT_LOAD => {
                let p_flags = read_u32_le(bytes, ph_off + 4);
                if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
                    return Err(ENOEXEC);
                }
                let p_offset = read_u64_le(bytes, ph_off + 8);
                let p_vaddr = read_u64_le(bytes, ph_off + 16);
                let p_filesz = read_u64_le(bytes, ph_off + 32);
                let p_memsz = read_u64_le(bytes, ph_off + 40);
                let file_end = p_offset.checked_add(p_filesz).ok_or(ENOEXEC)?;
                let file_end_usize = u64_to_usize_checked(file_end, ENOEXEC)?;
                if file_end_usize > bytes.len() || p_memsz < p_filesz {
                    return Err(ENOEXEC);
                }
                let vaddr_end = p_vaddr.checked_add(p_memsz).ok_or(ENOEXEC)?;
                if p_vaddr < (PAGE_SIZE as u64) || vaddr_end > va_ceiling {
                    return Err(ENOEXEC);
                }
                if p_memsz > 0 {
                    if seen_span_count >= MAX_ELF_SEGMENTS {
                        return Err(ENOEXEC);
                    }
                    if (p_flags & PF_X) != 0 && e_entry >= p_vaddr && e_entry < vaddr_end {
                        entry_in_exec_segment = true;
                    }
                    let pstart = p_vaddr & !((PAGE_SIZE as u64) - 1);
                    let pend = vaddr_end
                        .checked_add((PAGE_SIZE as u64) - 1)
                        .ok_or(ENOEXEC)?
                        & !((PAGE_SIZE as u64) - 1);
                    for &(os, oe, oflags) in &seen_page_spans[..seen_span_count] {
                        if pstart < oe && os < pend {
                            let wx_clash = ((p_flags & PF_X) != 0 && (oflags & PF_W) != 0)
                                || ((p_flags & PF_W) != 0 && (oflags & PF_X) != 0);
                            if wx_clash {
                                return Err(ENOEXEC);
                            }
                        }
                    }
                    seen_page_spans[seen_span_count] = (pstart, pend, p_flags);
                    seen_span_count += 1;
                }
                min_vaddr = min_vaddr.min(p_vaddr);
                max_vaddr = max_vaddr.max(vaddr_end);
                load_segments = load_segments.saturating_add(1);
            }
            PT_TLS => {
                let p_offset = read_u64_le(bytes, ph_off + 8);
                let p_vaddr = read_u64_le(bytes, ph_off + 16);
                let p_filesz = read_u64_le(bytes, ph_off + 32);
                let p_memsz = read_u64_le(bytes, ph_off + 40);
                let p_align = read_u64_le(bytes, ph_off + 48);
                let file_end = p_offset.checked_add(p_filesz).ok_or(ENOEXEC)?;
                let file_end_usize = u64_to_usize_checked(file_end, ENOEXEC)?;
                let filesz = u64_to_usize_checked(p_filesz, ENOEXEC)?;
                let memsz = u64_to_usize_checked(p_memsz, ENOEXEC)?;
                let file_offset = u64_to_usize_checked(p_offset, ENOEXEC)?;
                let raw_align = u64_to_usize_checked(p_align, ENOEXEC)?;
                if file_end_usize > bytes.len()
                    || memsz < filesz
                    || memsz > MAX_ELF_TLS_BYTES
                    || (raw_align != 0 && !raw_align.is_power_of_two())
                    || raw_align > MAX_ELF_TLS_ALIGN
                {
                    return Err(ENOEXEC);
                }
                tls_info = Some(Elf64TlsInfo {
                    vaddr: p_vaddr,
                    file_offset,
                    filesz,
                    memsz,
                    align: raw_align.max(16),
                });
            }
            PT_GNU_RELRO => {
                let p_vaddr = read_u64_le(bytes, ph_off + 16);
                let p_memsz = read_u64_le(bytes, ph_off + 40);
                if p_memsz > 0 {
                    let vaddr_end = p_vaddr.checked_add(p_memsz).ok_or(ENOEXEC)?;
                    if p_vaddr < (PAGE_SIZE as u64) || vaddr_end > va_ceiling {
                        return Err(ENOEXEC);
                    }
                    let memsz = u64_to_usize_checked(p_memsz, ENOEXEC)?;
                    relro_info = Some(Elf64RelroInfo {
                        vaddr: p_vaddr,
                        memsz,
                    });
                }
            }
            _ => {}
        }
    }
    if load_segments == 0 || max_vaddr <= min_vaddr {
        return Err(ENOEXEC);
    }
    let min_vaddr_page = min_vaddr & !((PAGE_SIZE as u64) - 1);
    if max_vaddr - min_vaddr_page > MAX_ELF_IMAGE_SPAN as u64 {
        return Err(ENOEXEC);
    }
    if !entry_in_exec_segment || e_entry < min_vaddr || e_entry >= max_vaddr {
        return Err(ENOEXEC);
    }
    Ok(Elf64LoadInfo {
        e_type,
        entry_point: e_entry,
        phnum: e_phnum,
        load_segments,
        min_vaddr,
        max_vaddr,
        tls: tls_info,
        relro: relro_info,
    })
}

/// Validates an ELF64 image for the active CPU architecture (`TARGET_ELF_MACHINE`).
#[inline]
pub fn validate_and_parse_elf64(bytes: &[u8]) -> Result<Elf64LoadInfo, i32> {
    validate_and_parse_elf64_for_machine(bytes, TARGET_ELF_MACHINE)
}

#[inline]
pub fn validate_and_load_elf64(bytes: &[u8]) -> Result<Elf64LoadInfo, i32> {
    validate_and_parse_elf64(bytes)
}

/// Applies per-segment W^X memory protections (`PROT_READ | PROT_EXEC`, `PROT_READ | PROT_WRITE`,
/// or `PROT_READ`) across `[image_base, image_base + span)`.
///
/// # Safety
/// `image_base` must point to a page-aligned mapping of at least `span` bytes, and `bytes` must
/// have passed `validate_and_parse_elf64`.
pub unsafe fn apply_elf64_wx_segment_permissions(
    bytes: &[u8],
    info: &Elf64LoadInfo,
    image_base: *mut u8,
    span: usize,
) -> Result<(u32, u32), i32> {
    let e_phoff = read_u64_le(bytes, 32) as usize;
    let e_phentsize = read_u16_le(bytes, 54) as usize;
    let min_vaddr_page = info.min_vaddr & !((PAGE_SIZE as u64) - 1);
    let (mut text_prot, mut data_prot) = (0u32, 0u32);
    for i in 0..(info.phnum as usize) {
        let ph_off = e_phoff + i * e_phentsize;
        if read_u32_le(bytes, ph_off) == PT_LOAD {
            let p_flags = read_u32_le(bytes, ph_off + 4);
            if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
                return Err(ENOEXEC);
            }
            let p_vaddr = read_u64_le(bytes, ph_off + 16);
            let p_memsz = read_u64_le(bytes, ph_off + 40) as usize;
            if p_memsz == 0 {
                continue;
            }
            let rel_off = (p_vaddr.saturating_sub(min_vaddr_page) as usize).min(span);
            let seg_start = (image_base as usize).saturating_add(rel_off) & !(PAGE_SIZE - 1);
            let seg_end = (image_base as usize)
                .saturating_add(rel_off)
                .saturating_add(p_memsz)
                .saturating_add(PAGE_SIZE - 1)
                & !(PAGE_SIZE - 1);
            let seg_len = seg_end.saturating_sub(seg_start);
            if seg_len == 0 {
                continue;
            }
            let is_exec = (p_flags & PF_X) != 0;
            let is_write = (p_flags & PF_W) != 0 && !is_exec;
            let prot = if is_exec {
                PROT_READ | PROT_EXEC
            } else if is_write {
                PROT_READ | PROT_WRITE
            } else {
                PROT_READ
            };
            if is_exec {
                text_prot = prot;
            } else if is_write {
                data_prot = prot;
            }
            #[cfg(all(test, target_arch = "x86_64"))]
            {
                if host_mprotect(seg_start, seg_len, prot as usize) != 0 {
                    return Err(EACCES);
                }
            }
            #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
            {
                extern "C" {
                    fn hr_get_active_pml4() -> i64;
                    fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32;
                }
                let pml4 = hr_get_active_pml4();
                if pml4 != 0 && hr_protect_pages(pml4, seg_start as u64, seg_len, prot as i32) != 0
                {
                    return Err(EACCES);
                }
            }
        }
    }
    if let Some(relro) = info.relro {
        let rel_off = (relro.vaddr.saturating_sub(min_vaddr_page) as usize).min(span);
        let relro_raw_end = relro.vaddr.saturating_add(relro.memsz as u64);
        let relro_start = (image_base as usize).saturating_add(rel_off) & !(PAGE_SIZE - 1);
        let raw_end_addr = (image_base as usize)
            .saturating_add(rel_off)
            .saturating_add(relro.memsz);
        let page_down_end = raw_end_addr & !(PAGE_SIZE - 1);
        let relro_end = if raw_end_addr == page_down_end {
            page_down_end
        } else {
            let mut tail_has_writable = false;
            for i in 0..(info.phnum as usize) {
                let ph_off = e_phoff + i * e_phentsize;
                if read_u32_le(bytes, ph_off) == PT_LOAD {
                    let p_flags = read_u32_le(bytes, ph_off + 4);
                    let p_vaddr = read_u64_le(bytes, ph_off + 16);
                    let p_memsz = read_u64_le(bytes, ph_off + 40);
                    if (p_flags & PF_W) != 0
                        && relro.vaddr >= (p_vaddr & !((PAGE_SIZE as u64) - 1))
                        && p_vaddr.saturating_add(p_memsz) > relro_raw_end
                    {
                        tail_has_writable = true;
                        break;
                    }
                }
            }
            if tail_has_writable {
                page_down_end
            } else {
                raw_end_addr.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
            }
        };
        let relro_len = relro_end.saturating_sub(relro_start).min(span);
        if relro_len > 0 {
            #[cfg(all(test, target_arch = "x86_64"))]
            {
                if host_mprotect(relro_start, relro_len, PROT_READ as usize) != 0 {
                    return Err(EACCES);
                }
            }
            #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
            {
                extern "C" {
                    fn hr_get_active_pml4() -> i64;
                    fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32;
                }
                let pml4 = hr_get_active_pml4();
                if pml4 != 0
                    && hr_protect_pages(pml4, relro_start as u64, relro_len, PROT_READ as i32) != 0
                {
                    return Err(EACCES);
                }
            }
        }
    }
    Ok((text_prot, data_prot))
}

/// Releases an allocation created by `load_and_map_elf64_segments`.
///
/// # Safety
/// `raw_alloc` and `image_base` must be null or pointers returned by `load_and_map_elf64_segments`.
pub unsafe fn free_elf64_loaded_allocation(
    raw_alloc: *mut u8,
    image_base: *mut u8,
    image_size: usize,
) {
    if !image_base.is_null() && image_size > 0 {
        let page_start = (image_base as usize) & !(PAGE_SIZE - 1);
        let page_end = (image_base as usize)
            .saturating_add(image_size)
            .saturating_add(PAGE_SIZE - 1)
            & !(PAGE_SIZE - 1);
        let _page_len = page_end.saturating_sub(page_start);
        #[cfg(all(test, target_arch = "x86_64"))]
        if _page_len > 0 {
            if raw_alloc.is_null() || raw_alloc == image_base {
                let unmap_rc = host_munmap(page_start, _page_len);
                debug_assert_eq!(unmap_rc, 0);
                return;
            }
            let prot_rc = host_mprotect(page_start, _page_len, (PROT_READ | PROT_WRITE) as usize);
            debug_assert_eq!(prot_rc, 0);
        }
        #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
        if _page_len > 0 {
            extern "C" {
                fn hr_get_active_pml4() -> i64;
                fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32;
            }
            let pml4 = hr_get_active_pml4();
            if pml4 != 0
                && hr_protect_pages(
                    pml4,
                    page_start as u64,
                    _page_len,
                    (PROT_READ | PROT_WRITE) as i32,
                ) != 0
            {
                return;
            }
        }
    }
    if !raw_alloc.is_null() {
        crate::memory::free(raw_alloc);
    } else if !image_base.is_null() {
        crate::memory::free(image_base);
    }
}

/// Validates `bytes`, maps all `PT_LOAD` segments with `.bss` zero-fill, and enforces W^X protections.
///
/// # Safety
/// Allocates executable/writable pages via the active bare-metal or host-test memory subsystem.
pub unsafe fn load_and_map_elf64_segments(bytes: &[u8]) -> Result<Elf64LoadedImage, i32> {
    let info = validate_and_parse_elf64(bytes)?;
    let min_vaddr_page = info.min_vaddr & !((PAGE_SIZE as u64) - 1);
    let raw_span_u64 = info.max_vaddr.checked_sub(min_vaddr_page).ok_or(ENOEXEC)?;
    let raw_span = u64_to_usize_checked(raw_span_u64, ENOEXEC)?;
    if raw_span == 0 || raw_span > MAX_ELF_IMAGE_SPAN {
        return Err(ENOEXEC);
    }
    let span = raw_span.max(MIN_ELF_IMAGE_SPAN);
    let entry_rel_u64 = info
        .entry_point
        .checked_sub(min_vaddr_page)
        .ok_or(ENOEXEC)?;
    let entry_rel = u64_to_usize_checked(entry_rel_u64, ENOEXEC)?;
    if entry_rel >= raw_span {
        return Err(ENOEXEC);
    }

    let aligned_span = span.checked_add(PAGE_SIZE - 1).ok_or(ENOMEM)? & !(PAGE_SIZE - 1);
    #[cfg(all(test, target_arch = "x86_64"))]
    let (raw_alloc, image_base) = {
        let mapped = host_mmap_shared(aligned_span, (PROT_READ | PROT_WRITE) as usize);
        if mapped.is_null() {
            return Err(ENOMEM);
        }
        (mapped, mapped)
    };
    #[cfg(not(all(test, target_arch = "x86_64")))]
    let (raw_alloc, image_base) = {
        let alloc_bytes = aligned_span.checked_add(2 * PAGE_SIZE).ok_or(ENOMEM)?;
        let raw = crate::memory::malloc(alloc_bytes);
        if raw.is_null() {
            return Err(ENOMEM);
        }
        let base = (((raw as usize) + (PAGE_SIZE - 1)) & !(PAGE_SIZE - 1)) as *mut u8;
        (raw, base)
    };
    core::ptr::write_bytes(image_base, 0, aligned_span);

    let e_phoff = read_u64_le(bytes, 32) as usize;
    let e_phentsize = read_u16_le(bytes, 54) as usize;
    let mut segments = [EMPTY_ELF_SEGMENT; MAX_ELF_SEGMENTS];
    let mut segment_count = 0usize;
    for i in 0..(info.phnum as usize) {
        let ph_off = e_phoff + i * e_phentsize;
        if read_u32_le(bytes, ph_off) == PT_LOAD {
            let p_flags = read_u32_le(bytes, ph_off + 4);
            let p_offset = read_u64_le(bytes, ph_off + 8) as usize;
            let p_vaddr = read_u64_le(bytes, ph_off + 16);
            let p_filesz = read_u64_le(bytes, ph_off + 32) as usize;
            let p_memsz = read_u64_le(bytes, ph_off + 40) as usize;
            let rel_off = p_vaddr.saturating_sub(min_vaddr_page) as usize;
            if segment_count >= MAX_ELF_SEGMENTS {
                free_elf64_loaded_allocation(raw_alloc, image_base, aligned_span);
                return Err(ENOEXEC);
            }
            segments[segment_count] = Elf64SegmentDesc {
                rel_offset: rel_off,
                mem_size: p_memsz,
                flags: p_flags,
            };
            segment_count += 1;
            if p_filesz > 0 && rel_off < span {
                let copy_len = p_filesz.min(span - rel_off);
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(p_offset),
                    image_base.add(rel_off),
                    copy_len,
                );
            }
        }
    }

    if !is_entry_in_executable_segment(&segments[..segment_count], entry_rel, span) {
        free_elf64_loaded_allocation(raw_alloc, image_base, aligned_span);
        return Err(ENOEXEC);
    }

    let (text_prot, data_prot) =
        match apply_elf64_wx_segment_permissions(bytes, &info, image_base, aligned_span) {
            Ok(prots) => prots,
            Err(e) => {
                free_elf64_loaded_allocation(raw_alloc, image_base, aligned_span);
                return Err(e);
            }
        };

    let Some(mapped_entry) = (image_base as usize).checked_add(entry_rel) else {
        free_elf64_loaded_allocation(raw_alloc, image_base, aligned_span);
        return Err(ENOEXEC);
    };
    Ok(Elf64LoadedImage {
        info,
        raw_alloc,
        image_base,
        image_size: span,
        mapped_entry,
        text_prot,
        data_prot,
        segments,
        segment_count,
    })
}

/// Alias for `load_and_map_elf64_segments`.
///
/// # Safety
/// Same requirements as `load_and_map_elf64_segments`.
#[inline]
pub unsafe fn load_and_stage_elf64_image(bytes: &[u8]) -> Result<Elf64LoadedImage, i32> {
    load_and_map_elf64_segments(bytes)
}
