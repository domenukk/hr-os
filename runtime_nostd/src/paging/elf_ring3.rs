//! Hardware-isolated Ring-3 / EL0t ELF64 loader (`hr_ring3_run_elf`).
//!
//! Validates ELF64 `ET_EXEC` headers and `PT_LOAD` segments against strict hardware `W^X`
//! (`PF_W && PF_X` rejected), maps segments with `PTE_USER` into a private `user_pml4`,
//! attaches a guarded Ring-3 stack (`PROT_NONE` guard page), sets `ABI_POSIX_COMPAT`, and
//! transitions into hardware `CPL=3` / `EL0t` with clean teardown on `SYS_EXIT` or fault.

use alloc::vec::Vec;

#[cfg(all(not(test), any(target_arch = "x86_64", target_arch = "aarch64")))]
use libhr_common::kernel_layout::ABI_POSIX_COMPAT;
use libhr_common::syscall::{EINVAL, ENOMEM};

use super::{
    hr_buddy_alloc, hr_buddy_free, hr_count_rwx_pages, hr_page_map, hr_pml4_create,
    hr_pml4_destroy, hr_protect_pages, is_canonical_lower_range, BUDDY_PHYS_BASE, BUDDY_PHYS_END,
    PAGE_SIZE, PROT_READ, PTE_NX, PTE_USER, PTE_WRITABLE,
};

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_GNU_RELRO: u32 = 0x6474_E552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const MAX_ELF_PHDRS: usize = 64;
#[cfg(not(target_arch = "aarch64"))]
const MIN_USER_ELF_VA: u64 = 0x0040_0000;
#[cfg(not(target_arch = "aarch64"))]
const MAX_USER_ELF_VA: u64 = 0x7000_0000;
#[cfg(target_arch = "aarch64")]
const MIN_USER_ELF_VA: u64 = 0x0000_0001_0000_0000;
#[cfg(target_arch = "aarch64")]
const MAX_USER_ELF_VA: u64 = 0x0000_0040_0000_0000;
#[cfg(not(target_arch = "aarch64"))]
const RING3_ELF_STACK_TOP: u64 = 0x0000_007F_FF00_0000;
#[cfg(target_arch = "aarch64")]
const RING3_ELF_STACK_TOP: u64 = 0x0000_007F_BF00_0000;
#[cfg(not(test))]
const RING3_ELF_STACK_PAGES: usize = 2048; // 8 MiB user stack for Servo/SpiderMonkey HTML5/CSS3 layout
#[cfg(test)]
const RING3_ELF_STACK_PAGES: usize = 4; // 16 KiB host-test user stack

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Elf64LoadSeg {
    vaddr: u64,
    offset: usize,
    filesz: usize,
    memsz: usize,
    flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Elf64RelroSpan {
    vaddr: u64,
    memsz: u64,
}

#[derive(Debug)]
struct ParsedElf64 {
    entry: u64,
    segments: Vec<Elf64LoadSeg>,
    relro: Vec<Elf64RelroSpan>,
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn parse_and_validate_elf64(elf: &[u8]) -> Result<ParsedElf64, i64> {
    if elf.len() < 64 || elf[0..4] != ELF_MAGIC || elf[4] != ELFCLASS64 || elf[5] != ELFDATA2LSB {
        return Err(-EINVAL);
    }
    let e_type = read_u16_le(elf, 16).ok_or(-EINVAL)?;
    let e_machine = read_u16_le(elf, 18).ok_or(-EINVAL)?;
    let expected_machine = if cfg!(target_arch = "aarch64") {
        EM_AARCH64
    } else {
        EM_X86_64
    };
    if e_type != ET_EXEC || e_machine != expected_machine {
        return Err(-EINVAL);
    }
    let entry = read_u64_le(elf, 24).ok_or(-EINVAL)?;
    let phoff = read_u64_le(elf, 32).ok_or(-EINVAL)? as usize;
    let phentsize = read_u16_le(elf, 54).ok_or(-EINVAL)? as usize;
    let phnum = read_u16_le(elf, 56).ok_or(-EINVAL)? as usize;
    if phentsize < 56 || phnum == 0 || phnum > MAX_ELF_PHDRS {
        return Err(-EINVAL);
    }
    let ph_end = phoff
        .checked_add(phnum.checked_mul(phentsize).ok_or(-EINVAL)?)
        .ok_or(-EINVAL)?;
    if ph_end > elf.len() {
        return Err(-EINVAL);
    }

    let mut segments: Vec<Elf64LoadSeg> = Vec::new();
    let mut relro: Vec<Elf64RelroSpan> = Vec::new();
    let mut entry_in_exec_seg = false;
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        let p_type = read_u32_le(elf, base).ok_or(-EINVAL)?;
        if p_type == PT_GNU_RELRO {
            let r_vaddr = read_u64_le(elf, base + 16).ok_or(-EINVAL)?;
            let r_memsz = read_u64_le(elf, base + 40).ok_or(-EINVAL)?;
            if r_memsz > 0 {
                let r_end = r_vaddr.checked_add(r_memsz).ok_or(-EINVAL)?;
                if r_vaddr < MIN_USER_ELF_VA
                    || r_end > MAX_USER_ELF_VA
                    || !is_canonical_lower_range(r_vaddr, r_end)
                {
                    return Err(-EINVAL);
                }
                relro.push(Elf64RelroSpan {
                    vaddr: r_vaddr,
                    memsz: r_memsz,
                });
            }
            continue;
        }
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32_le(elf, base + 4).ok_or(-EINVAL)?;
        // Strict hardware W^X: reject any writable + executable PT_LOAD segment!
        if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
            return Err(-EINVAL);
        }
        let p_offset = read_u64_le(elf, base + 8).ok_or(-EINVAL)? as usize;
        let p_vaddr = read_u64_le(elf, base + 16).ok_or(-EINVAL)?;
        let p_filesz = read_u64_le(elf, base + 32).ok_or(-EINVAL)? as usize;
        let p_memsz = read_u64_le(elf, base + 40).ok_or(-EINVAL)? as usize;
        if p_memsz == 0 || p_filesz > p_memsz {
            return Err(-EINVAL);
        }
        let file_end = p_offset.checked_add(p_filesz).ok_or(-EINVAL)?;
        if file_end > elf.len() {
            return Err(-EINVAL);
        }
        let va_end = p_vaddr.checked_add(p_memsz as u64).ok_or(-EINVAL)?;
        if p_vaddr < MIN_USER_ELF_VA
            || va_end > MAX_USER_ELF_VA
            || !is_canonical_lower_range(p_vaddr, va_end)
            || (p_vaddr < BUDDY_PHYS_END && va_end > BUDDY_PHYS_BASE)
        {
            return Err(-EINVAL);
        }
        let seg_page_start = p_vaddr & !(PAGE_SIZE - 1);
        let seg_page_end = va_end.checked_add(PAGE_SIZE - 1).ok_or(-EINVAL)? & !(PAGE_SIZE - 1);
        if segments.iter().any(|prev| {
            let prev_start = prev.vaddr & !(PAGE_SIZE - 1);
            let prev_end = (prev.vaddr + prev.memsz as u64 + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            seg_page_start < prev_end && seg_page_end > prev_start
        }) {
            return Err(-EINVAL);
        }
        if (p_flags & PF_X) != 0 && entry >= p_vaddr && entry < va_end {
            entry_in_exec_seg = true;
        }
        segments.push(Elf64LoadSeg {
            vaddr: p_vaddr,
            offset: p_offset,
            filesz: p_filesz,
            memsz: p_memsz,
            flags: p_flags,
        });
    }
    if segments.is_empty() || !entry_in_exec_seg {
        return Err(-EINVAL);
    }
    // Every PT_GNU_RELRO span must lie within a loaded PT_LOAD segment's page footprint.
    for r in &relro {
        let r_start = r.vaddr & !(PAGE_SIZE - 1);
        let r_end = r.vaddr + r.memsz;
        let covered = segments.iter().any(|seg| {
            let s_start = seg.vaddr & !(PAGE_SIZE - 1);
            let s_end = (seg.vaddr + seg.memsz as u64 + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            r_start >= s_start && r_end <= s_end
        });
        if !covered {
            return Err(-EINVAL);
        }
    }
    Ok(ParsedElf64 {
        entry,
        segments,
        relro,
    })
}

#[inline]
fn compute_relro_protect_bounds(relro: Elf64RelroSpan, segments: &[Elf64LoadSeg]) -> (u64, u64) {
    let page_start = relro.vaddr & !(PAGE_SIZE - 1);
    let raw_end = relro.vaddr + relro.memsz;
    let page_down_end = raw_end & !(PAGE_SIZE - 1);
    if raw_end == page_down_end {
        return (page_start, page_down_end);
    }
    // If no trailing writable data follows `raw_end` inside the containing PT_LOAD, seal the tail
    // page too; otherwise round down (glibc `_dl_protect_relro` semantics) so `.data` stays RW.
    let tail_has_writable_data = segments.iter().any(|seg| {
        let seg_end = seg.vaddr + seg.memsz as u64;
        (seg.flags & PF_W) != 0
            && relro.vaddr >= (seg.vaddr & !(PAGE_SIZE - 1))
            && seg_end > raw_end
    });
    let page_end = if tail_has_writable_data {
        page_down_end
    } else {
        (raw_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
    };
    (page_start, page_end)
}

struct StagedRing3Elf {
    pool_frame: i64,
    user_pml4: i64,
    entry: u64,
    user_rsp: u64,
}

impl StagedRing3Elf {
    unsafe fn destroy(self) {
        if self.user_pml4 != 0 {
            hr_pml4_destroy(self.user_pml4, 0);
        }
        if self.pool_frame != 0 {
            hr_buddy_free(0, self.pool_frame, 0);
        }
    }
}

unsafe fn stage_ring3_elf(elf: &[u8]) -> Result<StagedRing3Elf, i64> {
    let parsed = parse_and_validate_elf64(elf)?;
    let pool_frame = hr_buddy_alloc(0, 0);
    if pool_frame == 0 {
        return Err(-ENOMEM);
    }
    let user_pml4 = hr_pml4_create(pool_frame, 0);
    if user_pml4 == 0 {
        hr_buddy_free(0, pool_frame, 0);
        return Err(-ENOMEM);
    }

    let staged = StagedRing3Elf {
        pool_frame,
        user_pml4,
        entry: parsed.entry,
        user_rsp: RING3_ELF_STACK_TOP - 16,
    };

    for seg in &parsed.segments {
        let pte_flags = if (seg.flags & PF_X) != 0 {
            PTE_USER as i64
        } else if (seg.flags & PF_W) != 0 {
            (PTE_USER | PTE_WRITABLE | PTE_NX) as i64
        } else {
            (PTE_USER | PTE_NX) as i64
        };
        let page_start = seg.vaddr & !(PAGE_SIZE - 1);
        let page_end = (seg.vaddr + seg.memsz as u64 + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let mut va = page_start;
        while va < page_end {
            let phys = hr_buddy_alloc(0, 0);
            if phys == 0 {
                staged.destroy();
                return Err(-ENOMEM);
            }
            core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE as usize);

            let copy_va_start = va.max(seg.vaddr);
            let copy_va_end = (va + PAGE_SIZE).min(seg.vaddr + seg.filesz as u64);
            if copy_va_start < copy_va_end {
                let dst_off = (copy_va_start - va) as usize;
                let src_off = seg.offset + (copy_va_start - seg.vaddr) as usize;
                let copy_len = (copy_va_end - copy_va_start) as usize;
                core::ptr::copy_nonoverlapping(
                    elf.as_ptr().add(src_off),
                    (phys as *mut u8).add(dst_off),
                    copy_len,
                );
            }
            #[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
            if (seg.flags & PF_X) != 0 {
                super::user_exec::sync_aarch64_icache_range(phys as u64, PAGE_SIZE as usize);
            }
            if hr_page_map(user_pml4, va as i64, phys, pte_flags, 0) != 0 {
                hr_buddy_free(0, phys, 0);
                staged.destroy();
                return Err(-ENOMEM);
            }
            va += PAGE_SIZE;
        }
    }

    // Enforce PT_GNU_RELRO: downgrade initialized GOT/.data.rel.ro/.init_array pages to R-- + NX.
    for &relro_span in &parsed.relro {
        let (relro_start, relro_end) = compute_relro_protect_bounds(relro_span, &parsed.segments);
        if relro_end > relro_start
            && hr_protect_pages(
                user_pml4,
                relro_start,
                (relro_end - relro_start) as usize,
                PROT_READ,
            ) != 0
        {
            staged.destroy();
            return Err(-EINVAL);
        }
    }

    // Map guarded Ring-3 user stack (explicit hardware stack guard marker below bottom page).
    let stack_base = RING3_ELF_STACK_TOP - (RING3_ELF_STACK_PAGES as u64) * PAGE_SIZE;
    super::user_exec::map_explicit_guard_slot(user_pml4, stack_base - PAGE_SIZE);
    let stack_flags = (PTE_USER | PTE_WRITABLE | PTE_NX) as i64;
    for i in 0..RING3_ELF_STACK_PAGES {
        let phys = hr_buddy_alloc(0, 0);
        if phys == 0 {
            staged.destroy();
            return Err(-ENOMEM);
        }
        core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE as usize);
        let va = stack_base + (i as u64) * PAGE_SIZE;
        if hr_page_map(user_pml4, va as i64, phys, stack_flags, 0) != 0 {
            hr_buddy_free(0, phys, 0);
            staged.destroy();
            return Err(-ENOMEM);
        }
    }

    if hr_count_rwx_pages(user_pml4) != 0 {
        staged.destroy();
        return Err(-EINVAL);
    }
    Ok(staged)
}

/// Loads and executes a validated W^X ELF64 binary (`boot/servo_user.elf`) inside a private
/// Ring-3 / EL0t address space (`ABI_POSIX_COMPAT`), returning its `SYS_EXIT` exit code or
/// `-(1000 + vector)` on hardware fault.
///
/// # Safety
/// `elf_ptr` must reference `elf_len` readable bytes in kernel memory.
#[no_mangle]
pub unsafe extern "C" fn hr_ring3_run_elf(pid: i64, elf_ptr: i64, elf_len: i64) -> i64 {
    if pid <= 1 || elf_ptr == 0 || elf_len < 64 {
        return -EINVAL;
    }
    let elf_slice = core::slice::from_raw_parts(
        crate::hw_io::translate_addr(elf_ptr) as *const u8,
        elf_len as usize,
    );

    #[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        match stage_ring3_elf(elf_slice) {
            Ok(staged) => {
                staged.destroy();
                0
            }
            Err(err) => err,
        }
    }

    #[cfg(all(not(test), any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        use super::user_exec::{blob_supervisor_setjmp, BlobSupervisorJmpBuf, BLOB_JMP_BUFS};

        let kernel_cr3 = super::clean_kernel_pml4();
        if kernel_cr3 == 0 {
            return -EINVAL;
        }
        let staged = match stage_ring3_elf(elf_slice) {
            Ok(s) => s,
            Err(err) => return err,
        };

        #[cfg(target_arch = "x86_64")]
        let saved_flags = crate::interrupts::hr_save_cli();
        #[cfg(target_arch = "aarch64")]
        let saved_flags = crate::hw_io::hr_save_cli();

        let local = crate::cpu_local::current_cpu_local_ptr();
        let cpu = crate::cpu_local::current_cpu_id();
        let prev_pid = crate::cpu_local::hr_get_current_pid();
        let prev_abi = core::ptr::read_volatile(&raw const (*local).abi_mode);
        let prev_depth = core::ptr::read_volatile(&raw const (*local).ring3_depth);
        let prev_upml4 = core::ptr::read_volatile(&raw const (*local).active_user_pml4);
        let prev_ufs = core::ptr::read_volatile(&raw const (*local).user_fs_base);
        let prev_kpti_cr3 = core::ptr::read_volatile(&raw const (*local).user_kpti_cr3);
        let prev_kernel_cr3 = core::ptr::read_volatile(&raw const (*local).kernel_cr3);

        #[cfg(target_arch = "x86_64")]
        let (prev_rsp0, prev_kfs) = {
            let r0 = crate::gdt::get_tss_rsp0();
            let kfs = crate::cpu_local::read_msr(crate::cpu_local::MSR_IA32_FS_BASE);
            let ktop = crate::gdt::ring3_blob_kernel_stack_top() & !0xF;
            crate::gdt::set_tss_rsp0(ktop);
            if kfs != 0 {
                super::KERNEL_FS_BASE_SAVED.store(kfs, core::sync::atomic::Ordering::Release);
            }
            core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, kfs);
            (r0, kfs)
        };
        #[cfg(target_arch = "aarch64")]
        let prev_rsp0 = {
            let r0 = crate::hw_io::hr_get_tss_rsp0() as u64;
            let ktop = ((&raw const super::user_exec::AARCH64_BLOB_KSTACK.data) as *const u8
                as u64
                + 32768)
                & !0xF;
            crate::hw_io::hr_set_tss_rsp0(ktop as i64);
            r0
        };

        crate::cpu_local::hr_set_current_pid(pid);
        core::ptr::write_volatile(&raw mut (*local).abi_mode, ABI_POSIX_COMPAT as u64);
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, 1);
        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, staged.user_pml4 as u64);
        core::ptr::write_volatile(&raw mut (*local).saved_kernel_pml4, kernel_cr3);
        core::ptr::write_volatile(&raw mut (*local).user_fs_base, 0);
        core::ptr::write_volatile(&raw mut (*local).blob_exit_code, 0);
        core::ptr::write_volatile(&raw mut (*local).blob_faulted, 0);

        super::hr_switch_cr3(staged.user_pml4);

        let jmp_ptr = (&raw mut BLOB_JMP_BUFS[cpu]).cast::<BlobSupervisorJmpBuf>();
        if blob_supervisor_setjmp(jmp_ptr) == 0 {
            core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 1);
            #[cfg(target_arch = "x86_64")]
            super::enter_ring3_with_rdi(staged.entry, staged.user_rsp, 0);
            #[cfg(target_arch = "aarch64")]
            super::hr_enter_ring3_with_arg(staged.entry, staged.user_rsp, 0);
        }

        core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 0);
        BLOB_JMP_BUFS[cpu].words.fill(0);
        let exit_code = core::ptr::read_volatile(&raw const (*local).blob_exit_code);

        super::hr_switch_cr3(kernel_cr3 as i64);
        #[cfg(target_arch = "x86_64")]
        {
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_GS_BASE, local as usize as u64);
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_KERNEL_GS_BASE, 0);
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, prev_kfs);
            core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, prev_kfs);
            crate::gdt::set_tss_rsp0(prev_rsp0);
        }
        #[cfg(target_arch = "aarch64")]
        {
            core::arch::asm!(
                "msr tpidr_el0, xzr",
                options(nomem, nostack, preserves_flags)
            );
            crate::hw_io::hr_set_tss_rsp0(prev_rsp0 as i64);
        }

        core::ptr::write_volatile(&raw mut (*local).user_fs_base, prev_ufs);
        core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, prev_kpti_cr3);
        core::ptr::write_volatile(&raw mut (*local).kernel_cr3, prev_kernel_cr3);
        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, prev_upml4);
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, prev_depth);
        core::ptr::write_volatile(&raw mut (*local).abi_mode, prev_abi);
        crate::cpu_local::hr_set_current_pid(prev_pid);
        crate::virtio_gpu::cleanup_pid(pid as u64);
        crate::virtio_blk_pci::release_el0_owner_pid(pid as u64);
        super::mmio_dma::cleanup_user_dma_pid(pid as u64);
        crate::cpu_local::ring3_posix::hr_revoke_ring3_io_caps(pid);
        staged.destroy();

        #[cfg(target_arch = "x86_64")]
        crate::interrupts::hr_restore_flags(saved_flags);
        #[cfg(target_arch = "aarch64")]
        crate::hw_io::hr_restore_flags(saved_flags);

        exit_code
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::Ordering;

    use super::*;

    fn build_synthetic_elf64(entry: u64, segs: &[(u64, u32, &[u8], usize)]) -> Vec<u8> {
        let phoff = 64usize;
        let phentsize = 56usize;
        let data_start = phoff + segs.len() * phentsize;
        let mut out = alloc::vec![0u8; data_start];
        out[0..4].copy_from_slice(&ELF_MAGIC);
        out[4] = ELFCLASS64;
        out[5] = ELFDATA2LSB;
        out[6] = 1;
        out[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        let mach = if cfg!(target_arch = "aarch64") {
            EM_AARCH64
        } else {
            EM_X86_64
        };
        out[18..20].copy_from_slice(&mach.to_le_bytes());
        out[24..32].copy_from_slice(&entry.to_le_bytes());
        out[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        out[52..54].copy_from_slice(&64u16.to_le_bytes());
        out[54..56].copy_from_slice(&(phentsize as u16).to_le_bytes());
        out[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());

        for (idx, &(vaddr, flags, payload, memsz)) in segs.iter().enumerate() {
            let file_off = out.len();
            out.extend_from_slice(payload);
            let p = phoff + idx * phentsize;
            out[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            out[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            out[p + 8..p + 16].copy_from_slice(&(file_off as u64).to_le_bytes());
            out[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
            out[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes());
            out[p + 32..p + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
            out[p + 40..p + 48].copy_from_slice(&(memsz as u64).to_le_bytes());
            out[p + 48..p + 56].copy_from_slice(&PAGE_SIZE.to_le_bytes());
        }
        out
    }

    struct ElfTestLockGuard;

    impl ElfTestLockGuard {
        fn acquire() -> Self {
            while super::super::PAGING_TEST_LOCK.load(Ordering::Relaxed)
                || super::super::PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }

    impl Drop for ElfTestLockGuard {
        fn drop(&mut self) {
            super::super::PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    #[test]
    fn test_ring3_elf64_enforces_wx_and_maps_user_segments_cleanly() {
        let _lock = ElfTestLockGuard::acquire();
        unsafe {
            super::super::reset_buddy_for_test_with_cap(None);
            let k_pml4 = hr_buddy_alloc(0, 0);
            let pdpt = hr_buddy_alloc(0, 0);
            core::ptr::write_bytes(k_pml4 as *mut u8, 0, PAGE_SIZE as usize);
            core::ptr::write_bytes(pdpt as *mut u8, 0, PAGE_SIZE as usize);
            core::ptr::write_volatile(
                k_pml4 as *mut u64,
                ((pdpt as u64) & super::super::PHYS_ADDR_MASK) | 0x3,
            );
            super::super::hr_switch_cr3(k_pml4);
            super::super::hr_paging_init(k_pml4);

            // 1. W^X violation (PF_W | PF_X) MUST be rejected!
            let rwx_elf = build_synthetic_elf64(
                0x6000_0000,
                &[(0x6000_0000, 4 | PF_W | PF_X, &[0x90; 16], 16)],
            );
            assert_eq!(parse_and_validate_elf64(&rwx_elf).unwrap_err(), -EINVAL);

            // 2. Valid disjoint R-X text + RW- data/BSS ELF stages with 0 RWX pages!
            let ok_elf = build_synthetic_elf64(
                0x6000_0000,
                &[
                    (0x6000_0000, 4 | PF_X, &[0xC3; 32], 32),
                    (0x6000_2000, 4 | PF_W, &[0xAB; 16], 8192),
                ],
            );
            assert!(
                parse_and_validate_elf64(&ok_elf).is_ok(),
                "parse_and_validate_elf64 failed"
            );
            let staged = stage_ring3_elf(&ok_elf).expect("valid W^X ELF must stage cleanly");
            assert_eq!(hr_count_rwx_pages(staged.user_pml4), 0);
            assert_eq!(staged.entry, 0x6000_0000);
            assert_eq!(staged.user_rsp, RING3_ELF_STACK_TOP - 16);

            // 3. Verify Ring-3 POSIX syscall handler enforces W^X, IO caps, and SMAP/copy_to_user!
            let local = crate::cpu_local::current_cpu_local_ptr();
            let prev_pid = crate::cpu_local::hr_get_current_pid();
            crate::cpu_local::hr_set_current_pid(10);
            crate::cpu_local::hr_revoke_ring3_io_caps(10);
            core::ptr::write_volatile(&raw mut (*local).abi_mode, 0);
            core::ptr::write_volatile(&raw mut (*local).ring3_depth, 1);
            core::ptr::write_volatile(&raw mut (*local).active_user_pml4, staged.user_pml4 as u64);

            struct Ring3TestReset(*mut u64, *mut u64, i64);
            impl Drop for Ring3TestReset {
                fn drop(&mut self) {
                    unsafe {
                        core::ptr::write_volatile(self.0, 0);
                        core::ptr::write_volatile(self.1, 0);
                    }
                    crate::cpu_local::hr_revoke_ring3_io_caps(10);
                    crate::cpu_local::hr_set_current_pid(self.2);
                }
            }
            let _ring3_reset = Ring3TestReset(
                &raw mut (*local).active_user_pml4,
                &raw mut (*local).ring3_depth,
                prev_pid,
            );

            // Reject PROT_WRITE | PROT_EXEC (0x6) on SYS_MMAP (9) & SYS_MPROTECT (10)!
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    9,
                    0x0000_0080_0000_0000,
                    4096,
                    0x6,
                    0,
                    0,
                    0
                ),
                -EINVAL
            );
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(10, 0x6000_2000, 4096, 0x6, 0, 0, 0),
                -EINVAL
            );
            // HROS_SYS_FB_INFO (0x1000) writes safely into mapped Ring-3 user data page and rejects NULL!
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_FB_INFO,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0
                ),
                -libhr_common::syscall::EFAULT
            );
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_FB_INFO,
                    0x6000_2000,
                    0,
                    0,
                    0,
                    0,
                    0
                ),
                0
            );
            // Ungranted PID is denied HROS_SYS_HID_POLL with -EPERM; granting caps unlocks it!
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_HID_POLL,
                    0x6000_2100,
                    0,
                    0,
                    0,
                    0,
                    0
                ),
                -libhr_common::syscall::EPERM
            );
            crate::cpu_local::hr_grant_ring3_io_caps(
                10,
                i64::from(libhr_common::syscall::RING3_IO_CAP_DESKTOP_ALL),
            );
            assert!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_HID_POLL,
                    0x6000_2100,
                    0,
                    0,
                    0,
                    0,
                    0
                ) >= 0
            );
            // HROS_SYS_NET_SEND / NET_RECV / EXFAT_OP enforce SMAP user bounds & frame caps!
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_NET_SEND,
                    0,
                    64,
                    0,
                    0,
                    0,
                    0
                ),
                -libhr_common::syscall::EFAULT
            );
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_NET_SEND,
                    0x6000_2000,
                    libhr_common::syscall::MAX_RING3_NET_FRAME_BYTES + 1,
                    0,
                    0,
                    0,
                    0
                ),
                -EINVAL
            );
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_NET_RECV,
                    0x6000_2000,
                    64,
                    0,
                    0,
                    0,
                    0
                ),
                0
            );
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_EXFAT_OP,
                    libhr_common::syscall::EXFAT_OP_FIND as usize,
                    0,
                    0,
                    0,
                    0,
                    0
                ),
                -libhr_common::syscall::EFAULT
            );
            assert_eq!(
                crate::cpu_local::hr_syscall_entry_dispatch(
                    libhr_common::syscall::HROS_SYS_EXFAT_OP,
                    libhr_common::syscall::EXFAT_OP_READ as usize,
                    0x6000_2000,
                    0x6000_2000,
                    libhr_common::syscall::MAX_RING3_EXFAT_IO_BYTES + 1,
                    0,
                    0
                ),
                -EINVAL
            );

            // 4. Verify PT_GNU_RELRO downgrades RELRO pages to read-only while leaving trailing
            //    `.data` pages writable!
            let mut relro_elf = build_synthetic_elf64(
                0x6000_0000,
                &[
                    (0x6000_0000, 4 | PF_X, &[0xC3; 32], 32),
                    (0x6000_2000, 4 | PF_W, &[0x55; 4096], 8192),
                ],
            );
            // Rewrite phnum = 3, shift payload by 56 bytes, and insert PT_GNU_RELRO covering page 0
            // (`0x6000_2000..0x6000_3000`) while page 1 (`0x6000_3000..0x6000_4000`) stays RW.
            let extra_phdr = 56usize;
            let insert_at = 64 + 2 * 56;
            relro_elf.splice(insert_at..insert_at, [0u8; 56]);
            relro_elf[56..58].copy_from_slice(&3u16.to_le_bytes());
            for s_idx in 0..2usize {
                let off_pos = 64 + s_idx * 56 + 8;
                let prev_off = read_u64_le(&relro_elf, off_pos).unwrap();
                relro_elf[off_pos..off_pos + 8]
                    .copy_from_slice(&(prev_off + extra_phdr as u64).to_le_bytes());
            }
            relro_elf[insert_at..insert_at + 4].copy_from_slice(&PT_GNU_RELRO.to_le_bytes());
            relro_elf[insert_at + 4..insert_at + 8].copy_from_slice(&4u32.to_le_bytes());
            relro_elf[insert_at + 16..insert_at + 24]
                .copy_from_slice(&0x6000_2000u64.to_le_bytes());
            relro_elf[insert_at + 40..insert_at + 48].copy_from_slice(&PAGE_SIZE.to_le_bytes());

            let relro_staged =
                stage_ring3_elf(&relro_elf).expect("ELF with PT_GNU_RELRO must stage cleanly");
            let relro_pte = super::super::hr_page_get_pte(relro_staged.user_pml4, 0x6000_2000);
            let data_pte = super::super::hr_page_get_pte(relro_staged.user_pml4, 0x6000_3000);
            assert_eq!(
                relro_pte & PTE_WRITABLE,
                0,
                "PT_GNU_RELRO page must be stripped of PTE_WRITABLE"
            );
            assert_ne!(relro_pte & PTE_NX, 0, "PT_GNU_RELRO page must remain NX");
            assert_ne!(
                data_pte & PTE_WRITABLE,
                0,
                "post-RELRO .data page must stay PTE_WRITABLE"
            );
            relro_staged.destroy();

            core::ptr::write_volatile(&raw mut (*local).active_user_pml4, 0);
            core::ptr::write_volatile(&raw mut (*local).ring3_depth, 0);
            staged.destroy();
            super::super::hr_switch_cr3(0);
        }
    }
}
