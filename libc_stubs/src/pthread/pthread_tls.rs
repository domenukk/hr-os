//! Per-thread ELF TLS initialization (`Variant II` on `x86_64`, `Variant I` on `aarch64`),
//! CPU TLS base register access (`IA32_FS_BASE` / `ARCH_SET_FS` / `TPIDR_EL0`), and stack guard
//! arming.

#[cfg(test)]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
use super::MAIN_STACK_BASE;
#[cfg(all(not(test), target_arch = "x86_64"))]
use super::STACK_GUARD_SIZE;
use super::{set_slot_state, MAX_THREADS, TCB, THREAD_STATE_RUNNING};

#[cfg(all(target_arch = "aarch64", not(test)))]
core::arch::global_asm!(".weak __tls_align", ".weak __hros_tls_p_align");

extern "C" {
    static __tdata_start: u8;
    #[cfg(not(test))]
    static __tdata_end: u8;
    #[cfg(not(test))]
    static __tbss_start: u8;
    #[cfg(not(test))]
    static __tbss_end: u8;
    #[cfg(all(target_arch = "aarch64", not(test)))]
    static __tls_align: u8;
    #[cfg(all(target_arch = "aarch64", not(test)))]
    static __hros_tls_p_align: usize;
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn read_aarch64_tls_align() -> usize {
    #[cfg(test)]
    {
        AARCH64_VARIANT1_TCB_SIZE
    }
    #[cfg(not(test))]
    {
        let p_align_ptr = core::ptr::addr_of!(__hros_tls_p_align);
        if !core::ptr::read_volatile(&p_align_ptr).is_null() {
            return core::ptr::read_volatile(p_align_ptr);
        }
        let sym = core::ptr::addr_of!(__tls_align) as usize;
        core::ptr::read_volatile(&sym)
    }
}

/// ARMv8-A ELF Variant-I Thread Control Block size (`[dtv, private]` = 16 bytes at `TPIDR_EL0`).
#[cfg(any(test, target_arch = "aarch64"))]
pub(crate) const AARCH64_VARIANT1_TCB_SIZE: usize = 16;
#[cfg(any(test, target_arch = "aarch64"))]
const MAX_SUPPORTED_TLS_ALIGN: usize = 4096;
const TLS_BLOCK_BYTES: usize = 65536;

#[repr(align(4096))]
#[derive(Copy, Clone)]
struct ThreadTlsBlock([u8; TLS_BLOCK_BYTES]);

static EMPTY_TLS_BLOCK: ThreadTlsBlock = ThreadTlsBlock([0; TLS_BLOCK_BYTES]);
static mut THREAD_TLS_BLOCKS: [ThreadTlsBlock; MAX_THREADS] = [EMPTY_TLS_BLOCK; MAX_THREADS];

/// Pristine copy of `.tdata` saved at boot before thread 0 mutates `thread_local` variables.
static mut PRISTINE_TDATA: [u8; TLS_BLOCK_BYTES] = [0u8; TLS_BLOCK_BYTES];
static mut PRISTINE_TDATA_SAVED: bool = false;

#[cfg(test)]
static TEST_MSR_FS_BASE: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn get_tdata_len() -> usize {
    #[cfg(test)]
    {
        256
    }
    #[cfg(not(test))]
    {
        let end = core::ptr::addr_of!(__tdata_end) as usize;
        let start = core::ptr::addr_of!(__tdata_start) as usize;
        end.saturating_sub(start)
    }
}

#[inline]
unsafe fn get_aligned_tls_size() -> usize {
    #[cfg(test)]
    {
        4096
    }
    #[cfg(not(test))]
    {
        let tdata_len = get_tdata_len();
        let tbss_end = core::ptr::addr_of!(__tbss_end) as usize;
        let tbss_start = core::ptr::addr_of!(__tbss_start) as usize;
        let raw = tdata_len.saturating_add(tbss_end.saturating_sub(tbss_start));
        ((raw + 4095) & !4095).min(TLS_BLOCK_BYTES - 4096)
    }
}

pub(crate) unsafe fn get_fs_base() -> u64 {
    #[cfg(test)]
    {
        TEST_MSR_FS_BASE.load(Ordering::Acquire)
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "servo_user"), not(test)))]
    {
        let low: u32;
        let high: u32;
        core::arch::asm!(
            "rdmsr",
            in("ecx") 0xC0000100u32,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
        ((high as u64) << 32) | (low as u64)
    }
    #[cfg(all(target_arch = "x86_64", feature = "servo_user", not(test)))]
    {
        const SYS_ARCH_PRCTL: isize = 158;
        const ARCH_GET_FS: usize = 4099;
        let mut base: u64 = 0;
        let ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_ARCH_PRCTL => ret,
            in("rdi") ARCH_GET_FS,
            in("rsi") (&raw mut base),
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
        if ret == 0 {
            base
        } else {
            0
        }
    }
    #[cfg(all(target_arch = "aarch64", not(test)))]
    {
        let base: u64;
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) base, options(nomem, nostack));
        base
    }
    #[cfg(all(not(any(target_arch = "x86_64", target_arch = "aarch64")), not(test)))]
    {
        0
    }
}

pub(crate) unsafe fn set_fs_base(val: u64) {
    #[cfg(test)]
    {
        TEST_MSR_FS_BASE.store(val, Ordering::Release);
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "servo_user"), not(test)))]
    {
        let sign = (val as i64) >> 47;
        if sign != 0 && sign != -1 {
            return;
        }
        let low = val as u32;
        let high = (val >> 32) as u32;
        core::arch::asm!(
            "wrmsr",
            in("ecx") 0xC0000100u32,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack)
        );
    }
    #[cfg(all(target_arch = "x86_64", feature = "servo_user", not(test)))]
    {
        const SYS_ARCH_PRCTL: isize = 158;
        const ARCH_SET_FS: usize = 4098;
        if (val >> 47) != 0 {
            return;
        }
        let mut _ret: isize;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_ARCH_PRCTL => _ret,
            in("rdi") ARCH_SET_FS,
            in("rsi") val as usize,
            lateout("rcx") _,
            lateout("r11") _,
            options(nomem, nostack)
        );
    }
    #[cfg(all(target_arch = "aarch64", not(test)))]
    {
        core::arch::asm!("msr tpidr_el0, {}", in(reg) val, options(nomem, nostack));
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
unsafe fn generate_stack_canary() -> u64 {
    let mut raw = [0u8; 8];
    crate::file_io::fill_prng_bytes(raw.as_mut_ptr(), raw.len());
    let mut canary = u64::from_le_bytes(raw) & !0xFFu64;
    if canary == 0 {
        canary = 0x595e_9fbd_94fd_a700;
    }
    canary
}

#[cfg(all(not(test), target_arch = "x86_64"))]
#[inline]
pub(super) unsafe fn arm_stack_guard_page(guard_vaddr: usize) {
    #[cfg(not(feature = "servo_user"))]
    {
        extern "C" {
            fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32;
        }
        if hr_protect_pages(0, guard_vaddr as u64, STACK_GUARD_SIZE, 0) != 0 {
            crate::serial_log(b"[pthread] WARN: hr_protect_pages stack guard failed");
        }
    }
    #[cfg(feature = "servo_user")]
    {
        if crate::memory::mprotect(
            guard_vaddr as *mut u8,
            STACK_GUARD_SIZE,
            crate::memory::PROT_NONE,
        ) != 0
        {
            crate::serial_log(b"[pthread] WARN: mprotect stack guard failed");
        }
    }
}

/// Computes the ELF Variant-I byte offset from `TPIDR_EL0` to `.tdata` (`max(16, p_align)`).
#[cfg(any(test, target_arch = "aarch64"))]
#[inline]
pub(crate) const fn compute_aarch64_tls_offset(p_align: usize) -> usize {
    if p_align > AARCH64_VARIANT1_TCB_SIZE
        && p_align <= MAX_SUPPORTED_TLS_ALIGN
        && p_align.is_power_of_two()
    {
        p_align
    } else {
        AARCH64_VARIANT1_TCB_SIZE
    }
}

/// Populates a single ELF Variant-I (`aarch64`) TLS block in `block`:
/// `[tp + 0 .. tp + 16)` = zeroed 16-byte TCB `[dtv, priv]`, followed immediately at
/// `tp + max(16, p_align)` by `pristine_tdata` and zeroed `.tbss`. Returns `(tp, tdata_dest)`.
#[cfg(any(test, target_arch = "aarch64"))]
pub(crate) unsafe fn layout_aarch64_variant1_tls(
    block: &mut [u8; TLS_BLOCK_BYTES],
    tls_aligned: usize,
    p_align: usize,
    pristine_tdata: &[u8],
) -> (*mut u8, *mut u8) {
    let tdata_off = compute_aarch64_tls_offset(p_align);
    let max_payload = block.len().saturating_sub(tdata_off);
    let payload_bytes = tls_aligned.min(max_payload);
    let tp = block.as_mut_ptr();
    core::ptr::write_bytes(tp, 0, tdata_off + payload_bytes);
    let tdata_dest = tp.add(tdata_off);
    let copy_len = pristine_tdata.len().min(payload_bytes);
    if copy_len > 0 {
        core::ptr::copy_nonoverlapping(pristine_tdata.as_ptr(), tdata_dest, copy_len);
    }
    (tp, tdata_dest)
}

/// Initializes `THREAD_TLS_BLOCKS[slot]` according to the target's ELF TLS specification:
/// - `x86_64` (Variant II): `.tdata`/`.tbss` at negative offsets below `tp` (`%fs:0`), self-ptr at
///   `[tp + 0]`, and stack canary at `[tp + 0x28]`.
/// - `aarch64` (Variant I): `TPIDR_EL0` points to the 16-byte TCB (`[dtv, priv]`) followed at
///   `+max(16, p_align)` by `.tdata`/`.tbss`.
pub(super) unsafe fn init_slot_tls_block(slot: usize) -> u64 {
    let tls_aligned = get_aligned_tls_size();
    let tdata_len = get_tdata_len();
    let block = &mut THREAD_TLS_BLOCKS[slot].0;
    let pristine_slice = if PRISTINE_TDATA_SAVED && tdata_len > 0 {
        let len = tdata_len.min(TLS_BLOCK_BYTES);
        core::slice::from_raw_parts((&raw const PRISTINE_TDATA).cast::<u8>(), len)
    } else {
        &[]
    };
    #[cfg(target_arch = "aarch64")]
    {
        let raw_align = read_aarch64_tls_align();
        let (tp, _tdata_dest) =
            layout_aarch64_variant1_tls(block, tls_aligned, raw_align, pristine_slice);
        tp as u64
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let active_tls_bytes = (tls_aligned + 4096).min(block.len());
        core::ptr::write_bytes(block.as_mut_ptr(), 0, active_tls_bytes);
        let tp = block.as_mut_ptr().add(tls_aligned);
        let copy_len = pristine_slice.len().min(tls_aligned);
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(pristine_slice.as_ptr(), tp.sub(tls_aligned), copy_len);
        }
        *(tp as *mut *mut u8) = tp;
        *(tp.add(0x28) as *mut u64) = generate_stack_canary();
        tp as u64
    }
}

/// Captures a pristine snapshot of `.tdata` at boot before any `thread_local` writes and sets up
/// thread slot `0`'s active TLS block + CPU thread pointer (`FS_BASE` / `TPIDR_EL0`).
///
/// # Safety
/// Must be invoked once during early initialization on thread slot `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn save_pristine_tdata() {
    #[cfg(not(test))]
    {
        let tdata_len = get_tdata_len();
        if tdata_len > 0 && tdata_len <= TLS_BLOCK_BYTES {
            let tdata_start = core::ptr::addr_of!(__tdata_start);
            core::ptr::copy_nonoverlapping(
                tdata_start,
                (&raw mut PRISTINE_TDATA).cast(),
                tdata_len,
            );
            PRISTINE_TDATA_SAVED = true;
            crate::serial_write(b"[pthread] pristine .tdata saved: ");
            let mut buf = [0u8; 10];
            let s = crate::format_u32(tdata_len as u32, &mut buf);
            crate::serial_write(s);
            crate::serial_write(b" bytes\r\n");
        }
    }

    #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
    arm_stack_guard_page(MAIN_STACK_BASE);

    let tp = init_slot_tls_block(0);
    TCB[0].fs_base = tp;
    TCB[0].tid = 1;
    set_slot_state(0, THREAD_STATE_RUNNING);
    set_fs_base(tp);
}

/// Resolves a General Dynamic ELF `__tls_get_addr` offset for `slot` (`Variant I` on `aarch64`,
/// `Variant II` on `x86_64`).
pub(super) unsafe fn resolve_tls_get_addr(slot: usize, offset: usize) -> *mut u8 {
    if slot < MAX_THREADS {
        let block_base = THREAD_TLS_BLOCKS[slot].0.as_mut_ptr();
        #[cfg(target_arch = "aarch64")]
        {
            let raw_align = read_aarch64_tls_align();
            let tdata_off = compute_aarch64_tls_offset(raw_align);
            return block_base.add(tdata_off).wrapping_add(offset);
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let tls_size = get_aligned_tls_size();
            return block_base.add(tls_size).wrapping_add(offset);
        }
    }
    (core::ptr::addr_of!(__tdata_start) as *mut u8).wrapping_add(offset)
}
